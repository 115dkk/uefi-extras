//! Acting on PCI functions while the firmware enumerates them.
//!
//! Some things about a device can only be changed before the firmware assigns its addresses, such
//! as the size of a resizable BAR. The PCI bus driver announces that moment for every function
//! through the PCI Host Bridge Resource Allocation protocol of the Platform Initialization
//! specification, and only the host bridge driver hears it. [`on_controller`] lets another driver
//! listen as well.
//!
//! The driver has to run before the enumeration does, so it belongs into the firmware image.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::fmt;
use core::marker::PhantomPinned;
use core::mem::offset_of;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicPtr, Ordering};

use uefi::boot::{self, SearchType};
use uefi::proto::pci::PciIoAddress;
use uefi::proto::pci::root_bridge::PciRootBridgeIo;
use uefi::proto::unsafe_protocol;
use uefi::{Guid, Handle, Result, Status, StatusExt, guid};

use crate::controller::open_shared;
use crate::hook::ProtocolHook;
use crate::pci::{PciAddress, RootBridgeConfig, RootBridgeFunction};
use crate::pool::PoolBox;
use crate::sync::ExclusiveCell;

/// The protocol that appears once enumeration is over and every PCI I/O protocol exists.
pub const PCI_ENUMERATION_COMPLETE: Guid = guid!("30cfe3e7-3de1-4586-be20-deaba1b3b793");

/// Whether the firmware has finished enumerating PCI.
///
/// # Errors
///
/// `UNSUPPORTED` after `ExitBootServices`, or whatever `LocateHandleBuffer` returns.
pub fn is_enumeration_complete() -> Result<bool> {
    crate::require_boot_services()?;
    match boot::locate_handle_buffer(SearchType::ByProtocol(&PCI_ENUMERATION_COMPLETE)) {
        Ok(_) => Ok(true),
        Err(error) if error.status() == Status::NOT_FOUND => Ok(false),
        Err(error) => Err(error),
    }
}

/// What the PCI bus driver is about to do (`EFI_PCI_CONTROLLER_RESOURCE_ALLOCATION_PHASE`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ControllerPhase {
    /// Enumerate the bus behind this bridge, whose bus numbers are already set. EDK II announces
    /// functions that are no bridge, too.
    BeforeChildBusEnumeration,
    /// Probe the BARs of this function.
    BeforeResourceCollection,
    /// A phase the specification does not define.
    Unknown(u32),
}

type PreprocessController = unsafe extern "efiapi" fn(
    this: *mut HostBridgeResourceAllocation,
    root_bridge: uefi_raw::Handle,
    address: PciIoAddress,
    phase: u32,
) -> Status;

/// `EFI_PCI_HOST_BRIDGE_RESOURCE_ALLOCATION_PROTOCOL`.
///
/// Only what is safe to ask is wrapped. The other functions belong to the PCI bus driver.
#[repr(C)]
#[unsafe_protocol("cf8034be-6768-4d8b-b739-7cce683a9fbe")]
pub struct HostBridgeResourceAllocation {
    /// In a cell and pinned, because [`on_controller`] changes it while others may refer to it.
    functions: UnsafeCell<Functions>,
    pinned: PhantomPinned,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Functions {
    notify_phase: *const c_void,
    get_next_root_bridge: unsafe extern "efiapi" fn(
        this: *mut HostBridgeResourceAllocation,
        root_bridge: *mut uefi_raw::Handle,
    ) -> Status,
    get_attributes: unsafe extern "efiapi" fn(
        this: *mut HostBridgeResourceAllocation,
        root_bridge: uefi_raw::Handle,
        attributes: *mut u64,
    ) -> Status,
    start_bus_enumeration: *const c_void,
    set_bus_numbers: *const c_void,
    submit_resources: *const c_void,
    get_proposed_resources: *const c_void,
    preprocess_controller: PreprocessController,
}

const _: () = assert!(size_of::<HostBridgeResourceAllocation>() == size_of::<[usize; 8]>());

/// How a root bridge hands out memory addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct AllocationAttributes {
    /// Prefetchable memory shares the window of non-prefetchable memory.
    pub combined_windows: bool,
    /// There is a window above 4 GiB.
    pub memory_above_4g: bool,
}

impl HostBridgeResourceAllocation {
    fn functions(&self) -> Result<Functions> {
        crate::require_boot_services()?;
        // SAFETY: the interface is live, and the functions are plain pointers.
        Ok(unsafe { self.functions.get().read() })
    }

    const fn raw(&self) -> *mut Self {
        self.functions.get().cast()
    }

    /// The root bridges of this host bridge.
    pub fn root_bridges(&self) -> impl Iterator<Item = Handle> {
        let mut current = ptr::null_mut();
        core::iter::from_fn(move || {
            let next = self.functions().ok()?.get_next_root_bridge;
            // SAFETY: the handle is live, and null or what the last call returned.
            let status = unsafe { next(self.raw(), &mut current) };
            if status != Status::SUCCESS {
                return None;
            }
            // SAFETY: the firmware returned the handle.
            unsafe { Handle::from_ptr(current) }
        })
    }

    /// The allocation attributes of one of its root bridges.
    ///
    /// # Errors
    ///
    /// Whatever `GetAllocAttributes` returns, `INVALID_PARAMETER` for a foreign handle, or
    /// `UNSUPPORTED` after `ExitBootServices`.
    pub fn allocation_attributes(&self, root_bridge: Handle) -> Result<AllocationAttributes> {
        let get = self.functions()?.get_attributes;
        let mut attributes = 0;
        // SAFETY: the output is live.
        unsafe { get(self.raw(), root_bridge.as_ptr(), &mut attributes) }.to_result_with_val(|| {
            AllocationAttributes {
                combined_windows: attributes & 1 != 0,
                memory_above_4g: attributes & 2 != 0,
            }
        })
    }
}

impl fmt::Debug for HostBridgeResourceAllocation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostBridgeResourceAllocation")
            .finish_non_exhaustive()
    }
}

/// One function that the PCI bus driver announced.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Controller {
    /// The root bridge above the function.
    pub root_bridge: Handle,
    /// Where the function is under the root bridge.
    pub address: PciIoAddress,
    /// What comes next.
    pub phase: ControllerPhase,
    /// What the host bridge driver answered. By the specification the PCI bus driver skips the
    /// function after an error, but that of EDK II does not.
    pub status: Status,
}

impl Controller {
    /// The configuration space of the function. No PCI I/O protocol exists yet.
    ///
    /// # Errors
    ///
    /// Whatever `OpenProtocol` returns, `INVALID_PARAMETER` when the address is none of a
    /// function, or `UNSUPPORTED` after `ExitBootServices`.
    pub fn config(&self) -> Result<RootBridgeFunction<'_>> {
        let root = self.root_bridge_config()?;
        let address = u16::try_from(root.segment())
            .ok()
            .and_then(|segment| PciAddress::from_root_bridge(segment, self.address))
            .ok_or(Status::INVALID_PARAMETER)?;
        Ok(root.function(address))
    }

    /// The configuration space of everything under the root bridge.
    ///
    /// # Errors
    ///
    /// Whatever `OpenProtocol` returns, or `UNSUPPORTED` after `ExitBootServices`.
    pub fn root_bridge_config(&self) -> Result<RootBridgeConfig<'_>> {
        // SAFETY: the PCI bus driver uses the root bridge too, so its driver stays loaded, and only
        // the pointer is used.
        let root = unsafe { open_shared::<PciRootBridgeIo>(self.root_bridge) }?;
        // SAFETY: as above.
        Ok(unsafe { RootBridgeConfig::from_raw(root.as_non_null()) })
    }
}

// SAFETY: `preprocess_controller` is a function pointer of this type.
static HOOK: ProtocolHook<HostBridgeResourceAllocation, PreprocessController> = unsafe {
    ProtocolHook::at_offset(
        offset_of!(HostBridgeResourceAllocation, functions)
            + offset_of!(Functions, preprocess_controller),
    )
};

static LISTENER: AtomicPtr<ExclusiveCell<Listener>> = AtomicPtr::new(ptr::null_mut());

/// A closure without its type, because a `static` has none to name.
struct Listener {
    closure: NonNull<()>,
    call: unsafe fn(NonNull<()>, &Controller),
}

/// Calls `listener` for every PCI function that the firmware announces from now on, after the host
/// bridge driver has seen it. An image can do this once, and it cannot be undone.
///
/// The listener is not called for a function that is announced while it runs, which happens only if
/// it starts an enumeration itself.
///
/// Returns the number of host bridges.
///
/// ```no_run
/// use uefi_extras::host_bridge::{self, ControllerPhase};
/// use uefi_extras::pci::{BarSize, resizable_bars};
///
/// # fn main() -> uefi::Result {
/// // SAFETY: this image is a boot service driver and stays resident.
/// unsafe {
///     host_bridge::on_controller(|controller| {
///         if controller.phase != ControllerPhase::BeforeResourceCollection {
///             return;
///         }
///         let Ok(config) = controller.config() else { return };
///         for bar in resizable_bars(&config).into_iter().flatten() {
///             let _ = bar.resize(&config, BarSize::from_bytes(1 << 30).unwrap());
///         }
///     })
/// }?;
/// # Ok(())
/// # }
/// ```
///
/// # Safety
///
/// The image must stay in memory until the operating system starts, as a boot service driver does
/// whose entry point returned success. It must not be unloaded.
///
/// # Errors
///
/// `ALREADY_STARTED` the second time, `NOT_FOUND` when no host bridge driver runs yet, whatever
/// the boot services used return, or `UNSUPPORTED` after `ExitBootServices`.
pub unsafe fn on_controller<F: FnMut(&Controller) + 'static>(listener: F) -> Result<usize> {
    /// # Safety
    ///
    /// `closure` must point to an `F` that nobody else uses.
    unsafe fn call<F: FnMut(&Controller)>(closure: NonNull<()>, controller: &Controller) {
        // SAFETY: guaranteed by the caller.
        (unsafe { closure.cast::<F>().as_mut() })(controller);
    }

    let closure = PoolBox::new(listener)?.into_raw();
    let result = PoolBox::new(ExclusiveCell::new(Listener {
        closure: closure.cast(),
        call: call::<F>,
    }))
    .and_then(|cell| {
        // SAFETY: the caller keeps the image in memory.
        unsafe { publish(cell) }
    });
    if result.is_err() {
        // SAFETY: nothing refers to the closure, and its box is taken back once.
        drop(unsafe { PoolBox::from_raw(closure) });
    }
    result
}

/// Installs the hook with this listener, or frees the listener.
///
/// # Safety
///
/// As [`on_controller`].
unsafe fn publish(listener: PoolBox<ExclusiveCell<Listener>>) -> Result<usize> {
    let listener = listener.into_raw();
    let result = LISTENER
        .compare_exchange(
            ptr::null_mut(),
            listener.as_ptr(),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .map_err(|_| Status::ALREADY_STARTED.into())
        .and_then(|_| {
            // SAFETY: the caller keeps the image in memory, and `preprocess` passes every call on.
            let installed = unsafe { HOOK.install(preprocess) };
            if installed.is_err() {
                LISTENER.store(ptr::null_mut(), Ordering::Release);
            }
            installed
        });
    if result.is_err() {
        // SAFETY: the hook never saw the listener, and its box is taken back once.
        drop(unsafe { PoolBox::from_raw(listener) });
    }
    result
}

unsafe extern "efiapi" fn preprocess(
    this: *mut HostBridgeResourceAllocation,
    root_bridge: uefi_raw::Handle,
    address: PciIoAddress,
    phase: u32,
) -> Status {
    let Some(original) = HOOK.original(this) else {
        return Status::NOT_FOUND;
    };
    // SAFETY: these are the arguments of the caller and the function it meant.
    let status = unsafe { original(this, root_bridge, address, phase) };
    // SAFETY: a published listener is never freed once a hook is installed.
    let listener = unsafe { LISTENER.load(Ordering::Acquire).as_ref() };
    // SAFETY: the PCI bus driver passes the handle of a root bridge.
    let root_bridge = unsafe { Handle::from_ptr(root_bridge) };
    if let (Some(listener), Some(root_bridge)) = (listener, root_bridge) {
        let controller = Controller {
            root_bridge,
            address,
            phase: match phase {
                0 => ControllerPhase::BeforeChildBusEnumeration,
                1 => ControllerPhase::BeforeResourceCollection,
                other => ControllerPhase::Unknown(other),
            },
            status,
        };
        let _ = listener.try_with(|listener| {
            // SAFETY: the closure has the type `call` was made for, and the cell admits one user.
            unsafe { (listener.call)(listener.closure, &controller) };
        });
    }
    status
}
