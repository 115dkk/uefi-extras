//! DXE services: who owns which physical address.
//!
//! `GetMemoryMap` lists RAM. What the firmware knows about the rest of the address space, such as
//! which MMIO ranges are free to put a BAR into, is in the Global Coherency Domain, reached through
//! the DXE services table of the Platform Initialization specification. The `uefi` crate has only
//! the GUID of that table.
//!
//! The table belongs to the firmware's own interfaces. Every firmware built on EDK II has it, but
//! no operating system loader relies on it.

use core::fmt;
use core::mem::{ManuallyDrop, offset_of};
use core::ptr::{self, NonNull};

use uefi::table::Header;
use uefi::{Guid, Handle, Result, Status, StatusExt};
use uefi_raw::table::boot::MemoryAttribute;
use uefi_raw::table::configuration::ConfigurationTable;

use crate::pool::PoolVec;

/// `DXE_SERV`, the signature of the table.
const SIGNATURE: u64 = 0x5652_4553_5f45_5844;

macro_rules! open_enum {
    ($(#[$outer:meta])* $name:ident { $($(#[$inner:meta])* $variant:ident = $value:literal,)* }) => {
        $(#[$outer])*
        #[repr(transparent)]
        #[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub struct $name(pub u32);

        impl $name {
            $($(#[$inner])* pub const $variant: Self = Self($value);)*
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                match *self {
                    $(Self::$variant => formatter.write_str(stringify!($variant)),)*
                    Self(other) => write!(formatter, concat!(stringify!($name), "({})"), other),
                }
            }
        }
    };
}

open_enum! {
    /// What the firmware knows about a range of memory addresses (`EFI_GCD_MEMORY_TYPE`).
    GcdMemoryType {
        /// Nothing decodes the range.
        NON_EXISTENT = 0,
        /// The range is in use and has no other type.
        RESERVED = 1,
        /// RAM.
        SYSTEM_MEMORY = 2,
        /// Device registers.
        MEMORY_MAPPED_IO = 3,
        /// Persistent memory.
        PERSISTENT = 4,
        /// Mirrored RAM.
        MORE_RELIABLE = 5,
        /// Memory a confidential guest has not accepted yet.
        UNACCEPTED = 6,
    }
}

open_enum! {
    /// What the firmware knows about a range of I/O ports (`EFI_GCD_IO_TYPE`).
    GcdIoType {
        /// Nothing decodes the range.
        NON_EXISTENT = 0,
        /// The range is in use and has no other type.
        RESERVED = 1,
        /// I/O ports.
        IO = 2,
    }
}

/// Where to allocate a range (`EFI_GCD_ALLOCATE_TYPE`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum GcdAllocate {
    /// The lowest free range.
    Lowest,
    /// The lowest free range that ends at or below this address.
    LowestBelow(u64),
    /// Exactly at this address.
    At(u64),
    /// The highest free range.
    Highest,
    /// The highest free range that ends at or below this address.
    HighestBelow(u64),
}

impl GcdAllocate {
    const fn raw(self) -> (u32, u64) {
        match self {
            Self::Lowest => (0, 0),
            Self::LowestBelow(limit) => (1, limit),
            Self::At(address) => (2, address),
            Self::Highest => (3, 0),
            Self::HighestBelow(limit) => (4, limit),
        }
    }
}

/// A range of memory addresses (`EFI_GCD_MEMORY_SPACE_DESCRIPTOR`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemorySpaceDescriptor {
    /// First address.
    pub base: u64,
    /// Number of bytes.
    pub length: u64,
    /// The attributes the range can have.
    pub capabilities: MemoryAttribute,
    /// The attributes the range has.
    pub attributes: MemoryAttribute,
    /// What is there.
    pub memory_type: GcdMemoryType,
    /// The image that allocated the range, or `None` while it is free.
    pub image: Option<Handle>,
    /// The device it was allocated for.
    pub device: Option<Handle>,
}

impl MemorySpaceDescriptor {
    /// Whether nobody has allocated the range.
    #[must_use]
    pub const fn is_free(&self) -> bool {
        self.image.is_none()
    }
}

/// A range of I/O ports (`EFI_GCD_IO_SPACE_DESCRIPTOR`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IoSpaceDescriptor {
    /// First port.
    pub base: u64,
    /// Number of ports.
    pub length: u64,
    /// What is there.
    pub io_type: GcdIoType,
    /// The image that allocated the range, or `None` while it is free.
    pub image: Option<Handle>,
    /// The device it was allocated for.
    pub device: Option<Handle>,
}

impl IoSpaceDescriptor {
    /// Whether nobody has allocated the range.
    #[must_use]
    pub const fn is_free(&self) -> bool {
        self.image.is_none()
    }
}

type RawHandle = uefi_raw::Handle;
type AllocateSpace = unsafe extern "efiapi" fn(
    allocate: u32,
    kind: u32,
    alignment: usize,
    length: u64,
    base: *mut u64,
    image: RawHandle,
    device: RawHandle,
) -> Status;
type Range = unsafe extern "efiapi" fn(base: u64, length: u64) -> Status;
type RangeWith = unsafe extern "efiapi" fn(base: u64, length: u64, value: u64) -> Status;
type GetMap<T> = unsafe extern "efiapi" fn(count: *mut usize, map: *mut *mut T) -> Status;
type OfVolume = unsafe extern "efiapi" fn(volume: RawHandle, file: *const Guid) -> Status;

/// `EFI_DXE_SERVICES` of PI 1.8.
#[repr(C)]
struct Table {
    header: Header,
    add_memory_space: unsafe extern "efiapi" fn(u32, u64, u64, u64) -> Status,
    allocate_memory_space: AllocateSpace,
    free_memory_space: Range,
    remove_memory_space: Range,
    get_memory_space_descriptor:
        unsafe extern "efiapi" fn(u64, *mut MemorySpaceDescriptor) -> Status,
    set_memory_space_attributes: RangeWith,
    get_memory_space_map: GetMap<MemorySpaceDescriptor>,
    add_io_space: unsafe extern "efiapi" fn(u32, u64, u64) -> Status,
    allocate_io_space: AllocateSpace,
    free_io_space: Range,
    remove_io_space: Range,
    get_io_space_descriptor: unsafe extern "efiapi" fn(u64, *mut IoSpaceDescriptor) -> Status,
    get_io_space_map: GetMap<IoSpaceDescriptor>,
    dispatch: unsafe extern "efiapi" fn() -> Status,
    schedule: OfVolume,
    trust: OfVolume,
    process_firmware_volume: unsafe extern "efiapi" fn(*const u8, usize, *mut RawHandle) -> Status,
    set_memory_space_capabilities: RangeWith,
}

/// Copies a function pointer out of the table of a [`DxeServices`], or returns when boot services
/// have ended and the table with them.
macro_rules! service {
    ($services:expr, $name:ident) => {{
        crate::require_boot_services()?;
        // SAFETY: `get` checked that the table is one and reaches up to its last member, which
        // is not asked for here.
        unsafe { (*$services.table.as_ptr()).$name }
    }};
}

/// The DXE services table.
///
/// Every function returns `UNSUPPORTED` after `ExitBootServices`, besides the errors it names.
///
/// ```no_run
/// use uefi_extras::dxe::{DxeServices, GcdAllocate, GcdMemoryType};
///
/// # fn main() -> uefi::Result {
/// let services = DxeServices::get()?;
/// for range in &services.memory_space_map()? {
///     if range.is_free() && range.memory_type == GcdMemoryType::MEMORY_MAPPED_IO {
///         uefi::println!("free: {:#x} + {:#x}", range.base, range.length);
///     }
/// }
/// // 256 MiB above 4 GiB for a BAR, given back unless it is kept.
/// let range = services.allocate_memory_space(
///     GcdAllocate::Highest,
///     GcdMemoryType::MEMORY_MAPPED_IO,
///     1 << 28,
///     1 << 28,
///     None,
/// )?;
/// let base = range.keep();
/// # let _ = base;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy)]
pub struct DxeServices {
    table: NonNull<Table>,
}

impl DxeServices {
    /// Finds the table.
    ///
    /// # Errors
    ///
    /// `NOT_FOUND` when the firmware publishes none, `DEVICE_ERROR` when what it publishes is not
    /// one, or `UNSUPPORTED` after `ExitBootServices`.
    pub fn get() -> Result<Self> {
        crate::require_boot_services()?;
        let table = uefi::system::with_config_table(|entries| {
            entries
                .iter()
                .find(|entry| entry.guid == ConfigurationTable::DXE_SERVICES_GUID)
                .and_then(|entry| NonNull::new(entry.address.cast_mut().cast::<Table>()))
        })
        .ok_or(Status::NOT_FOUND)?;
        // SAFETY: the firmware publishes a table under this GUID, which starts with a header.
        let header = unsafe { &(*table.as_ptr()).header };
        // Capabilities came last to the table, everything else exists since PI 1.0.
        if header.signature != SIGNATURE
            || (header.size as usize) < offset_of!(Table, set_memory_space_capabilities)
        {
            return Err(Status::DEVICE_ERROR.into());
        }
        Ok(Self { table })
    }

    /// Every range of memory addresses the processor can form.
    ///
    /// # Errors
    ///
    /// Whatever `GetMemorySpaceMap` returns.
    pub fn memory_space_map(self) -> Result<PoolVec<MemorySpaceDescriptor>> {
        let get = service!(self, get_memory_space_map);
        // SAFETY: the function comes from the table.
        unsafe { space_map(get) }
    }

    /// The range that contains an address.
    ///
    /// # Errors
    ///
    /// Whatever `GetMemorySpaceDescriptor` returns, `NOT_FOUND` for an address the processor
    /// cannot form.
    pub fn memory_space_descriptor(self, address: u64) -> Result<MemorySpaceDescriptor> {
        let get = service!(self, get_memory_space_descriptor);
        let mut descriptor = MemorySpaceDescriptor {
            base: 0,
            length: 0,
            capabilities: MemoryAttribute::empty(),
            attributes: MemoryAttribute::empty(),
            memory_type: GcdMemoryType::NON_EXISTENT,
            image: None,
            device: None,
        };
        // SAFETY: the output is live.
        unsafe { get(address, &mut descriptor) }.to_result_with_val(|| descriptor)
    }

    /// Allocates a range of memory addresses of the given type, aligned to `alignment` bytes.
    ///
    /// This takes the addresses out of the pool other drivers allocate from. It maps nothing: for
    /// RAM use `AllocatePages`, and for MMIO it is up to the caller to make a device decode it.
    ///
    /// # Errors
    ///
    /// Whatever `AllocateMemorySpace` returns, `NOT_FOUND` when no range fits, or
    /// `INVALID_PARAMETER` when `alignment` is no power of two.
    pub fn allocate_memory_space(
        self,
        allocate: GcdAllocate,
        memory_type: GcdMemoryType,
        alignment: u64,
        length: u64,
        device: Option<Handle>,
    ) -> Result<SpaceAllocation> {
        let functions = (
            service!(self, allocate_memory_space),
            service!(self, free_memory_space),
        );
        // SAFETY: the functions come from the table and belong together.
        unsafe {
            allocate_space(
                functions,
                allocate,
                memory_type.0,
                alignment,
                length,
                device,
            )
        }
    }

    /// Tells the firmware about a range of memory addresses it does not know.
    ///
    /// # Safety
    ///
    /// The range must be what `memory_type` says and must have these capabilities. The firmware
    /// allocates from it afterwards.
    ///
    /// # Errors
    ///
    /// Whatever `AddMemorySpace` returns.
    pub unsafe fn add_memory_space(
        self,
        memory_type: GcdMemoryType,
        base: u64,
        length: u64,
        capabilities: MemoryAttribute,
    ) -> Result {
        let add = service!(self, add_memory_space);
        // SAFETY: guaranteed by the caller.
        unsafe { add(memory_type.0, base, length, capabilities.bits()) }.to_result()
    }

    /// Removes a range of memory addresses that nobody has allocated.
    ///
    /// # Errors
    ///
    /// Whatever `RemoveMemorySpace` returns.
    pub fn remove_memory_space(self, base: u64, length: u64) -> Result {
        let remove = service!(self, remove_memory_space);
        // SAFETY: the firmware refuses a range in use, so nobody loses one.
        unsafe { remove(base, length) }.to_result()
    }

    /// Changes the attributes of a range, such as its cacheability.
    ///
    /// # Safety
    ///
    /// Whoever uses the range must be able to go on with the new attributes. Memory of a running
    /// image must stay readable, writable and executable where it was.
    ///
    /// # Errors
    ///
    /// Whatever `SetMemorySpaceAttributes` returns, `UNSUPPORTED` for attributes that are not among
    /// the capabilities of the range.
    pub unsafe fn set_memory_space_attributes(
        self,
        base: u64,
        length: u64,
        attributes: MemoryAttribute,
    ) -> Result {
        let set = service!(self, set_memory_space_attributes);
        // SAFETY: guaranteed by the caller.
        unsafe { set(base, length, attributes.bits()) }.to_result()
    }

    /// Changes which attributes a range can have.
    ///
    /// # Safety
    ///
    /// The range must have these capabilities.
    ///
    /// # Errors
    ///
    /// Whatever `SetMemorySpaceCapabilities` returns, or `UNSUPPORTED` when the table is older than
    /// PI 1.2.
    pub unsafe fn set_memory_space_capabilities(
        self,
        base: u64,
        length: u64,
        capabilities: MemoryAttribute,
    ) -> Result {
        crate::require_boot_services()?;
        // SAFETY: get found a table with a header.
        let size = unsafe { (*self.table.as_ptr()).header.size } as usize;
        if size < size_of::<Table>() {
            return Err(Status::UNSUPPORTED.into());
        }
        // SAFETY: the size covers the last member.
        let set = unsafe { (*self.table.as_ptr()).set_memory_space_capabilities };
        // SAFETY: guaranteed by the caller.
        unsafe { set(base, length, capabilities.bits()) }.to_result()
    }

    /// Every range of I/O ports.
    ///
    /// # Errors
    ///
    /// Whatever `GetIoSpaceMap` returns.
    pub fn io_space_map(self) -> Result<PoolVec<IoSpaceDescriptor>> {
        let get = service!(self, get_io_space_map);
        // SAFETY: the function comes from the table.
        unsafe { space_map(get) }
    }

    /// The range that contains an I/O port.
    ///
    /// # Errors
    ///
    /// Whatever `GetIoSpaceDescriptor` returns.
    pub fn io_space_descriptor(self, port: u64) -> Result<IoSpaceDescriptor> {
        let get = service!(self, get_io_space_descriptor);
        let mut descriptor = IoSpaceDescriptor {
            base: 0,
            length: 0,
            io_type: GcdIoType::NON_EXISTENT,
            image: None,
            device: None,
        };
        // SAFETY: the output is live.
        unsafe { get(port, &mut descriptor) }.to_result_with_val(|| descriptor)
    }

    /// Allocates a range of I/O ports, as
    /// [`allocate_memory_space`](Self::allocate_memory_space) does for memory addresses.
    ///
    /// # Errors
    ///
    /// Whatever `AllocateIoSpace` returns, `NOT_FOUND` when no range fits, or `INVALID_PARAMETER`
    /// when `alignment` is no power of two.
    pub fn allocate_io_space(
        self,
        allocate: GcdAllocate,
        io_type: GcdIoType,
        alignment: u64,
        length: u64,
        device: Option<Handle>,
    ) -> Result<SpaceAllocation> {
        let functions = (
            service!(self, allocate_io_space),
            service!(self, free_io_space),
        );
        // SAFETY: the functions come from the table and belong together.
        unsafe { allocate_space(functions, allocate, io_type.0, alignment, length, device) }
    }

    /// Loads and starts the drivers that became ready since the dispatcher last ran.
    ///
    /// # Errors
    ///
    /// Whatever `Dispatch` returns, `NOT_FOUND` when no driver was ready, or `ALREADY_STARTED` in a
    /// driver that the dispatcher started.
    pub fn dispatch(self) -> Result {
        let dispatch = service!(self, dispatch);
        // SAFETY: the function has no argument.
        unsafe { dispatch() }.to_result()
    }

    /// Clears the "schedule on request" state of a driver in a firmware volume.
    ///
    /// # Errors
    ///
    /// Whatever `Schedule` returns, `NOT_FOUND` when the volume has no such driver in that state.
    pub fn schedule(self, volume: Handle, file: &Guid) -> Result {
        let schedule = service!(self, schedule);
        // SAFETY: the GUID is live.
        unsafe { schedule(volume.as_ptr(), file) }.to_result()
    }

    /// Makes the firmware trust a driver in a firmware volume that it holds back as untrusted.
    ///
    /// # Errors
    ///
    /// Whatever `Trust` returns, `NOT_FOUND` when the volume has no such driver in that state.
    pub fn trust(self, volume: Handle, file: &Guid) -> Result {
        let trust = service!(self, trust);
        // SAFETY: the GUID is live.
        unsafe { trust(volume.as_ptr(), file) }.to_result()
    }

    /// Makes a firmware volume in memory known, so that the dispatcher finds its drivers.
    ///
    /// The bytes must stay where they are, hence `'static`. [`Pages::leak`](crate::pages::Pages)
    /// makes such a slice.
    ///
    /// # Safety
    ///
    /// The drivers in the volume run with the next [`dispatch`](Self::dispatch).
    ///
    /// # Errors
    ///
    /// Whatever `ProcessFirmwareVolume` returns, `VOLUME_CORRUPTED` for bytes that are no volume.
    pub unsafe fn process_firmware_volume(self, volume: &'static [u8]) -> Result<Handle> {
        let process = service!(self, process_firmware_volume);
        let mut handle = ptr::null_mut();
        // SAFETY: the volume lives forever and the output is live.
        unsafe { process(volume.as_ptr(), volume.len(), &mut handle) }.to_result()?;
        // SAFETY: the firmware returned the handle.
        unsafe { Handle::from_ptr(handle) }.ok_or_else(|| Status::DEVICE_ERROR.into())
    }
}

impl fmt::Debug for DxeServices {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DxeServices")
            .field("table", &self.table)
            .finish()
    }
}

/// # Safety
///
/// `get` must be a map function of the DXE services table for descriptors of type `T`.
unsafe fn space_map<T>(get: GetMap<T>) -> Result<PoolVec<T>> {
    let mut count = 0;
    let mut map = ptr::null_mut();
    // SAFETY: both outputs are live.
    unsafe { get(&mut count, &mut map) }.to_result()?;
    let map = NonNull::new(map).ok_or(Status::DEVICE_ERROR)?;
    // SAFETY: on success the firmware hands over a pool array of `count` descriptors.
    Ok(unsafe { PoolVec::adopt(map, count) })
}

/// # Safety
///
/// The functions must be the allocating and the freeing one for the same space.
unsafe fn allocate_space(
    (allocate, free): (AllocateSpace, Range),
    place: GcdAllocate,
    kind: u32,
    alignment: u64,
    length: u64,
    device: Option<Handle>,
) -> Result<SpaceAllocation> {
    if !alignment.is_power_of_two() {
        return Err(Status::INVALID_PARAMETER.into());
    }
    let (place, mut base) = place.raw();
    // SAFETY: the base is live and the handles are valid.
    unsafe {
        allocate(
            place,
            kind,
            alignment.trailing_zeros() as usize,
            length,
            &mut base,
            uefi::boot::image_handle().as_ptr(),
            device.map_or(ptr::null_mut(), |device| device.as_ptr()),
        )
    }
    .to_result()?;
    Ok(SpaceAllocation { base, length, free })
}

/// An allocated range of memory addresses or I/O ports, freed when dropped.
#[must_use = "the range is freed when this is dropped"]
pub struct SpaceAllocation {
    base: u64,
    length: u64,
    free: Range,
}

impl SpaceAllocation {
    /// First address or port.
    #[must_use]
    pub const fn base(&self) -> u64 {
        self.base
    }

    /// Number of bytes or ports.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// Never frees the range and returns its base.
    #[expect(
        clippy::must_use_candidate,
        reason = "the caller may know the base already"
    )]
    pub fn keep(self) -> u64 {
        ManuallyDrop::new(self).base
    }

    /// Frees the range.
    ///
    /// # Errors
    ///
    /// Whatever `FreeMemorySpace` or `FreeIoSpace` returns.
    pub fn release(self) -> Result {
        ManuallyDrop::new(self).give_back()
    }

    fn give_back(&self) -> Result {
        crate::require_boot_services()?;
        // SAFETY: this range was allocated by the matching function and is freed once.
        unsafe { (self.free)(self.base, self.length) }.to_result()
    }
}

impl Drop for SpaceAllocation {
    fn drop(&mut self) {
        let _ = self.give_back();
    }
}

impl fmt::Debug for SpaceAllocation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SpaceAllocation({:#x} + {:#x})",
            self.base, self.length
        )
    }
}

#[cfg(test)]
mod tests {
    use std::format;
    use std::sync::Mutex;
    use std::vec::Vec;

    use super::*;
    use crate::mock;

    /// What was allocated, as base and length.
    static ALLOCATED: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

    unsafe extern "efiapi" fn allocate(
        place: u32,
        kind: u32,
        alignment: usize,
        length: u64,
        base: *mut u64,
        image: RawHandle,
        device: RawHandle,
    ) -> Status {
        assert_eq!((place, kind, alignment), (2, 3, 20));
        assert!(!image.is_null() && device.is_null());
        // SAFETY: the caller passes a live base.
        let base = unsafe { base.read() };
        ALLOCATED.lock().unwrap().push((base, length));
        Status::SUCCESS
    }

    unsafe extern "efiapi" fn free(base: u64, length: u64) -> Status {
        let mut allocated = ALLOCATED.lock().unwrap();
        let index = allocated.iter().position(|range| *range == (base, length));
        allocated.remove(index.expect("a range that is allocated"));
        Status::SUCCESS
    }

    unsafe extern "efiapi" fn map(
        count: *mut usize,
        out: *mut *mut MemorySpaceDescriptor,
    ) -> Status {
        let descriptor = |base, memory_type| MemorySpaceDescriptor {
            base,
            length: 1 << 20,
            capabilities: MemoryAttribute::UNCACHEABLE,
            attributes: MemoryAttribute::empty(),
            memory_type,
            image: None,
            device: None,
        };
        let map = [
            descriptor(0, GcdMemoryType::SYSTEM_MEMORY),
            descriptor(1 << 20, GcdMemoryType(77)),
        ];
        // SAFETY: the caller passes live outputs.
        unsafe { count.write(map.len()) };
        // SAFETY: as above.
        unsafe { out.write(mock::hand_over_slice(&map)) };
        Status::SUCCESS
    }

    fn with_table(size: usize, test: impl FnOnce(&mock::Firmware)) {
        let firmware = mock::boot();
        // Services the tests do not use stay null.
        let mut table = core::mem::MaybeUninit::<Table>::zeroed();
        let raw = table.as_mut_ptr();
        // SAFETY: the table is live and not shared yet, here and below.
        unsafe { (*raw).header.signature = SIGNATURE };
        // SAFETY: as above.
        unsafe { (*raw).header.size = size as u32 };
        // SAFETY: as above.
        unsafe { (*raw).allocate_memory_space = allocate };
        // SAFETY: as above.
        unsafe { (*raw).free_memory_space = free };
        // SAFETY: as above.
        unsafe { (*raw).get_memory_space_map = map };
        firmware.publish_table(ConfigurationTable::DXE_SERVICES_GUID, raw.cast());
        test(&firmware);
        assert_eq!(firmware.live_allocations(), 0);
    }

    #[test]
    fn a_range_is_freed_unless_it_is_kept() {
        with_table(size_of::<Table>(), |_| {
            let services = DxeServices::get().unwrap();
            let allocate = |base, alignment| {
                services.allocate_memory_space(
                    GcdAllocate::At(base),
                    GcdMemoryType::MEMORY_MAPPED_IO,
                    alignment,
                    1 << 28,
                    None,
                )
            };
            let range = allocate(1 << 36, 1 << 20).unwrap();
            assert_eq!((range.base(), range.length()), (1 << 36, 1 << 28));
            assert_eq!(ALLOCATED.lock().unwrap().len(), 1);
            drop(range);
            assert!(ALLOCATED.lock().unwrap().is_empty());
            allocate(1 << 36, 1 << 20).unwrap().release().unwrap();
            assert!(ALLOCATED.lock().unwrap().is_empty());
            assert_eq!(allocate(1 << 37, 1 << 20).unwrap().keep(), 1 << 37);
            assert_eq!(ALLOCATED.lock().unwrap().drain(..).count(), 1);
            let error = allocate(0, 3).unwrap_err();
            assert_eq!(error.status(), Status::INVALID_PARAMETER);
        });
    }

    #[test]
    fn the_table_is_not_used_after_boot_services() {
        with_table(size_of::<Table>(), |firmware| {
            let services = DxeServices::get().unwrap();
            let range = services
                .allocate_memory_space(
                    GcdAllocate::At(0),
                    GcdMemoryType::MEMORY_MAPPED_IO,
                    1 << 20,
                    1 << 20,
                    None,
                )
                .unwrap();
            firmware.exit_boot_services();
            let error = services.memory_space_map().unwrap_err();
            assert_eq!(error.status(), Status::UNSUPPORTED);
            drop(range);
            assert_eq!(ALLOCATED.lock().unwrap().drain(..).count(), 1);
        });
    }

    #[test]
    fn the_map_becomes_the_callers() {
        with_table(size_of::<Table>(), |_| {
            let map = DxeServices::get().unwrap().memory_space_map().unwrap();
            assert_eq!(map.len(), 2);
            assert!(map[0].is_free());
            assert_eq!(map[1].memory_type, GcdMemoryType(77));
        });
    }

    #[test]
    fn a_table_that_is_too_short_or_missing_is_refused() {
        let firmware = mock::boot();
        assert_eq!(DxeServices::get().unwrap_err().status(), Status::NOT_FOUND);
        drop(firmware);
        with_table(200 - 8 * 7, |_| {
            let error = DxeServices::get().unwrap_err();
            assert_eq!(error.status(), Status::DEVICE_ERROR);
        });
        let without_last = offset_of!(Table, set_memory_space_capabilities);
        with_table(without_last, |_| {
            let services = DxeServices::get().unwrap();
            // SAFETY: refused.
            let result =
                unsafe { services.set_memory_space_capabilities(0, 1, MemoryAttribute::empty()) };
            assert_eq!(result.unwrap_err().status(), Status::UNSUPPORTED);
        });
    }

    #[test]
    fn the_table_has_the_layout_of_the_specification() {
        let pointer = size_of::<usize>();
        assert_eq!(offset_of!(Table, add_memory_space), 24);
        assert_eq!(offset_of!(Table, get_memory_space_map), 24 + 6 * pointer);
        assert_eq!(offset_of!(Table, get_io_space_map), 24 + 12 * pointer);
        assert_eq!(offset_of!(Table, dispatch), 24 + 13 * pointer);
        assert_eq!(size_of::<Table>(), 24 + 18 * pointer);
        if pointer == 8 {
            assert_eq!(size_of::<MemorySpaceDescriptor>(), 56);
            assert_eq!(size_of::<IoSpaceDescriptor>(), 40);
        }
    }

    #[test]
    fn unknown_types_print_their_number() {
        assert_eq!(
            format!("{:?}", GcdMemoryType::MEMORY_MAPPED_IO),
            "MEMORY_MAPPED_IO"
        );
        assert_eq!(format!("{:?}", GcdMemoryType(9)), "GcdMemoryType(9)");
    }
}
