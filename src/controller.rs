//! Who uses a device, and how to take it from them.
//!
//! `uefi::boot::open_protocol_exclusive` makes the firmware disconnect the drivers of a device but
//! does not tell which they were, and the `uefi` crate has no wrapper of
//! `OpenProtocolInformation`. A program that reprograms a device behind its driver needs both:
//! proof that no driver is left, and the driver back afterwards.

use core::fmt;
use core::mem::ManuallyDrop;
use core::ops::Deref;
use core::ptr::{self, NonNull};

use bitflags::bitflags;
use uefi::boot;
use uefi::proto::ProtocolPointer;
use uefi::{Guid, Handle, Result, Status, StatusExt};

use crate::pool::PoolVec;

/// A protocol that was opened without disturbing the driver that uses it.
///
/// It gives out only shared references, and there may be several for one interface. Nothing is
/// closed when it is dropped, which `GET_PROTOCOL` does not ask for: `CloseProtocol` would end
/// every other use of the interface by the same image, an exclusive one included.
#[repr(transparent)]
pub struct SharedProtocol<P: ?Sized> {
    interface: NonNull<P>,
}

impl<P: ?Sized> SharedProtocol<P> {
    /// The interface, for functions that take a pointer.
    #[must_use]
    pub const fn as_non_null(&self) -> NonNull<P> {
        self.interface
    }
}

impl<P: ?Sized> Deref for SharedProtocol<P> {
    type Target = P;

    fn deref(&self) -> &P {
        // SAFETY: whoever called open_shared promised that the interface stays and is only shared.
        unsafe { self.interface.as_ref() }
    }
}

impl<P: ?Sized> fmt::Debug for SharedProtocol<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharedProtocol")
            .field("interface", &self.interface.cast::<()>())
            .finish()
    }
}

/// Opens a protocol without disturbing the driver that uses it (`GET_PROTOCOL`).
///
/// `uefi::boot::open_protocol_exclusive` is safe because it disconnects every driver first, and
/// they stay disconnected. On a root bridge that stops PCI altogether, the console included.
///
/// This suits protocols whose functions take `&self`, as all in this crate do. Many in the `uefi`
/// crate take `&mut self`, such as `SimpleFileSystem::open_volume`, and have to be opened with
/// `uefi::boot::open_protocol`. For a root bridge there is
/// [`RootBridgeConfig::shared`](crate::pci::RootBridgeConfig::shared).
///
/// # Safety
///
/// While the result is in use
///
/// * the interface must stay installed. Nothing keeps its driver from removing it, for example when
///   somebody disconnects the controller.
/// * this program must not have a mutable reference to it, such as one from a `ScopedProtocol`.
///
/// # Errors
///
/// Whatever `OpenProtocol` returns, `UNSUPPORTED` when the handle lacks the protocol, `DEVICE_ERROR`
/// for a null interface, or `UNSUPPORTED` after `ExitBootServices`.
pub unsafe fn open_shared<P: ProtocolPointer + ?Sized>(
    handle: Handle,
) -> Result<SharedProtocol<P>> {
    const GET_PROTOCOL: u32 = OpenAttributes::GET_PROTOCOL.bits();
    let services = crate::require_boot_services()?;
    let mut interface = ptr::null_mut();
    // SAFETY: boot services are active, and the output is live.
    unsafe {
        (services.open_protocol)(
            handle.as_ptr(),
            &P::GUID,
            &mut interface,
            boot::image_handle().as_ptr(),
            ptr::null_mut(),
            GET_PROTOCOL,
        )
    }
    .to_result()?;
    if interface.is_null() {
        return Err(Status::DEVICE_ERROR.into());
    }
    // SAFETY: the firmware returned the interface for the GUID of P.
    let interface = unsafe { P::mut_ptr_from_ffi(interface) };
    let interface = NonNull::new(interface).ok_or(Status::DEVICE_ERROR)?;
    Ok(SharedProtocol { interface })
}

bitflags! {
    /// How an agent opened a protocol (`EFI_OPEN_PROTOCOL_*`).
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
    pub struct OpenAttributes: u32 {
        /// Through `HandleProtocol`.
        const BY_HANDLE_PROTOCOL = 0x01;
        /// Without registering as a user.
        const GET_PROTOCOL = 0x02;
        /// Only to learn whether the handle has the protocol.
        const TEST_PROTOCOL = 0x04;
        /// By a bus driver for one of its child controllers.
        const BY_CHILD_CONTROLLER = 0x08;
        /// By the driver that manages the controller.
        const BY_DRIVER = 0x10;
        /// With every other driver kept out.
        const EXCLUSIVE = 0x20;
        const _ = !0;
    }
}

/// One user of a protocol interface (`EFI_OPEN_PROTOCOL_INFORMATION_ENTRY`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolUser {
    /// The image or driver binding that opened the protocol.
    pub agent: Option<Handle>,
    /// The controller it was opened for.
    pub controller: Option<Handle>,
    /// How it was opened.
    pub attributes: OpenAttributes,
    /// How many times it was opened this way.
    pub open_count: u32,
}

const _: () = assert!(
    size_of::<ProtocolUser>() == size_of::<uefi_raw::table::boot::OpenProtocolInformationEntry>()
);

/// Lists who has `protocol` open on `handle` (`OpenProtocolInformation`).
///
/// # Errors
///
/// Whatever the firmware returns, `NOT_FOUND` when the handle lacks the protocol, `DEVICE_ERROR`
/// for a null list, or `UNSUPPORTED` after `ExitBootServices`.
pub fn protocol_users(handle: Handle, protocol: &Guid) -> Result<PoolVec<ProtocolUser>> {
    let services = crate::require_boot_services()?;
    let mut entries = ptr::null_mut();
    let mut count = 0;
    // SAFETY: boot services are active, and both outputs are live.
    unsafe {
        (services.open_protocol_information)(handle.as_ptr(), protocol, &mut entries, &mut count)
    }
    .to_result()?;
    match NonNull::new(entries) {
        Some(entries) => {
            // SAFETY: on success the firmware hands over a pool array of `count` entries, which
            // has the layout ProtocolUser declares and no invalid value.
            Ok(unsafe { PoolVec::adopt(entries.cast(), count) })
        }
        None if count == 0 => Ok(PoolVec::new()),
        None => Err(Status::DEVICE_ERROR.into()),
    }
}

/// The drivers that manage `controller` through `protocol`, which are those that opened it
/// `BY_DRIVER`.
///
/// # Errors
///
/// As [`protocol_users`].
pub fn managing_drivers(controller: Handle, protocol: &Guid) -> Result<PoolVec<Handle>> {
    let users = protocol_users(controller, protocol)?;
    PoolVec::try_from_iter(
        users
            .iter()
            .filter(|user| user.attributes.contains(OpenAttributes::BY_DRIVER))
            .filter_map(|user| user.agent),
    )
}

/// A controller whose drivers were disconnected. Dropping it connects them again.
///
/// The firmware then looks for a driver as it does for a new device, so a controller that had none
/// before may get one.
///
/// ```no_run
/// use uefi_extras::controller::DetachedController;
/// use uefi_extras::pci::PciIo;
///
/// # fn main() -> uefi::Result {
/// # let handle = uefi::boot::image_handle();
/// let detached = DetachedController::detach::<PciIo>(handle)?;
/// // Nobody else drives the device here.
/// detached.reattach()?;
/// # Ok(())
/// # }
/// ```
#[must_use = "the drivers are connected again when this is dropped"]
pub struct DetachedController {
    controller: Handle,
}

impl DetachedController {
    /// Disconnects every driver from `controller` and checks that none is left that manages it
    /// through protocol `P`.
    ///
    /// # Errors
    ///
    /// Whatever `DisconnectController` or [`protocol_users`] returns, or `ACCESS_DENIED` when a
    /// driver stayed. The drivers that did leave are connected again first.
    pub fn detach<P: ProtocolPointer + ?Sized>(controller: Handle) -> Result<Self> {
        crate::require_boot_services()?;
        // From here on a failure reconnects what the firmware already disconnected.
        let detached = Self { controller };
        boot::disconnect_controller(controller, None, None)?;
        if managing_drivers(controller, &P::GUID)?.is_empty() {
            Ok(detached)
        } else {
            Err(Status::ACCESS_DENIED.into())
        }
    }

    /// The controller.
    #[must_use]
    pub const fn controller(&self) -> Handle {
        self.controller
    }

    /// Connects the drivers again, and those of the child controllers.
    ///
    /// # Errors
    ///
    /// Whatever `ConnectController` returns. That no driver wants the controller is no error.
    pub fn reattach(self) -> Result {
        ManuallyDrop::new(self).connect()
    }

    fn connect(&self) -> Result {
        crate::require_boot_services()?;
        match boot::connect_controller(self.controller, &[], None, true) {
            Err(error) if error.status() == Status::NOT_FOUND => Ok(()),
            result => result,
        }
    }
}

impl Drop for DetachedController {
    fn drop(&mut self) {
        let _ = self.connect();
    }
}

impl fmt::Debug for DetachedController {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DetachedController")
            .field("controller", &self.controller)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use uefi::Identify;

    use super::*;
    use crate::mock::{self, FakeProtocol};

    #[test]
    fn a_protocol_can_be_shared_more_than_once() {
        let firmware = mock::boot();
        let handle = firmware.install(FakeProtocol::adding(3));
        // SAFETY: the interface stays, and there is no mutable reference to it.
        let first = unsafe { open_shared::<FakeProtocol>(handle) }.unwrap();
        // SAFETY: as above.
        let second = unsafe { open_shared::<FakeProtocol>(handle) }.unwrap();
        assert_eq!(first.as_non_null(), second.as_non_null());
        assert_eq!((first.addend, second.addend), (3, 3));
    }

    #[test]
    fn users_come_back_as_a_list_the_caller_owns() {
        let firmware = mock::boot();
        let device = firmware.install(FakeProtocol::default());
        assert!(
            protocol_users(device, &FakeProtocol::GUID)
                .unwrap()
                .is_empty()
        );
        let driver = firmware.install(FakeProtocol::default());
        firmware.connect(device, driver);
        let users = protocol_users(device, &FakeProtocol::GUID).unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].agent, Some(driver));
        assert_eq!(users[0].controller, Some(device));
        assert_eq!(
            managing_drivers(device, &FakeProtocol::GUID)
                .unwrap()
                .as_slice(),
            [driver]
        );
        drop(users);
        assert_eq!(firmware.live_allocations(), 0);
        // An empty list has no room for an element, so it must not claim any.
        let mut nobody = protocol_users(driver, &FakeProtocol::GUID).unwrap();
        assert_eq!(nobody.capacity(), 0);
        nobody
            .push(ProtocolUser {
                agent: None,
                controller: None,
                attributes: OpenAttributes::empty(),
                open_count: 0,
            })
            .unwrap();
        drop(nobody);
        assert_eq!(firmware.live_allocations(), 0);
        let missing = protocol_users(device, &uefi::guid!("00000000-0000-0000-0000-000000000001"));
        assert_eq!(missing.unwrap_err().status(), Status::NOT_FOUND);
    }

    #[test]
    fn a_detached_controller_gets_its_driver_back() {
        let firmware = mock::boot();
        let device = firmware.install(FakeProtocol::default());
        let driver = firmware.install(FakeProtocol::default());
        firmware.connect(device, driver);
        let detached = DetachedController::detach::<FakeProtocol>(device).unwrap();
        assert!(
            managing_drivers(device, &FakeProtocol::GUID)
                .unwrap()
                .is_empty()
        );
        drop(detached);
        assert_eq!(
            managing_drivers(device, &FakeProtocol::GUID).unwrap().len(),
            1
        );
        DetachedController::detach::<FakeProtocol>(device)
            .unwrap()
            .reattach()
            .unwrap();
        assert_eq!(
            managing_drivers(device, &FakeProtocol::GUID).unwrap().len(),
            1
        );
    }

    #[test]
    fn a_driver_that_stays_is_an_error() {
        let firmware = mock::boot();
        let device = firmware.install(FakeProtocol::default());
        let driver = firmware.install(FakeProtocol::default());
        firmware.connect(device, driver);
        firmware.keep_drivers_connected();
        let error = DetachedController::detach::<FakeProtocol>(device).unwrap_err();
        assert_eq!(error.status(), Status::ACCESS_DENIED);
    }
}
