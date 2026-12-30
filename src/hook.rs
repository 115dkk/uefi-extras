//! Replacing one function of a protocol another driver installed.
//!
//! Some firmware events have no event group and no notification. The only way to see them is to
//! put a function of one's own into the protocol through which they pass and to call the original
//! from there. [`ProtocolHook`] does the parts that go wrong: it keeps the original per instance,
//! publishes them before the first replacement can be called, treats an interface that several
//! handles share as one, and refuses to uninstall once somebody else has hooked on top.

use core::fmt;
use core::marker::PhantomData;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use uefi::boot::{self, SearchType};
use uefi::{Identify, Result, Status, StatusExt};

use crate::pool::{PoolBox, PoolVec};

/// One function pointer of protocol `P`, replaced in every instance.
///
/// `F` is the function pointer type. Keep the hook in a `static`, where the replacement finds it.
///
/// ```no_run
/// use core::mem::offset_of;
/// use uefi::proto::unsafe_protocol;
/// use uefi::Status;
/// use uefi_extras::hook::ProtocolHook;
///
/// type Ping = unsafe extern "efiapi" fn(this: *mut Pinger, value: u32) -> Status;
///
/// #[repr(C)]
/// #[unsafe_protocol("5b1f0f6c-6a0e-4a7e-9d4a-0c6c7f0b8a11")]
/// struct Pinger {
///     ping: Ping,
/// }
///
/// // SAFETY: `ping` is a function pointer of type Ping.
/// static PING: ProtocolHook<Pinger, Ping> =
///     unsafe { ProtocolHook::at_offset(offset_of!(Pinger, ping)) };
///
/// unsafe extern "efiapi" fn ping(this: *mut Pinger, value: u32) -> Status {
///     match PING.original(this) {
///         // SAFETY: the arguments are the caller's own.
///         Some(original) => unsafe { original(this, value + 1) },
///         None => Status::NOT_FOUND,
///     }
/// }
///
/// # fn main() -> uefi::Result {
/// // SAFETY: this driver stays resident, and `ping` accepts whatever the original accepts.
/// let instances = unsafe { PING.install(ping) }?;
/// # let _ = instances;
/// # Ok(())
/// # }
/// ```
pub struct ProtocolHook<P, F> {
    offset: usize,
    busy: AtomicBool,
    table: AtomicPtr<Table>,
    types: PhantomData<fn(*const P) -> F>,
}

struct Table {
    replacement: *const (),
    instances: PoolVec<Instance>,
}

#[derive(Clone, Copy)]
struct Instance {
    interface: *const (),
    /// The function pointer inside the interface.
    slot: NonNull<*const ()>,
    original: *const (),
}

impl<P, F: Copy> ProtocolHook<P, F> {
    /// Describes the function pointer at `offset` bytes into `P`, which `offset_of!` yields.
    ///
    /// # Safety
    ///
    /// `P` must have a field of type `F` at `offset`, and `F` must be a function pointer type.
    /// `Option` of one does not qualify: a null function is reported when installing.
    #[must_use]
    pub const unsafe fn at_offset(offset: usize) -> Self {
        assert!(size_of::<F>() == size_of::<*const ()>());
        assert!(offset + size_of::<F>() <= size_of::<P>());
        assert!(offset.is_multiple_of(align_of::<*const ()>()));
        Self {
            offset,
            busy: AtomicBool::new(false),
            table: AtomicPtr::new(ptr::null_mut()),
            types: PhantomData,
        }
    }

    /// Puts `replacement` into every instance of the protocol and returns how many there are.
    /// Instances installed later are not touched.
    ///
    /// The replacement may be called before this function returns. It finds the function it
    /// replaced with [`original`](Self::original).
    ///
    /// # Safety
    ///
    /// * `replacement` must be a valid implementation of the protocol function.
    /// * The image must stay in memory until [`uninstall`](Self::uninstall) succeeds. A driver
    ///   that stays resident need not uninstall.
    /// * The drivers that own the instances must stay loaded as long, as they do for a protocol
    ///   the platform itself needs.
    ///
    /// # Errors
    ///
    /// `ALREADY_STARTED` when installed, `NOT_FOUND` without an instance, `DEVICE_ERROR` when an
    /// instance has a null function, or whatever the boot services used return. Nothing is
    /// replaced then.
    pub unsafe fn install(&self, replacement: F) -> Result<usize>
    where
        P: Identify,
    {
        let services = crate::require_boot_services()?;
        let _claim = self.claim()?;
        if !self.table.load(Ordering::Acquire).is_null() {
            return Err(Status::ALREADY_STARTED.into());
        }
        let mut instances = PoolVec::new();
        for &handle in boot::locate_handle_buffer(SearchType::ByProtocol(&P::GUID))?.iter() {
            let mut interface = ptr::null_mut();
            // The raw service, because a reference to the interface would claim that nobody else
            // writes to it.
            // SAFETY: boot services are active, and the output is live.
            unsafe { (services.handle_protocol)(handle.as_ptr(), &P::GUID, &mut interface) }
                .to_result()?;
            if interface.is_null() {
                return Err(Status::DEVICE_ERROR.into());
            }
            if instances
                .iter()
                .any(|known: &Instance| known.interface == interface.cast())
            {
                continue;
            }
            // SAFETY: at_offset proved that the field lies inside P.
            let slot = unsafe { interface.byte_add(self.offset) }.cast::<*const ()>();
            // SAFETY: a function pointer is as large and as aligned as a data pointer here, and
            // the instance is live.
            let original = unsafe { slot.read() };
            if original.is_null() {
                return Err(Status::DEVICE_ERROR.into());
            }
            instances.push(Instance {
                interface: interface.cast(),
                slot: NonNull::new(slot).ok_or(Status::DEVICE_ERROR)?,
                original,
            })?;
        }
        let count = instances.len();
        let replacement = to_raw(replacement);
        let table = PoolBox::new(Table {
            replacement,
            instances,
        })?
        .into_raw();
        // The replacement can be called as soon as it is in place, so the originals come first.
        self.table.store(table.as_ptr(), Ordering::Release);
        // SAFETY: only uninstall frees the table, and the claim keeps it out.
        for instance in &unsafe { table.as_ref() }.instances {
            // SAFETY: the instance is live, as the caller guarantees.
            unsafe { instance.slot.write(replacement) };
        }
        Ok(count)
    }

    /// The function that `interface` had before, to be called from the replacement.
    pub fn original(&self, interface: *const P) -> Option<F> {
        // SAFETY: a table stays valid until uninstall, whose caller guarantees that this function
        // does not run meanwhile.
        let table = unsafe { self.table.load(Ordering::Acquire).as_ref() }?;
        let instance = table
            .instances
            .iter()
            .find(|instance| instance.interface == interface.cast())?;
        // SAFETY: the pointer was read from a field of type F and is not null.
        Some(unsafe { from_raw(instance.original) })
    }

    /// Puts the originals back.
    ///
    /// # Safety
    ///
    /// No call of the replacement or of [`original`](Self::original) may be running, not even
    /// further up the call stack or in code that a callback interrupted.
    ///
    /// # Errors
    ///
    /// `NOT_STARTED` when not installed, or `ACCESS_DENIED` when an instance no longer holds the
    /// replacement, because somebody hooked it later and still calls the replacement. Nothing is
    /// changed then, and the image must stay loaded.
    pub unsafe fn uninstall(&self) -> Result {
        crate::require_boot_services()?;
        let _claim = self.claim()?;
        let table = NonNull::new(self.table.load(Ordering::Acquire)).ok_or(Status::NOT_STARTED)?;
        // SAFETY: only this function frees the table, and the claim admits one caller.
        let contents = unsafe { table.as_ref() };
        for instance in &contents.instances {
            // SAFETY: the instance is live, as the caller of install guaranteed.
            if unsafe { instance.slot.read() } != contents.replacement {
                return Err(Status::ACCESS_DENIED.into());
            }
        }
        for instance in &contents.instances {
            // SAFETY: as above.
            unsafe { instance.slot.write(instance.original) };
        }
        self.table.store(ptr::null_mut(), Ordering::Release);
        // SAFETY: the table came from a PoolBox, and nobody can reach it any more.
        drop(unsafe { PoolBox::from_raw(table) });
        Ok(())
    }

    fn claim(&self) -> Result<Claim<'_>> {
        self.busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| Status::ACCESS_DENIED)?;
        Ok(Claim(&self.busy))
    }
}

struct Claim<'a>(&'a AtomicBool);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn to_raw<F: Copy>(function: F) -> *const () {
    const { assert!(size_of::<F>() == size_of::<*const ()>()) };
    // SAFETY: F is a function pointer, as at_offset requires, and the sizes match.
    unsafe { core::mem::transmute_copy(&function) }
}

/// # Safety
///
/// `function` must be a valid value of the function pointer type `F`.
unsafe fn from_raw<F: Copy>(function: *const ()) -> F {
    const { assert!(size_of::<F>() == size_of::<*const ()>()) };
    // SAFETY: guaranteed by the caller, and the sizes match.
    unsafe { core::mem::transmute_copy(&function) }
}

impl<P, F> fmt::Debug for ProtocolHook<P, F> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtocolHook")
            .field("offset", &self.offset)
            .field("installed", &!self.table.load(Ordering::Relaxed).is_null())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use core::mem::offset_of;

    use super::*;
    use crate::mock::{self, FakeFunction, FakeProtocol};

    // SAFETY: `function` is a function pointer of type FakeFunction.
    static HOOK: ProtocolHook<FakeProtocol, FakeFunction> =
        unsafe { ProtocolHook::at_offset(offset_of!(FakeProtocol, function)) };

    unsafe extern "efiapi" fn add_hundred(this: *mut FakeProtocol, value: u32) -> u32 {
        let original = HOOK.original(this).expect("a hooked instance");
        // SAFETY: the arguments are the caller's own.
        100 + unsafe { original(this, value) }
    }

    unsafe extern "efiapi" fn intruder(_this: *mut FakeProtocol, _value: u32) -> u32 {
        7
    }

    #[test]
    fn every_instance_is_hooked_once_and_restored() {
        let firmware = mock::boot();
        // SAFETY: the test uninstalls before it ends.
        let missing = unsafe { HOOK.install(add_hundred) };
        assert_eq!(missing.unwrap_err().status(), Status::NOT_FOUND);

        let first = firmware.install(FakeProtocol::adding(1));
        let second = firmware.install(FakeProtocol::adding(2));
        firmware.install_shared(first);
        // SAFETY: the test uninstalls before it ends.
        assert_eq!(unsafe { HOOK.install(add_hundred) }.unwrap(), 2);
        assert_eq!(firmware.call(first, 10), 111);
        assert_eq!(firmware.call(second, 10), 112);

        // SAFETY: refused.
        let again = unsafe { HOOK.install(add_hundred) };
        assert_eq!(again.unwrap_err().status(), Status::ALREADY_STARTED);

        let hooked = firmware.replace_function(second, intruder);
        // SAFETY: no replacement runs.
        let refused = unsafe { HOOK.uninstall() };
        assert_eq!(refused.unwrap_err().status(), Status::ACCESS_DENIED);
        assert_eq!(firmware.call(first, 10), 111);
        firmware.replace_function(second, hooked);

        // SAFETY: no replacement runs.
        unsafe { HOOK.uninstall() }.unwrap();
        assert_eq!(firmware.call(first, 10), 11);
        assert_eq!(firmware.call(second, 10), 12);
        assert_eq!(firmware.live_allocations(), 0);
        // SAFETY: refused.
        let again = unsafe { HOOK.uninstall() };
        assert_eq!(again.unwrap_err().status(), Status::NOT_STARTED);
    }
}
