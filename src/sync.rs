//! State in a `static` that firmware callbacks may reach.
//!
//! A driver keeps its state in a `static`, because a callback gets no other way to it. The
//! firmware may enter the same callback again while it runs, and an event notification may
//! interrupt the code that holds the state. A spin lock deadlocks in both cases, for the
//! interrupted code never runs again. The cells here refuse instead:
//!
//! * [`ExclusiveCell`] hands out the value to one user at a time and reports [`Busy`] to a second.
//! * [`TplCell`] also raises the task priority level, so that a callback waits until the value is
//!   free and does not lose its turn.
//! * [`BspOnly`] lets either hold a value that is not `Send`, such as a `Handle`.

use core::cell::UnsafeCell;
use core::fmt;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::tpl::{self, NotifyTpl};

/// The value is in use further down the call stack, or by code this callback interrupted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Busy;

impl fmt::Display for Busy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the value is already in use")
    }
}

impl core::error::Error for Busy {}

/// Exclusive access to a value in a `static` without a lock that could deadlock.
///
/// ```
/// use uefi_extras::sync::{Busy, ExclusiveCell};
///
/// static VISITS: ExclusiveCell<u32> = ExclusiveCell::new(0);
///
/// VISITS
///     .try_with(|visits| {
///         *visits += 1;
///         assert_eq!(VISITS.try_with(|_| ()), Err(Busy));
///     })
///     .unwrap();
/// ```
pub struct ExclusiveCell<T: ?Sized> {
    occupied: AtomicBool,
    value: UnsafeCell<T>,
}

impl<T> ExclusiveCell<T> {
    /// Wraps a value.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self {
            occupied: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Takes the value out.
    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }
}

impl<T: ?Sized> ExclusiveCell<T> {
    /// Claims the value until the guard is dropped.
    ///
    /// # Errors
    ///
    /// [`Busy`] while another guard or closure has it.
    pub fn try_lock(&self) -> Result<ExclusiveGuard<'_, T>, Busy> {
        self.occupied
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| Busy)?;
        Ok(ExclusiveGuard { cell: self })
    }

    /// Runs `operation` on the value.
    ///
    /// # Errors
    ///
    /// [`Busy`] while another guard or closure has the value. `operation` does not run then.
    pub fn try_with<R>(&self, operation: impl FnOnce(&mut T) -> R) -> Result<R, Busy> {
        self.try_lock().map(|mut value| operation(&mut value))
    }

    /// The value, when the borrow already proves nobody else uses it.
    pub const fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }
}

// SAFETY: the claim admits one user at a time, so sharing the cell only moves access to T.
unsafe impl<T: ?Sized + Send> Sync for ExclusiveCell<T> {}

impl<T: ?Sized> fmt::Debug for ExclusiveCell<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExclusiveCell")
            .field("occupied", &self.occupied.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// Access to the value of an [`ExclusiveCell`].
#[must_use = "the value is free again when the guard is dropped"]
pub struct ExclusiveGuard<'a, T: ?Sized> {
    cell: &'a ExclusiveCell<T>,
}

impl<T: ?Sized> Deref for ExclusiveGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the guard holds the only claim.
        unsafe { &*self.cell.value.get() }
    }
}

impl<T: ?Sized> DerefMut for ExclusiveGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds the only claim and is borrowed exclusively.
        unsafe { &mut *self.cell.value.get() }
    }
}

impl<T: ?Sized> Drop for ExclusiveGuard<'_, T> {
    fn drop(&mut self) {
        self.cell.occupied.store(false, Ordering::Release);
    }
}

// SAFETY: a shared guard gives out only &T.
unsafe impl<T: ?Sized + Sync> Sync for ExclusiveGuard<'_, T> {}

impl<T: ?Sized + fmt::Debug> fmt::Debug for ExclusiveGuard<'_, T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        (**self).fmt(formatter)
    }
}

/// A value shared between ordinary code and event callbacks.
///
/// While the value is in use the task priority level is at the ceiling, so a callback at or below
/// it starts only afterwards. That is what `EfiAcquireLock` does in EDK II.
///
/// ```no_run
/// use uefi_extras::sync::TplCell;
/// use uefi_extras::tpl::NotifyTpl;
///
/// static TICKS: TplCell<u64> = TplCell::new(NotifyTpl::Callback, 0);
///
/// // In a timer callback at TPL_CALLBACK, and in the main task:
/// TICKS.with(|ticks| *ticks += 1).unwrap();
/// ```
pub struct TplCell<T: ?Sized> {
    ceiling: NotifyTpl,
    cell: ExclusiveCell<T>,
}

/// Why a [`TplCell`] did not give access.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum TplCellError {
    /// The caller runs above the ceiling. Create the cell with a higher one.
    AboveCeiling,
    /// The caller is already inside the closure of the same cell.
    Busy,
}

impl fmt::Display for TplCellError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AboveCeiling => {
                formatter.write_str("the task priority level is above the ceiling of the value")
            }
            Self::Busy => Busy.fmt(formatter),
        }
    }
}

impl core::error::Error for TplCellError {}

impl<T> TplCell<T> {
    /// Wraps a value that callbacks at levels up to `ceiling` use.
    #[must_use]
    pub const fn new(ceiling: NotifyTpl, value: T) -> Self {
        Self {
            ceiling,
            cell: ExclusiveCell::new(value),
        }
    }

    /// Takes the value out.
    pub fn into_inner(self) -> T {
        self.cell.into_inner()
    }
}

impl<T: ?Sized> TplCell<T> {
    /// Runs `operation` on the value at the ceiling level. After `ExitBootServices` no callback is
    /// left to exclude and the level does not change.
    ///
    /// # Errors
    ///
    /// [`TplCellError`]. `operation` does not run then.
    pub fn with<R>(&self, operation: impl FnOnce(&mut T) -> R) -> Result<R, TplCellError> {
        if crate::require_boot_services().is_err() {
            return self
                .cell
                .try_with(operation)
                .map_err(|Busy| TplCellError::Busy);
        }
        tpl::with_raised(self.ceiling, || self.cell.try_with(operation))
            .map_err(|_| TplCellError::AboveCeiling)?
            .map_err(|Busy| TplCellError::Busy)
    }

    /// The value, when the borrow already proves nobody else uses it.
    pub const fn get_mut(&mut self) -> &mut T {
        self.cell.get_mut()
    }
}

impl<T: ?Sized> fmt::Debug for TplCell<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TplCell")
            .field("ceiling", &self.ceiling)
            .field("cell", &&self.cell)
            .finish()
    }
}

/// A value that only the bootstrap processor touches.
///
/// `Handle`, `Event` and `ScopedProtocol` are not `Send`, so a `static` cell cannot hold them. In
/// UEFI everything except a procedure started through the MP services protocol runs on the
/// bootstrap processor, which is what makes the promise of [`new`](Self::new) easy to keep.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
#[repr(transparent)]
pub struct BspOnly<T>(T);

impl<T> BspOnly<T> {
    /// Wraps a value.
    ///
    /// # Safety
    ///
    /// Only the bootstrap processor may use, move or drop the value.
    #[must_use]
    pub const unsafe fn new(value: T) -> Self {
        Self(value)
    }

    /// Takes the value out.
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for BspOnly<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for BspOnly<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

// SAFETY: whoever called new promised that the value never reaches another processor.
unsafe impl<T> Send for BspOnly<T> {}
// SAFETY: as above.
unsafe impl<T> Sync for BspOnly<T> {}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use uefi::boot::Tpl;

    use super::*;
    use crate::mock;

    #[test]
    fn a_nested_access_is_refused_and_a_later_one_admitted() {
        let cell = ExclusiveCell::new(1_u32);
        cell.try_with(|value| {
            assert_eq!(cell.try_with(|_| ()), Err(Busy));
            assert!(cell.try_lock().is_err());
            *value = 2;
        })
        .unwrap();
        assert_eq!(*cell.try_lock().unwrap(), 2);
        assert_eq!(cell.into_inner(), 2);
    }

    #[test]
    fn a_panicking_operation_releases_the_claim() {
        let cell = ExclusiveCell::new(1_u32);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = cell.try_with::<()>(|_| panic!("injected"));
        }));
        assert!(result.is_err());
        assert_eq!(cell.try_with(|value| *value), Ok(1));
    }

    #[test]
    fn threads_never_share_the_value() {
        static CELL: ExclusiveCell<u32> = ExclusiveCell::new(0);
        let done: u32 = std::thread::scope(|scope| {
            let workers = [(); 4].map(|()| {
                scope.spawn(|| {
                    (0..100)
                        .filter(|_| CELL.try_with(|value| *value += 1).is_ok())
                        .count() as u32
                })
            });
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .sum()
        });
        assert_eq!(CELL.try_with(|value| *value), Ok(done));
    }

    #[test]
    fn a_tpl_cell_holds_the_ceiling_while_in_use() {
        let _firmware = mock::boot();
        let cell = TplCell::new(NotifyTpl::Callback, 1_u32);
        cell.with(|value| {
            *value += 1;
            assert_eq!(tpl::current(), Tpl::CALLBACK);
            assert_eq!(cell.with(|_| ()), Err(TplCellError::Busy));
            assert_eq!(tpl::current(), Tpl::CALLBACK);
        })
        .unwrap();
        assert_eq!(tpl::current(), Tpl::APPLICATION);
        tpl::with_raised(NotifyTpl::Notify, || {
            assert_eq!(cell.with(|_| ()), Err(TplCellError::AboveCeiling));
        })
        .unwrap();
        assert_eq!(cell.into_inner(), 2);
    }

    #[test]
    fn a_tpl_cell_works_after_boot_services() {
        let firmware = mock::boot();
        firmware.exit_boot_services();
        let cell = TplCell::new(NotifyTpl::Notify, 5_u32);
        assert_eq!(cell.with(|value| *value), Ok(5));
    }

    #[test]
    fn bsp_only_makes_a_pointer_fit_for_a_static() {
        static CELL: ExclusiveCell<BspOnly<Option<*mut u8>>> =
            // SAFETY: only this test uses the value.
            ExclusiveCell::new(unsafe { BspOnly::new(None) });
        CELL.try_with(|pointer| **pointer = Some(core::ptr::null_mut()))
            .unwrap();
        assert!(CELL.try_with(|pointer| pointer.is_some()).unwrap());
    }
}
