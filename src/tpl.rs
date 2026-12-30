//! Task priority levels.
//!
//! UEFI runs one task on one processor. What can interrupt it is a notification function of an
//! event whose level is above the current one. Raising the level is therefore how code excludes a
//! callback, and `uefi::boot::raise_tpl` is `unsafe` because its guards must be dropped in reverse
//! order and because raising to a lower level is undefined. [`with_raised`] has neither trap: a
//! closure ends in the right order, and the current level is checked first.

use uefi::boot::{self, Tpl};
use uefi::{Result, Status};

/// A level at which notification functions run, and to which it is useful to raise.
///
/// EDK II lets `CreateEvent` use no other level for a notification, so [`Notify`](Self::Notify)
/// excludes every callback but those of the firmware core itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum NotifyTpl {
    /// `TPL_CALLBACK`, where most notification functions run.
    Callback,
    /// `TPL_NOTIFY`, above which almost no boot service may be called.
    Notify,
}

impl NotifyTpl {
    /// The level as the `uefi` crate names it.
    #[must_use]
    pub const fn tpl(self) -> Tpl {
        match self {
            Self::Callback => Tpl::CALLBACK,
            Self::Notify => Tpl::NOTIFY,
        }
    }
}

/// The current task priority level.
///
/// UEFI has no service that only reports it, so this raises to `TPL_HIGH_LEVEL`, which every task
/// may do, and restores what that returned.
///
/// # Panics
///
/// After `ExitBootServices`.
#[must_use]
pub fn current() -> Tpl {
    // SAFETY: TPL_HIGH_LEVEL is never below the current level, and the guard is dropped at once.
    let raised = unsafe { boot::raise_tpl(Tpl::HIGH_LEVEL) };
    raised.old_tpl()
}

/// Runs `operation` at `level` and restores the level that was current before.
///
/// Inside, only services the specification allows at `level` may be called. No boot service that
/// waits, loads an image or accesses a file may be called at [`NotifyTpl::Notify`].
///
/// # Errors
///
/// `ACCESS_DENIED` when the current level is above `level`. `operation` does not run then.
/// `UNSUPPORTED` after `ExitBootServices`.
pub fn with_raised<R>(level: NotifyTpl, operation: impl FnOnce() -> R) -> Result<R> {
    crate::require_boot_services()?;
    if current() > level.tpl() {
        return Err(Status::ACCESS_DENIED.into());
    }
    // SAFETY: `level` is not below the current one, and the guard ends with this function, after
    // every guard that `operation` created.
    let _raised = unsafe { boot::raise_tpl(level.tpl()) };
    Ok(operation())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock;

    #[test]
    fn the_level_is_raised_and_restored_around_the_closure() {
        let _firmware = mock::boot();
        assert_eq!(current(), Tpl::APPLICATION);
        let inner = with_raised(NotifyTpl::Callback, || {
            assert_eq!(current(), Tpl::CALLBACK);
            with_raised(NotifyTpl::Notify, current).unwrap()
        });
        assert_eq!(inner.unwrap(), Tpl::NOTIFY);
        assert_eq!(current(), Tpl::APPLICATION);
    }

    #[test]
    fn raising_to_a_lower_level_is_refused() {
        let _firmware = mock::boot();
        with_raised(NotifyTpl::Notify, || {
            let refused = with_raised(NotifyTpl::Callback, || unreachable!());
            assert_eq!(refused.unwrap_err().status(), Status::ACCESS_DENIED);
            assert_eq!(current(), Tpl::NOTIFY);
        })
        .unwrap();
    }

    #[test]
    fn after_boot_services_there_is_no_level() {
        let firmware = mock::boot();
        firmware.exit_boot_services();
        let result = with_raised(NotifyTpl::Callback, || ());
        assert_eq!(result.unwrap_err().status(), Status::UNSUPPORTED);
    }
}
