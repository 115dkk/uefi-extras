#![no_std]
#![doc = include_str!("../README.md")]

#[cfg(test)]
extern crate std;

pub mod controller;
pub mod dxe;
pub mod event;
pub mod hook;
pub mod host_bridge;
pub mod load_option;
#[cfg(test)]
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    reason = "the mock is no example"
)]
mod mock;
pub mod pages;
pub mod pci;
pub mod pool;
pub mod s3;
pub mod sync;
pub mod tpl;
mod unit;
pub mod variable;

/// The version of `uefi` whose types appear in this crate's functions.
pub use uefi;
/// The version of `uefi-raw` whose types appear in this crate's functions.
pub use uefi_raw;
pub use unit::{ConfigUnit, RegisterUnit};

use core::time::Duration;

use uefi::{Result, Status};
use uefi_raw::table::boot::BootServices;

/// The alignment `AllocatePool` guarantees.
pub const POOL_ALIGNMENT: usize = 8;

/// The boot services, or `UNSUPPORTED` once `ExitBootServices` has ended them. The functions of
/// the `uefi` crate panic then.
///
/// The reference is for the next call only, although nothing expresses that.
fn require_boot_services() -> Result<&'static BootServices> {
    let table = uefi::table::system_table_raw().ok_or(Status::UNSUPPORTED)?;
    // SAFETY: the global pointer is that of the system table.
    let services = unsafe { (*table.as_ptr()).boot_services };
    // SAFETY: the firmware clears the pointer when the services end.
    unsafe { services.as_ref() }.ok_or_else(|| Status::UNSUPPORTED.into())
}

/// A duration in the unit of the poll functions, rounded up.
fn hundred_nanoseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos().div_ceil(100)).unwrap_or(u64::MAX)
}
