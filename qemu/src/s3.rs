//! Suspends the machine. What happens on resume is in `s3_script.rs`.

use core::arch::asm;
use core::ffi::c_void;
use core::ptr;
use core::time::Duration;

use uefi::boot;
use uefi::{Result, Status};
use uefi_extras::pci::ConfigSpace;
use uefi_raw::table::configuration::ConfigurationTable;

use crate::report::Report;

/// The PM1a control register where EDK II puts it on Q35.
const PM1A_CONTROL: u16 = 0x604;
/// `SLP_EN` with the sleep type QEMU's `_S3` object names.
const SLEEP: u16 = 0x2000 | 1 << 10;
/// Registers of the educational device that the script writes.
const SCRATCH: u16 = 0xc0;

/// Returns only when something went wrong.
pub fn suspend() -> uefi::Error {
    match prepare() {
        Err(error) => error,
        Ok(()) => {
            // SAFETY: this puts the machine to sleep, after which nothing here runs any more.
            unsafe {
                asm!("out dx, ax", in("dx") PM1A_CONTROL, in("ax") SLEEP, options(nomem, nostack));
            };
            boot::stall(Duration::from_secs(10));
            Status::TIMEOUT.into()
        }
    }
}

fn prepare() -> Result {
    // What the registers hold after the resume shall come from the script.
    let device = crate::pci::edu()?;
    for index in 0..3 {
        device.write_u32(SCRATCH + index * 4, u32::from_le_bytes(*b"FAIL"))?;
    }
    let page = Report::read()?.waking_page;
    assert_ne!(page, 0, "the driver recorded no script");
    set_waking_vector(page)
}

/// Reads a value from an ACPI table in memory.
///
/// # Safety
///
/// `address` plus `offset` must lie in an ACPI table and hold a `T`.
unsafe fn read<T: Copy>(address: u64, offset: usize) -> T {
    let table = ptr::with_exposed_provenance::<u8>(address as usize);
    // SAFETY: guaranteed by the caller.
    unsafe { table.wrapping_add(offset).cast::<T>().read_unaligned() }
}

/// Follows RSDP, XSDT and FADT to the FACS and writes its 32-bit waking vector.
fn set_waking_vector(vector: u64) -> Result {
    let rsdp = uefi::system::with_config_table(|tables| {
        tables
            .iter()
            .find(|table| table.guid == ConfigurationTable::ACPI2_GUID)
            .map(|table| table.address.expose_provenance() as u64)
    })
    .ok_or(Status::NOT_FOUND)?;
    // SAFETY: an ACPI 2.0 RSDP holds the address of the XSDT at 24.
    let xsdt: u64 = unsafe { read(rsdp, 24) };
    // SAFETY: every table holds its length at 4.
    let length: u32 = unsafe { read(xsdt, 4) };
    let facs = (36..length as usize)
        .step_by(8)
        // SAFETY: the entries of the XSDT follow its header.
        .map(|entry| unsafe { read::<u64>(xsdt, entry) })
        // SAFETY: each entry is the address of a table that starts with its signature.
        .find(|table| unsafe { read::<[u8; 4]>(*table, 0) } == *b"FACP")
        // SAFETY: the FADT holds the address of the FACS at 132 and a 32-bit one at 36.
        .map(|fadt| match unsafe { read::<u64>(fadt, 132) } {
            // SAFETY: as above.
            0 => u64::from(unsafe { read::<u32>(fadt, 36) }),
            facs => facs,
        })
        .ok_or(Status::NOT_FOUND)?;
    // SAFETY: the FACS starts with its signature.
    assert_eq!(unsafe { read::<[u8; 4]>(facs, 0) }, *b"FACS");
    let facs: *mut c_void = ptr::with_exposed_provenance_mut(facs as usize);
    // SAFETY: the FACS holds the 64-bit field of the waking vector at 24.
    unsafe {
        facs.wrapping_byte_add(24)
            .cast::<u64>()
            .write_volatile(vector)
    };
    Ok(())
}
