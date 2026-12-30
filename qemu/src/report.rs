//! What the driver in the firmware tells the program that is booted later, in a variable.

use uefi::runtime::{self, VariableAttributes, VariableVendor};
use uefi::{CStr16, Result, cstr16, guid};

const NAME: &CStr16 = cstr16!("UefiExtrasReport");
const VENDOR: VariableVendor = VariableVendor(guid!("0a3a1f3e-5c5b-4c61-8d6d-3f2a7b1c4d03"));

#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// How many functions were announced before their BARs were probed.
    pub controllers: u64,
    /// How many of them already had a PCI I/O protocol, or were announced too late otherwise.
    pub late: u64,
    /// The page with the waking code, or zero.
    pub waking_page: u64,
}

impl Report {
    #[allow(dead_code, reason = "only the driver writes the report")]
    pub fn publish(&self) -> Result {
        let mut bytes = [0; 24];
        let values = [self.controllers, self.late, self.waking_page];
        for (chunk, value) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(values) {
            *chunk = value.to_le_bytes();
        }
        runtime::set_variable(
            NAME,
            &VENDOR,
            VariableAttributes::BOOTSERVICE_ACCESS,
            &bytes,
        )
    }

    #[allow(dead_code, reason = "only the program reads the report")]
    pub fn read() -> Result<Self> {
        let (bytes, _) = uefi_extras::variable::read(NAME, &VENDOR, 24)?;
        let (values, _) = bytes.as_chunks::<8>();
        Ok(Self {
            controllers: u64::from_le_bytes(values[0]),
            late: u64::from_le_bytes(values[1]),
            waking_page: u64::from_le_bytes(values[2]),
        })
    }
}
