//! PCI functions: the PCI I/O protocol and what lies in configuration space.
//!
//! The `uefi` crate wraps the root bridge protocol, which addresses the whole hierarchy. The
//! protocol drivers are meant to use, `EFI_PCI_IO_PROTOCOL`, has only raw bindings there. It is
//! [`PciIo`] here.
//!
//! Everything that interprets configuration space works on the [`ConfigSpace`] trait, so it runs
//! the same way through [`PciIo`], through [`RootBridgeConfig`] before any PCI I/O protocol
//! exists, and on a dump of the registers in a test on the host.
//!
//! Register writes are safe functions, as in the `uefi` crate, although a device can be told to
//! overwrite memory. What hands memory to a device is `unsafe`.

mod bar;
mod bridge;
mod capability;
mod config;
mod io;
mod rebar;
mod resource;

pub use bar::{Bar, BarKind, Bars, DecodingDisabled, bars, disable_decoding, measure_bar};
pub use bridge::{BridgeWindows, Window, read_bridge, set_memory_window, set_prefetchable_window};
pub use capability::{
    Capability, ExtendedCapability, capabilities, extended_capabilities, find_capability,
    find_extended_capability,
};
pub use config::{
    ConfigSpace, FunctionHeader, HeaderKind, RootBridgeConfig, RootBridgeFunction, SavedRegisters,
    read_header, register,
};
pub use io::{
    AttributesGuard, BarDescription, BarRegion, DmaBuffer, DmaMapping, DmaOperation, PciIo, Space,
};
pub use rebar::{BarSize, BarSizes, ResizableBar, ResizableBars, resizable_bars};
pub use resource::{AddressSpace, ResourceError, ResourceKind, parse_resources};

/// The attributes of a [`PciIo`], such as `MEMORY` and `BUS_MASTER`.
pub use uefi_raw::protocol::pci::io::PciIoProtocolAttributes;

use core::fmt;
use core::str::FromStr;

use uefi::proto::pci::PciIoAddress;

/// Segment, bus, device and function of a PCI function.
///
/// ```
/// use uefi_extras::pci::PciAddress;
///
/// let address: PciAddress = "0000:00:1f.2".parse().unwrap();
/// assert_eq!(address, PciAddress::new(0, 0, 0x1f, 2).unwrap());
/// assert_eq!(address.to_string(), "0000:00:1f.2");
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PciAddress {
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
}

impl PciAddress {
    /// An address, or `None` when `device` is above 31 or `function` above 7.
    #[must_use]
    pub const fn new(segment: u16, bus: u8, device: u8, function: u8) -> Option<Self> {
        if device > 31 || function > 7 {
            return None;
        }
        Some(Self {
            segment,
            bus,
            device,
            function,
        })
    }

    /// The address a root bridge of `segment` uses, or `None` when it is not one of a function.
    #[must_use]
    pub const fn from_root_bridge(segment: u16, address: PciIoAddress) -> Option<Self> {
        Self::new(segment, address.bus, address.dev, address.fun)
    }

    /// The segment group.
    #[must_use]
    pub const fn segment(self) -> u16 {
        self.segment
    }

    /// The bus within the segment.
    #[must_use]
    pub const fn bus(self) -> u8 {
        self.bus
    }

    /// The device on the bus, 0 to 31.
    #[must_use]
    pub const fn device(self) -> u8 {
        self.device
    }

    /// The function of the device, 0 to 7.
    #[must_use]
    pub const fn function(self) -> u8 {
        self.function
    }

    /// The address without the segment, as the root bridge protocol takes it.
    #[must_use]
    pub const fn root_bridge_address(self) -> PciIoAddress {
        PciIoAddress::new(self.bus, self.device, self.function)
    }

    /// A register as `EFI_PCI_ADDRESS` encodes it for the boot script: offsets below 256 lie in
    /// the low byte, larger ones in the upper half.
    #[must_use]
    pub const fn register(self, offset: u16) -> u64 {
        let function =
            (self.bus as u64) << 24 | (self.device as u64) << 16 | (self.function as u64) << 8;
        if offset < 0x100 {
            function | offset as u64
        } else {
            function | (offset as u64) << 32
        }
    }
}

impl fmt::Display for PciAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:04x}:{:02x}:{:02x}.{:x}",
            self.segment, self.bus, self.device, self.function
        )
    }
}

/// The text is not of the form `0000:00:1f.2` or `00:1f.2`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ParsePciAddressError;

impl fmt::Display for ParsePciAddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("not a PCI address")
    }
}

impl core::error::Error for ParsePciAddressError {}

impl FromStr for PciAddress {
    type Err = ParsePciAddressError;

    fn from_str(text: &str) -> Result<Self, ParsePciAddressError> {
        fn hexadecimal(text: &str, longest: usize) -> Option<u16> {
            let valid = (1..=longest).contains(&text.len())
                && text.bytes().all(|byte| byte.is_ascii_hexdigit());
            valid.then(|| u16::from_str_radix(text, 16).ok()).flatten()
        }
        let parse = || {
            let (rest, function) = text.rsplit_once('.')?;
            let (rest, device) = rest.rsplit_once(':')?;
            let (segment, bus) = rest.rsplit_once(':').unwrap_or(("0", rest));
            Self::new(
                hexadecimal(segment, 4)?,
                hexadecimal(bus, 2)? as u8,
                hexadecimal(device, 2)? as u8,
                hexadecimal(function, 1)? as u8,
            )
        };
        parse().ok_or(ParsePciAddressError)
    }
}

#[cfg(test)]
mod tests {
    use std::string::ToString;

    use super::*;

    #[test]
    fn addresses_are_checked_printed_and_parsed() {
        assert!(PciAddress::new(0, 0, 32, 0).is_none());
        assert!(PciAddress::new(0, 0, 0, 8).is_none());
        let address = PciAddress::new(1, 2, 31, 7).unwrap();
        assert_eq!(address.to_string(), "0001:02:1f.7");
        assert_eq!("0001:02:1f.7".parse(), Ok(address));
        assert_eq!("3:0.1".parse(), Ok(PciAddress::new(0, 3, 0, 1).unwrap()));
        for text in [
            "",
            "1f.2",
            "0:0:20.0",
            "0:0:0.8",
            "0:0:0",
            "+1:0.0",
            "00000:0:0.0",
        ] {
            assert_eq!(
                text.parse::<PciAddress>(),
                Err(ParsePciAddressError),
                "{text}"
            );
        }
    }

    #[test]
    fn registers_are_encoded_as_edk2_does() {
        let address = PciAddress::new(0, 2, 31, 7).unwrap();
        assert_eq!(address.register(0x20), 0x021f_0720);
        assert_eq!(address.register(0xff), 0x021f_07ff);
        assert_eq!(address.register(0x180), 0x0000_0180_021f_0700);
    }
}
