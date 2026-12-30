use core::fmt;

use uefi::{Result, Status};

use super::capability::find_extended_capability;
use super::config::{ConfigSpace, register};

const RESIZABLE_BAR: u16 = 0x15;
const CONTROL_BAR: u32 = 0x7;
const CONTROL_SIZE: u32 = 0x3f00;
const CONTROL_SIZE_SHIFT: u32 = 8;

/// A size a resizable BAR can have: a power of two from 1 MiB on.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BarSize(u8);

impl BarSize {
    /// 8 EiB, the largest size the capability can express.
    pub const MAX: Self = Self(43);

    /// The size of this many bytes, if it is one the capability can express.
    ///
    /// ```
    /// use uefi_extras::pci::BarSize;
    ///
    /// let size = BarSize::from_bytes(16 << 30).unwrap();
    /// assert_eq!(size.exponent(), 14);
    /// assert_eq!(size.to_string(), "16 GiB");
    /// assert!(BarSize::from_bytes(3 << 20).is_none());
    /// ```
    #[must_use]
    pub const fn from_bytes(bytes: u64) -> Option<Self> {
        if bytes.is_power_of_two() && bytes >= 1 << 20 {
            Some(Self((bytes.trailing_zeros() - 20) as u8))
        } else {
            None
        }
    }

    /// The size `2^exponent` MiB, as the registers encode it.
    #[must_use]
    pub const fn from_exponent(exponent: u8) -> Option<Self> {
        if exponent <= Self::MAX.0 {
            Some(Self(exponent))
        } else {
            None
        }
    }

    /// The register encoding, the logarithm of the size in MiB.
    #[must_use]
    pub const fn exponent(self) -> u8 {
        self.0
    }

    /// The size in bytes.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        1 << (20 + self.0)
    }
}

impl fmt::Display for BarSize {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let units = ["MiB", "GiB", "TiB", "PiB", "EiB"];
        let unit = units[usize::from(self.0 / 10)];
        write!(formatter, "{} {unit}", 1_u32 << (self.0 % 10))
    }
}

/// A set of [`BarSize`]s.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct BarSizes(u64);

impl BarSizes {
    /// Whether the set contains a size.
    #[must_use]
    pub const fn contains(self, size: BarSize) -> bool {
        self.0 >> size.0 & 1 != 0
    }

    /// The sizes from the smallest to the largest.
    pub fn iter(self) -> impl DoubleEndedIterator<Item = BarSize> {
        (0..=BarSize::MAX.0)
            .map(BarSize)
            .filter(move |size| self.contains(*size))
    }

    /// The largest size.
    #[must_use]
    pub fn largest(self) -> Option<BarSize> {
        self.iter().next_back()
    }
}

/// One BAR the Resizable BAR capability of a function covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ResizableBar {
    /// Offset of the capability register of this BAR. The control register follows it.
    offset: u16,
    register: u8,
}

/// The BARs of one function that can change their size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResizableBars {
    bars: [Option<ResizableBar>; 6],
}

impl ResizableBars {
    /// The resizable BARs in the order of the capability.
    pub fn iter(&self) -> impl Iterator<Item = &ResizableBar> {
        self.bars.iter().flatten()
    }

    /// The resizable BAR that starts at this base address register.
    #[must_use]
    pub fn at_register(&self, register: u8) -> Option<&ResizableBar> {
        self.iter().find(|bar| bar.register == register)
    }
}

impl IntoIterator for ResizableBars {
    type Item = ResizableBar;
    type IntoIter = core::iter::Flatten<core::array::IntoIter<Option<ResizableBar>, 6>>;

    fn into_iter(self) -> Self::IntoIter {
        self.bars.into_iter().flatten()
    }
}

/// Reads the Resizable BAR capability of a function. There are no BARs when it has none.
///
/// # Errors
///
/// Whatever the [`ConfigSpace`] returns, or `DEVICE_ERROR` when the capability is malformed.
pub fn resizable_bars(config: &(impl ConfigSpace + ?Sized)) -> Result<ResizableBars> {
    let mut bars = [None; 6];
    if let Some(capability) = find_extended_capability(config, RESIZABLE_BAR)? {
        let count = config.read_u32(capability + 8)? >> 5 & 7;
        if count == 0 || count > 6 {
            return Err(Status::DEVICE_ERROR.into());
        }
        for (entry, slot) in (0..count as u16).zip(&mut bars) {
            let offset = capability + 4 + entry * 8;
            let register = (config.read_u32(offset + 4)? & CONTROL_BAR) as u8;
            if register > 5 {
                return Err(Status::DEVICE_ERROR.into());
            }
            *slot = Some(ResizableBar { offset, register });
        }
    }
    Ok(ResizableBars { bars })
}

impl ResizableBar {
    /// Which base address register this is, as [`Bar::register`](super::Bar::register) counts.
    #[must_use]
    pub const fn register(&self) -> u8 {
        self.register
    }

    /// The sizes the device supports.
    ///
    /// # Errors
    ///
    /// Whatever the [`ConfigSpace`] returns.
    pub fn supported_sizes(&self, config: &(impl ConfigSpace + ?Sized)) -> Result<BarSizes> {
        // Bits 4 to 31 stand for 1 MiB to 128 TiB, and the upper half of the control register for
        // 256 TiB to 8 EiB.
        let low = config.read_u32(self.offset)? >> 4;
        let high = config.read_u32(self.offset + 4)? >> 16;
        Ok(BarSizes(u64::from(low) | u64::from(high) << 28))
    }

    /// The size the BAR has.
    ///
    /// # Errors
    ///
    /// Whatever the [`ConfigSpace`] returns, or `DEVICE_ERROR` for a reserved encoding.
    pub fn size(&self, config: &(impl ConfigSpace + ?Sized)) -> Result<BarSize> {
        let control = config.read_u32(self.offset + 4)?;
        BarSize::from_exponent(((control & CONTROL_SIZE) >> CONTROL_SIZE_SHIFT) as u8)
            .ok_or_else(|| Status::DEVICE_ERROR.into())
    }

    /// Changes the size of the BAR.
    ///
    /// The address in the BAR is undefined afterwards. Assign one that fits the new size, and see
    /// that every bridge above forwards it, before decoding is on again. Before the firmware
    /// assigns resources, as in [`crate::host_bridge`], it does both.
    ///
    /// # Errors
    ///
    /// Whatever the [`ConfigSpace`] returns, `UNSUPPORTED` for a size the device does not offer,
    /// `NOT_READY` while the function decodes memory addresses, see
    /// [`disable_decoding`](super::disable_decoding), or `DEVICE_ERROR` when the register does not
    /// read back what was written.
    pub fn resize(&self, config: &(impl ConfigSpace + ?Sized), size: BarSize) -> Result {
        if !self.supported_sizes(config)?.contains(size) {
            return Err(Status::UNSUPPORTED.into());
        }
        if config.read_u16(register::COMMAND)? & register::COMMAND_MEMORY != 0 {
            return Err(Status::NOT_READY.into());
        }
        let control = config.read_u32(self.offset + 4)?;
        let control = control & !CONTROL_SIZE | u32::from(size.0) << CONTROL_SIZE_SHIFT;
        config.write_u32(self.offset + 4, control)?;
        if self.size(config)? == size {
            Ok(())
        } else {
            Err(Status::DEVICE_ERROR.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::string::ToString;
    use std::vec::Vec;

    use super::super::config::tests::image;
    use super::*;

    fn gpu() -> Vec<u8> {
        let mut bytes = std::vec![0_u8; 4096];
        let mut put = |offset: usize, value: u32| {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(0, 0x1e04_10de);
        put(0x100, 0xbb01_0002);
        put(0xbb0, 0x0001_0015);
        // BAR 1 offers 64 MiB to 16 GiB and has 256 MiB, BAR 3 offers 32 MiB and 256 TiB.
        put(0xbb4, 0x0007_fc00);
        put(0xbb8, 0x0000_0841);
        put(0xbbc, 0x0000_0200);
        put(0xbc0, 0x0001_0503);
        bytes
    }

    #[test]
    fn entries_and_sizes_are_read() {
        let mut bytes = gpu();
        let config = image(&mut bytes);
        let bars: Vec<_> = resizable_bars(config).unwrap().into_iter().collect();
        assert_eq!(bars.len(), 2);
        assert_eq!((bars[0].register(), bars[1].register()), (1, 3));
        assert_eq!(bars[0].size(config).unwrap().bytes(), 256 << 20);
        let sizes = bars[0].supported_sizes(config).unwrap();
        let list: Vec<_> = sizes.iter().map(|size| size.bytes() >> 20).collect();
        assert_eq!(list, [64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384]);
        let sizes = bars[1].supported_sizes(config).unwrap();
        assert_eq!(sizes.largest().unwrap().to_string(), "256 TiB");
        assert_eq!(sizes.iter().count(), 2);
    }

    #[test]
    fn only_an_offered_size_is_written_and_only_without_decoding() {
        let mut bytes = gpu();
        let config = image(&mut bytes);
        let bar = *resizable_bars(config).unwrap().at_register(1).unwrap();
        let size = |mebibytes: u64| BarSize::from_bytes(mebibytes << 20).unwrap();
        let error = bar.resize(config, size(32)).unwrap_err();
        assert_eq!(error.status(), Status::UNSUPPORTED);
        config.write_u16(register::COMMAND, 2).unwrap();
        let error = bar.resize(config, size(8192)).unwrap_err();
        assert_eq!(error.status(), Status::NOT_READY);
        config.write_u16(register::COMMAND, 0).unwrap();
        bar.resize(config, size(8192)).unwrap();
        assert_eq!(config.read_u32(0xbb8).unwrap(), 0x0d41);
        assert_eq!(bar.size(config).unwrap(), size(8192));
    }

    #[test]
    fn a_function_without_the_capability_has_no_resizable_bar() {
        let mut bytes = [0_u8; 256];
        assert_eq!(resizable_bars(image(&mut bytes)).unwrap().iter().count(), 0);
        let mut malformed = gpu();
        malformed[0xbb8] = 0x01;
        assert!(resizable_bars(image(&mut malformed)).is_err());
    }

    #[test]
    fn sizes_convert_both_ways() {
        for exponent in 0..=43 {
            let size = BarSize::from_exponent(exponent).unwrap();
            assert_eq!(BarSize::from_bytes(size.bytes()), Some(size));
        }
        assert_eq!(BarSize::MAX.to_string(), "8 EiB");
        assert_eq!(BarSize::from_exponent(44), None);
        assert_eq!(BarSize::from_bytes(0), None);
        assert_eq!(BarSize::from_bytes(1 << 19), None);
    }
}
