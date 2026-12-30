use core::fmt;

use uefi::{Result, Status};

use super::config::{ConfigSpace, HeaderKind, read_header, register};

/// What a base address register maps.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum BarKind {
    /// I/O ports.
    Io,
    /// Memory.
    Memory {
        /// The address has 64 bits and takes this register and the next one.
        wide: bool,
        /// Reads have no side effect, so the range may lie in a prefetchable window.
        prefetchable: bool,
    },
}

/// A base address register as configuration space shows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Bar {
    /// Which 32-bit register holds the address, or its lower half: 0 to 5.
    pub register: u8,
    /// How many BARs come before this one. It is smaller than `register` after a 64-bit BAR.
    pub ordinal: u8,
    /// What the BAR maps.
    pub kind: BarKind,
    /// The address without the type bits. Zero for a register that is not implemented and for one
    /// that has no address yet, which look the same.
    pub address: u64,
}

impl Bar {
    /// Offset of the register in configuration space.
    #[must_use]
    pub const fn offset(&self) -> u16 {
        register::BAR0 + self.register as u16 * 4
    }

    const fn is_wide(&self) -> bool {
        matches!(self.kind, BarKind::Memory { wide: true, .. })
    }
}

/// The BARs of one function.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bars {
    bars: [Option<Bar>; 6],
}

impl Bars {
    /// The BARs in register order, including those without an address.
    pub fn iter(&self) -> impl Iterator<Item = &Bar> {
        self.bars.iter().flatten()
    }

    /// The BAR that starts at this register.
    #[must_use]
    pub fn at_register(&self, register: u8) -> Option<&Bar> {
        self.iter().find(|bar| bar.register == register)
    }
}

/// Reads the BARs of a function. An endpoint has six registers, a bridge two, others none here.
///
/// # Errors
///
/// Whatever the [`ConfigSpace`] returns, `NOT_FOUND` when nothing answers, or `DEVICE_ERROR` when
/// the last register claims to be the lower half of a 64-bit BAR.
pub fn bars(config: &(impl ConfigSpace + ?Sized)) -> Result<Bars> {
    let registers = match read_header(config)?.ok_or(Status::NOT_FOUND)?.kind {
        HeaderKind::Endpoint => 6,
        HeaderKind::Bridge => 2,
        HeaderKind::CardBus | HeaderKind::Unknown(_) => 0,
    };
    let mut bars = [None; 6];
    let mut register = 0;
    for (ordinal, slot) in (0..).zip(&mut bars) {
        if register >= registers {
            break;
        }
        let offset = register::BAR0 + u16::from(register) * 4;
        let low = config.read_u32(offset)?;
        let mut bar = Bar {
            register,
            ordinal,
            kind: BarKind::Io,
            address: u64::from(low & !3),
        };
        if low & 1 == 0 {
            let wide = low & 6 == 4;
            bar.kind = BarKind::Memory {
                wide,
                prefetchable: low & 8 != 0,
            };
            bar.address = u64::from(low & !15);
            if wide {
                if register + 1 == registers {
                    return Err(Status::DEVICE_ERROR.into());
                }
                bar.address |= u64::from(config.read_u32(offset + 4)?) << 32;
            }
        }
        register += if bar.is_wide() { 2 } else { 1 };
        *slot = Some(bar);
    }
    Ok(Bars { bars })
}

/// A function that decodes no addresses and starts no transactions, until this is dropped.
#[must_use = "decoding is restored when this is dropped"]
pub struct DecodingDisabled<'a, C: ConfigSpace + ?Sized> {
    config: &'a C,
    command: u16,
}

/// Turns off I/O and memory decoding and bus mastering, as is necessary before a BAR changes.
///
/// # Errors
///
/// Whatever the [`ConfigSpace`] returns.
pub fn disable_decoding<C: ConfigSpace + ?Sized>(config: &C) -> Result<DecodingDisabled<'_, C>> {
    let command = config.read_u16(register::COMMAND)?;
    let decoding = register::COMMAND_IO | register::COMMAND_MEMORY | register::COMMAND_BUS_MASTER;
    if command & decoding != 0 {
        config.write_u16(register::COMMAND, command & !decoding)?;
    }
    Ok(DecodingDisabled { config, command })
}

impl<C: ConfigSpace + ?Sized> DecodingDisabled<'_, C> {
    /// The command register as it was.
    #[must_use]
    pub const fn command(&self) -> u16 {
        self.command
    }

    /// Writes the command register back.
    ///
    /// # Errors
    ///
    /// Whatever the [`ConfigSpace`] returns.
    pub fn restore(self) -> Result {
        core::mem::ManuallyDrop::new(self).write_back()
    }

    fn write_back(&self) -> Result {
        self.config.write_u16(register::COMMAND, self.command)
    }
}

impl<C: ConfigSpace + ?Sized> Drop for DecodingDisabled<'_, C> {
    fn drop(&mut self) {
        let _ = self.write_back();
    }
}

impl<C: ConfigSpace + ?Sized> fmt::Debug for DecodingDisabled<'_, C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecodingDisabled")
            .field("command", &self.command)
            .finish_non_exhaustive()
    }
}

/// Measures how many bytes a BAR decodes, zero when the register is not implemented.
///
/// This turns decoding off, writes ones to the register, reads which bits stayed, and restores
/// both. No driver may use the device meanwhile. On a device the firmware has configured,
/// [`PciIo::bar_region`](super::PciIo::bar_region) answers without touching it.
///
/// # Errors
///
/// Whatever the [`ConfigSpace`] returns, or `DEVICE_ERROR` when the bits form no size.
pub fn measure_bar(config: &(impl ConfigSpace + ?Sized), bar: &Bar) -> Result<u64> {
    let decoding = disable_decoding(config)?;
    let low = bar.offset();
    let saved_low = config.read_u32(low)?;
    let mask = if bar.is_wide() {
        let saved_high = config.read_u32(low + 4)?;
        let probed = config
            .write_u32(low, u32::MAX)
            .and_then(|()| config.write_u32(low + 4, u32::MAX))
            .and_then(|()| Ok((config.read_u32(low)?, config.read_u32(low + 4)?)));
        let high = config.write_u32(low + 4, saved_high);
        config.write_u32(low, saved_low).and(high)?;
        let (low, high) = probed?;
        u64::from(high) << 32 | u64::from(low & !15)
    } else {
        let probed = config
            .write_u32(low, u32::MAX)
            .and_then(|()| config.read_u32(low));
        config.write_u32(low, saved_low)?;
        // The missing upper half counts as writable, so that the size comes out the same way.
        match (bar.kind, probed?) {
            (BarKind::Io, value) if value & !3 == 0 => 0,
            // A device may leave the upper half of an I/O address out.
            (BarKind::Io, value) if value >> 16 == 0 => !0xffff | u64::from(value & !3),
            (BarKind::Io, value) => !0xffff_ffff | u64::from(value & !3),
            (BarKind::Memory { .. }, value) if value & !15 == 0 => 0,
            (BarKind::Memory { .. }, value) => !0xffff_ffff | u64::from(value & !15),
        }
    };
    decoding.restore()?;
    if mask == 0 {
        return Ok(0);
    }
    let size = mask.wrapping_neg();
    if size.is_power_of_two() {
        Ok(size)
    } else {
        Err(Status::DEVICE_ERROR.into())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::vec::Vec;

    use super::super::config::tests::image;
    use super::*;

    /// A function whose BARs keep only the address bits their size leaves writable.
    pub(crate) struct Device {
        image: Vec<Cell<u8>>,
        writable: [u32; 6],
        writes: Cell<u32>,
        fail_write: Option<u32>,
    }

    impl Device {
        fn new(command: u16, bars: [(u32, u32); 6]) -> Self {
            let mut bytes = [0_u8; 256];
            bytes[..4].copy_from_slice(&[0x86, 0x80, 1, 0]);
            bytes[4..6].copy_from_slice(&command.to_le_bytes());
            for (index, (value, _)) in bars.iter().enumerate() {
                bytes[0x10 + index * 4..][..4].copy_from_slice(&value.to_le_bytes());
            }
            Self {
                image: bytes.map(Cell::new).to_vec(),
                writable: bars.map(|(_, writable)| writable),
                writes: Cell::new(0),
                fail_write: None,
            }
        }

        fn write(&self) -> Result {
            let index = self.writes.replace(self.writes.get() + 1);
            if self.fail_write == Some(index) {
                Err(Status::DEVICE_ERROR.into())
            } else {
                Ok(())
            }
        }
    }

    impl ConfigSpace for Device {
        fn read_u8(&self, offset: u16) -> Result<u8> {
            self.image.as_slice().read_u8(offset)
        }
        fn read_u16(&self, offset: u16) -> Result<u16> {
            self.image.as_slice().read_u16(offset)
        }
        fn read_u32(&self, offset: u16) -> Result<u32> {
            self.image.as_slice().read_u32(offset)
        }
        fn write_u8(&self, _offset: u16, _value: u8) -> Result {
            unreachable!()
        }
        fn write_u16(&self, offset: u16, value: u16) -> Result {
            self.write()?;
            self.image.as_slice().write_u16(offset, value)
        }
        fn write_u32(&self, offset: u16, value: u32) -> Result {
            self.write()?;
            let decoding = self.read_u16(register::COMMAND)? & 7;
            assert_eq!(decoding, 0, "BAR written while the device decodes");
            let writable = self.writable[usize::from(offset - 0x10) / 4];
            let kept = self.read_u32(offset)? & !writable;
            self.image
                .as_slice()
                .write_u32(offset, kept | value & writable)
        }
    }

    fn device() -> Device {
        Device::new(
            0x0407,
            [
                (0xf600_0000, 0xff00_0000),
                (0xe000_000c, 0xf000_0000),
                (0x0000_0060, 0xffff_ffff),
                (0xf000_0004, 0xfe00_0000),
                (0x0000_0060, 0xffff_ffff),
                (0x0000_e001, 0x0000_ff80),
            ],
        )
    }

    #[test]
    fn bars_know_their_register_and_their_number() {
        let device = device();
        let bars = bars(&device).unwrap();
        let list: Vec<_> = bars
            .iter()
            .map(|bar| (bar.register, bar.ordinal, bar.address))
            .collect();
        assert_eq!(
            list,
            [
                (0, 0, 0xf600_0000),
                (1, 1, 0x60_e000_0000),
                (3, 2, 0x60_f000_0000),
                (5, 3, 0xe000),
            ]
        );
        assert_eq!(
            bars.at_register(1).unwrap().kind,
            BarKind::Memory {
                wide: true,
                prefetchable: true
            }
        );
        assert_eq!(bars.at_register(5).unwrap().kind, BarKind::Io);
        assert!(bars.at_register(2).is_none());
        assert_eq!(bars.at_register(3).unwrap().offset(), 0x1c);
    }

    #[test]
    fn sizes_are_measured_and_everything_is_put_back() {
        let device = device();
        let before: Vec<_> = device.image.iter().map(Cell::get).collect();
        let sizes: Vec<_> = bars(&device)
            .unwrap()
            .iter()
            .map(|bar| measure_bar(&device, bar).unwrap())
            .collect();
        assert_eq!(sizes, [16 << 20, 256 << 20, 32 << 20, 128]);
        let after: Vec<_> = device.image.iter().map(Cell::get).collect();
        assert_eq!(before, after);
    }

    #[test]
    fn an_absent_register_has_no_size() {
        let device = Device::new(0, [(0, 0); 6]);
        let bars = bars(&device).unwrap();
        assert_eq!(bars.iter().count(), 6);
        assert_eq!(
            measure_bar(&device, bars.at_register(0).unwrap()).unwrap(),
            0
        );
    }

    #[test]
    fn a_failed_probe_still_restores() {
        let reference = device();
        let bar = *bars(&reference).unwrap().at_register(1).unwrap();
        // Command, then the two halves with ones: each may fail.
        for write in 0..3 {
            let mut device = device();
            device.fail_write = Some(write);
            assert!(measure_bar(&device, &bar).is_err());
            for (now, before) in device.image.iter().zip(&reference.image) {
                assert_eq!(now.get(), before.get(), "write {write}");
            }
        }
    }

    #[test]
    fn a_wide_bar_needs_a_second_register() {
        let mut bytes = [0_u8; 64];
        bytes[0x24] = 4;
        let error = bars(image(&mut bytes)).unwrap_err();
        assert_eq!(error.status(), Status::DEVICE_ERROR);
        bytes[14] = 1;
        assert_eq!(bars(image(&mut bytes)).unwrap().iter().count(), 2);
    }
}
