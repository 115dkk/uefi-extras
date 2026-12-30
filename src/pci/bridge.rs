use uefi::{Result, Status};

use super::config::{ConfigSpace, HeaderKind, read_header};

const BUS_NUMBERS: u16 = 0x18;
const IO_WINDOW: u16 = 0x1c;
const MEMORY_WINDOW: u16 = 0x20;
const PREFETCHABLE_WINDOW: u16 = 0x24;
const PREFETCHABLE_BASE_UPPER: u16 = 0x28;
const PREFETCHABLE_LIMIT_UPPER: u16 = 0x2c;
const IO_WINDOW_UPPER: u16 = 0x30;
const MIB: u64 = 1 << 20;
/// A memory window whose base lies above its limit, which forwards nothing.
const CLOSED: u32 = 0x0000_fff0;

/// A range of addresses a bridge forwards to its secondary bus.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Window {
    /// First address.
    pub base: u64,
    /// Last address, inclusive.
    pub limit: u64,
}

impl Window {
    /// The smallest memory window that contains `length` bytes at `base`. Bridges forward memory
    /// in units of 1 MiB. `None` when `length` is zero or the end overflows.
    ///
    /// ```
    /// use uefi_extras::pci::Window;
    ///
    /// let window = Window::covering(0xc000_0000, 0x124).unwrap();
    /// assert_eq!((window.base, window.limit), (0xc000_0000, 0xc00f_ffff));
    /// ```
    #[must_use]
    pub const fn covering(base: u64, length: u64) -> Option<Self> {
        if length == 0 {
            return None;
        }
        match base.checked_add(length - 1) {
            Some(last) => Some(Self {
                base: base & !(MIB - 1),
                limit: last | (MIB - 1),
            }),
            None => None,
        }
    }

    /// The window register of 16-bit base and 16-bit limit, without the upper halves.
    const fn encode(self) -> Option<u32> {
        if self.base > self.limit
            || !self.base.is_multiple_of(MIB)
            || self.limit & (MIB - 1) != MIB - 1
        {
            return None;
        }
        Some((self.base as u32 >> 16) & 0xfff0 | self.limit as u32 & 0xfff0_0000)
    }

    const fn if_open(self) -> Option<Self> {
        if self.base <= self.limit {
            Some(self)
        } else {
            None
        }
    }
}

/// Bus numbers and windows of a PCI-to-PCI bridge.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct BridgeWindows {
    /// The bus the bridge is on.
    pub primary: u8,
    /// The bus behind the bridge.
    pub secondary: u8,
    /// The highest bus behind the bridge.
    pub subordinate: u8,
    /// Forwarded I/O ports. `None` also when the register reads zero, as it does in a bridge
    /// without such a window.
    pub io: Option<Window>,
    /// Forwarded non-prefetchable memory, always below 4 GiB.
    pub memory: Option<Window>,
    /// Forwarded prefetchable memory. `None` also when the register reads zero, as it does in a
    /// bridge without such a window.
    pub prefetchable: Option<Window>,
    /// Whether the prefetchable window has 64-bit addresses.
    pub prefetchable_wide: bool,
}

/// Reads the bus numbers and windows of a bridge.
///
/// # Errors
///
/// Whatever the [`ConfigSpace`] returns, `NOT_FOUND` when nothing answers, `INVALID_PARAMETER` for
/// a function that is no PCI-to-PCI bridge, or `DEVICE_ERROR` when base and limit of a window
/// disagree about its address width.
pub fn read_bridge(config: &(impl ConfigSpace + ?Sized)) -> Result<BridgeWindows> {
    require_bridge(config)?;
    let buses = config.read_u32(BUS_NUMBERS)?;
    let memory = config.read_u32(MEMORY_WINDOW)?;

    let io = config.read_u16(IO_WINDOW)?;
    let (io_base, io_limit) = (u64::from(io as u8), u64::from(io >> 8));
    let io_upper = match (io_base & 15, io_limit & 15) {
        (0, 0) => 0,
        (1, 1) => config.read_u32(IO_WINDOW_UPPER)?,
        _ => return Err(Status::DEVICE_ERROR.into()),
    };
    let io_window = Window {
        base: (io_base & 0xf0) << 8 | u64::from(io_upper as u16) << 16,
        limit: (io_limit & 0xf0) << 8 | 0xfff | u64::from(io_upper >> 16) << 16,
    };

    let (prefetchable, prefetchable_wide) = prefetchable_register(config)?;
    let mut window = decode(prefetchable);
    if prefetchable_wide {
        window.base |= u64::from(config.read_u32(PREFETCHABLE_BASE_UPPER)?) << 32;
        window.limit |= u64::from(config.read_u32(PREFETCHABLE_LIMIT_UPPER)?) << 32;
    }
    Ok(BridgeWindows {
        primary: buses as u8,
        secondary: (buses >> 8) as u8,
        subordinate: (buses >> 16) as u8,
        io: io_window.if_open().filter(|_| io != 0),
        memory: decode(memory).if_open(),
        prefetchable: window.if_open().filter(|_| prefetchable != 0),
        prefetchable_wide,
    })
}

/// Opens or closes the non-prefetchable memory window.
///
/// Whatever is behind the bridge must not be accessed meanwhile. To undo it, capture the register
/// at `0x20` with [`SavedRegisters`](super::SavedRegisters) first.
///
/// # Errors
///
/// Whatever the [`ConfigSpace`] returns, or `INVALID_PARAMETER` for a window that does not start
/// and end on 1 MiB or does not end below 4 GiB, and for a function that is no bridge.
pub fn set_memory_window(config: &(impl ConfigSpace + ?Sized), window: Option<Window>) -> Result {
    require_bridge(config)?;
    let value = match window {
        None => CLOSED,
        Some(window) if window.limit > u64::from(u32::MAX) => {
            return Err(Status::INVALID_PARAMETER.into());
        }
        Some(window) => window.encode().ok_or(Status::INVALID_PARAMETER)?,
    };
    config.write_u32(MEMORY_WINDOW, value)
}

/// Opens or closes the prefetchable memory window.
///
/// Whatever is behind the bridge must not be accessed meanwhile. The registers are written in an
/// order in which the window is never larger than the old or the new one. To undo it, capture the
/// registers at `0x24`, `0x28` and `0x2c` with [`SavedRegisters`](super::SavedRegisters) first.
///
/// # Errors
///
/// As [`set_memory_window`], except that the window may lie above 4 GiB. `UNSUPPORTED` when the
/// bridge has only a 32-bit window and this one ends above 4 GiB, or when it has none at all.
pub fn set_prefetchable_window(
    config: &(impl ConfigSpace + ?Sized),
    window: Option<Window>,
) -> Result {
    require_bridge(config)?;
    let (_, wide) = prefetchable_register(config)?;
    let (value, base_upper, limit_upper) = match window {
        None => (CLOSED, 0, 0),
        Some(window) => (
            window.encode().ok_or(Status::INVALID_PARAMETER)?,
            (window.base >> 32) as u32,
            (window.limit >> 32) as u32,
        ),
    };
    if !wide {
        if limit_upper != 0 {
            return Err(Status::UNSUPPORTED.into());
        }
        config.write_u32(PREFETCHABLE_WINDOW, value)?;
        // A bridge without the window keeps the register at zero.
        let kept = config.read_u32(PREFETCHABLE_WINDOW)? & 0xfff0_fff0;
        return if kept == value || kept == 0 && window.is_none() {
            Ok(())
        } else {
            Err(Status::UNSUPPORTED.into())
        };
    }
    // Base above limit closes the window while the halves do not belong together.
    config.write_u32(PREFETCHABLE_WINDOW, CLOSED)?;
    config.write_u32(PREFETCHABLE_LIMIT_UPPER, 0)?;
    config.write_u32(PREFETCHABLE_BASE_UPPER, base_upper)?;
    config.write_u32(PREFETCHABLE_WINDOW, value)?;
    config.write_u32(PREFETCHABLE_LIMIT_UPPER, limit_upper)
}

fn require_bridge(config: &(impl ConfigSpace + ?Sized)) -> Result {
    match read_header(config)?.ok_or(Status::NOT_FOUND)?.kind {
        HeaderKind::Bridge => Ok(()),
        _ => Err(Status::INVALID_PARAMETER.into()),
    }
}

/// The prefetchable window register and whether it has upper halves.
fn prefetchable_register(config: &(impl ConfigSpace + ?Sized)) -> Result<(u32, bool)> {
    let value = config.read_u32(PREFETCHABLE_WINDOW)?;
    match (value & 15, value >> 16 & 15) {
        (0, 0) => Ok((value, false)),
        (1, 1) => Ok((value, true)),
        _ => Err(Status::DEVICE_ERROR.into()),
    }
}

fn decode(register: u32) -> Window {
    Window {
        base: u64::from(register & 0xfff0) << 16,
        limit: u64::from(register & 0xfff0_0000) | (MIB - 1),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::vec::Vec;

    use super::super::config::tests::image;
    use super::*;

    fn bridge() -> [u8; 256] {
        let mut bytes = [0_u8; 256];
        bytes[..4].copy_from_slice(&[0x86, 0x80, 1, 0]);
        bytes[14] = 1;
        bytes[0x18..0x1b].copy_from_slice(&[0, 1, 3]);
        bytes[0x1c..0x1e].copy_from_slice(&[0xe1, 0xf1]);
        bytes[0x20..0x24].copy_from_slice(&[0, 0xf6, 0, 0xf7]);
        bytes[0x24..0x28].copy_from_slice(&[1, 0, 0xf1, 0x1f]);
        bytes[0x28] = 0x60;
        bytes[0x2c] = 0x60;
        bytes
    }

    #[test]
    fn windows_are_decoded() {
        let mut bytes = bridge();
        let windows = read_bridge(image(&mut bytes)).unwrap();
        assert_eq!(
            (windows.primary, windows.secondary, windows.subordinate),
            (0, 1, 3)
        );
        assert_eq!(
            windows.io,
            Some(Window {
                base: 0xe000,
                limit: 0xffff
            })
        );
        assert_eq!(
            windows.memory,
            Some(Window {
                base: 0xf600_0000,
                limit: 0xf70f_ffff
            })
        );
        assert_eq!(
            windows.prefetchable,
            Some(Window {
                base: 0x60_0000_0000,
                limit: 0x60_1fff_ffff
            })
        );
        assert!(windows.prefetchable_wide);

        bytes[0x20..0x24].copy_from_slice(&CLOSED.to_le_bytes());
        assert_eq!(read_bridge(image(&mut bytes)).unwrap().memory, None);
        bytes[0x26] = 0xf0;
        let error = read_bridge(image(&mut bytes)).unwrap_err();
        assert_eq!(error.status(), Status::DEVICE_ERROR);
        bytes[14] = 0;
        let error = read_bridge(image(&mut bytes)).unwrap_err();
        assert_eq!(error.status(), Status::INVALID_PARAMETER);
    }

    #[test]
    fn a_window_is_encoded_as_firmware_does() {
        let window = Window {
            base: 0xc000_0000,
            limit: 0xc0ff_ffff,
        };
        assert_eq!(window.encode(), Some(0xc0f0_c000));
        assert_eq!(decode(0xc0f0_c000), window);
        assert_eq!(Window::covering(0xc000_0000, 1 << 24), Some(window));
        assert_eq!(Window::covering(0, 0), None);
        assert_eq!(Window::covering(u64::MAX, 2), None);
        for (base, limit) in [(1, 0xf_ffff), (0, 0xf_fffe), (0x10_0000, 0xf_ffff)] {
            assert_eq!(Window { base, limit }.encode(), None);
        }
    }

    #[test]
    fn windows_are_set_and_closed() {
        let mut bytes = bridge();
        let config = image(&mut bytes);
        let low = Window::covering(0xd000_0000, 1 << 28);
        let high = Window::covering(0x80_0000_0000, 1 << 34);
        set_memory_window(config, low).unwrap();
        assert_eq!(read_bridge(config).unwrap().memory, low);
        let error = set_memory_window(config, high).unwrap_err();
        assert_eq!(error.status(), Status::INVALID_PARAMETER);
        set_memory_window(config, None).unwrap();
        assert_eq!(read_bridge(config).unwrap().memory, None);

        config.write_u32(PREFETCHABLE_WINDOW, 0).unwrap();
        let error = set_prefetchable_window(config, high).unwrap_err();
        assert_eq!(error.status(), Status::UNSUPPORTED);
        set_prefetchable_window(config, low).unwrap();
        assert_eq!(read_bridge(config).unwrap().prefetchable, low);
    }

    /// A bridge whose registers cannot be written, like those of windows it does not have.
    struct ReadOnly<'a>(&'a [Cell<u8>]);

    impl ConfigSpace for ReadOnly<'_> {
        fn read_u8(&self, offset: u16) -> Result<u8> {
            self.0.read_u8(offset)
        }
        fn read_u16(&self, offset: u16) -> Result<u16> {
            self.0.read_u16(offset)
        }
        fn read_u32(&self, offset: u16) -> Result<u32> {
            self.0.read_u32(offset)
        }
        fn write_u8(&self, _offset: u16, _value: u8) -> Result {
            unreachable!()
        }
        fn write_u16(&self, _offset: u16, _value: u16) -> Result {
            unreachable!()
        }
        fn write_u32(&self, _offset: u16, _value: u32) -> Result {
            Ok(())
        }
    }

    #[test]
    fn windows_a_bridge_lacks_are_not_open() {
        let mut bytes = bridge();
        bytes[0x1c..0x1e].fill(0);
        bytes[0x24..0x34].fill(0);
        let config = ReadOnly(image(&mut bytes));
        let windows = read_bridge(&config).unwrap();
        assert_eq!((windows.io, windows.prefetchable), (None, None));
        assert!(windows.memory.is_some());
        let window = Window::covering(0xd000_0000, 1 << 28);
        let error = set_prefetchable_window(&config, window).unwrap_err();
        assert_eq!(error.status(), Status::UNSUPPORTED);
        set_prefetchable_window(&config, None).unwrap();
    }

    /// Records the window after every write.
    struct Recorder<'a> {
        image: &'a [Cell<u8>],
        seen: RefCell<Vec<Option<Window>>>,
    }

    impl ConfigSpace for Recorder<'_> {
        fn read_u8(&self, offset: u16) -> Result<u8> {
            self.image.read_u8(offset)
        }
        fn read_u16(&self, offset: u16) -> Result<u16> {
            self.image.read_u16(offset)
        }
        fn read_u32(&self, offset: u16) -> Result<u32> {
            self.image.read_u32(offset)
        }
        fn write_u8(&self, _offset: u16, _value: u8) -> Result {
            unreachable!()
        }
        fn write_u16(&self, _offset: u16, _value: u16) -> Result {
            unreachable!()
        }
        fn write_u32(&self, offset: u16, value: u32) -> Result {
            // The type bits are read-only in a bridge.
            let value = if offset == PREFETCHABLE_WINDOW {
                value | 0x1_0001
            } else {
                value
            };
            self.image.write_u32(offset, value)?;
            let window = read_bridge(self.image)?.prefetchable;
            self.seen.borrow_mut().push(window);
            Ok(())
        }
    }

    #[test]
    fn no_intermediate_window_forwards_foreign_addresses() {
        let below = Window::covering(0xd000_0000, 1 << 28);
        let above = Window::covering(0x80_0000_0000, 1 << 34);
        let across = Window::covering(0xc000_0000, 1 << 33);
        for old in [below, above, across, None] {
            for new in [below, above, across, None] {
                let mut bytes = bridge();
                let recorder = Recorder {
                    image: image(&mut bytes),
                    seen: RefCell::default(),
                };
                set_prefetchable_window(&recorder, old).unwrap();
                recorder.seen.borrow_mut().clear();
                set_prefetchable_window(&recorder, new).unwrap();
                let seen = recorder.seen.into_inner();
                assert_eq!(*seen.last().unwrap(), new, "{old:?} to {new:?}");
                for window in seen.into_iter().flatten() {
                    let inside = |outer: Option<Window>| {
                        outer.is_some_and(|outer| {
                            outer.base <= window.base && window.limit <= outer.limit
                        })
                    };
                    assert!(inside(old) || inside(new), "{old:?} to {new:?}: {window:?}");
                }
            }
        }
    }
}
