use core::cell::Cell;
use core::fmt;
use core::marker::PhantomData;
use core::ptr::{self, NonNull};

use uefi::proto::pci::root_bridge::PciRootBridgeIo;
use uefi::{Result, Status, StatusExt};
use uefi_raw::protocol::pci::root_bridge::{PciRootBridgeIoProtocol, PciRootBridgeIoProtocolWidth};

use super::PciAddress;
use crate::ConfigUnit;
use crate::controller::SharedProtocol;

/// Offsets of the registers every function has.
pub mod register {
    /// Vendor and device ID.
    pub const VENDOR_ID: u16 = 0x00;
    /// Command register, 16 bits.
    pub const COMMAND: u16 = 0x04;
    /// Status register, 16 bits.
    pub const STATUS: u16 = 0x06;
    /// Revision and class code.
    pub const REVISION: u16 = 0x08;
    /// Header type, 8 bits.
    pub const HEADER_TYPE: u16 = 0x0e;
    /// First base address register.
    pub const BAR0: u16 = 0x10;
    /// Subsystem vendor and device ID of an endpoint.
    pub const SUBSYSTEM: u16 = 0x2c;
    /// Offset of the first capability, 8 bits.
    pub const CAPABILITIES: u16 = 0x34;

    /// Command bit: the function decodes I/O addresses.
    pub const COMMAND_IO: u16 = 0x01;
    /// Command bit: the function decodes memory addresses.
    pub const COMMAND_MEMORY: u16 = 0x02;
    /// Command bit: the function may start transactions.
    pub const COMMAND_BUS_MASTER: u16 = 0x04;
    /// Status bit: there is a capability list.
    pub const STATUS_CAPABILITIES: u16 = 0x10;
}

/// The configuration space of one PCI function.
///
/// An offset must be a multiple of the access width and lie below 4096. Implementations return
/// `INVALID_PARAMETER` otherwise, and an error when the function has no such register.
///
/// It is implemented for `[Cell<u8>]`, which makes a register dump or a test image one:
///
/// ```
/// use core::cell::Cell;
/// use uefi_extras::pci::{ConfigSpace, read_header};
///
/// let mut dump = [0_u8; 256];
/// dump[..4].copy_from_slice(&[0x86, 0x80, 0x22, 0x29]);
/// let config = Cell::from_mut(&mut dump[..]).as_slice_of_cells();
/// assert_eq!(config.read_u16(2).unwrap(), 0x2922);
/// assert_eq!(read_header(config).unwrap().unwrap().vendor_id, 0x8086);
/// ```
pub trait ConfigSpace {
    /// Reads 8 bits.
    ///
    /// # Errors
    ///
    /// As the trait says.
    fn read_u8(&self, offset: u16) -> Result<u8>;
    /// Reads 16 bits.
    ///
    /// # Errors
    ///
    /// As the trait says.
    fn read_u16(&self, offset: u16) -> Result<u16>;
    /// Reads 32 bits.
    ///
    /// # Errors
    ///
    /// As the trait says.
    fn read_u32(&self, offset: u16) -> Result<u32>;
    /// Writes 8 bits.
    ///
    /// # Errors
    ///
    /// As the trait says.
    fn write_u8(&self, offset: u16, value: u8) -> Result;
    /// Writes 16 bits.
    ///
    /// # Errors
    ///
    /// As the trait says.
    fn write_u16(&self, offset: u16, value: u16) -> Result;
    /// Writes 32 bits.
    ///
    /// # Errors
    ///
    /// As the trait says.
    fn write_u32(&self, offset: u16, value: u32) -> Result;
}

impl<C: ConfigSpace + ?Sized> ConfigSpace for &C {
    fn read_u8(&self, offset: u16) -> Result<u8> {
        (**self).read_u8(offset)
    }
    fn read_u16(&self, offset: u16) -> Result<u16> {
        (**self).read_u16(offset)
    }
    fn read_u32(&self, offset: u16) -> Result<u32> {
        (**self).read_u32(offset)
    }
    fn write_u8(&self, offset: u16, value: u8) -> Result {
        (**self).write_u8(offset, value)
    }
    fn write_u16(&self, offset: u16, value: u16) -> Result {
        (**self).write_u16(offset, value)
    }
    fn write_u32(&self, offset: u16, value: u32) -> Result {
        (**self).write_u32(offset, value)
    }
}

/// Checks what [`ConfigSpace`] requires of an offset.
pub(crate) fn check_offset(offset: u16, width: usize) -> Result {
    let offset = usize::from(offset);
    if offset.is_multiple_of(width) && offset < 4096 {
        Ok(())
    } else {
        Err(Status::INVALID_PARAMETER.into())
    }
}

/// Reads past the end are `UNSUPPORTED`, as they are for a conventional PCI function that has only
/// 256 bytes.
impl ConfigSpace for [Cell<u8>] {
    fn read_u8(&self, offset: u16) -> Result<u8> {
        load(self, offset).map(u8::from_le_bytes)
    }
    fn read_u16(&self, offset: u16) -> Result<u16> {
        load(self, offset).map(u16::from_le_bytes)
    }
    fn read_u32(&self, offset: u16) -> Result<u32> {
        load(self, offset).map(u32::from_le_bytes)
    }
    fn write_u8(&self, offset: u16, value: u8) -> Result {
        store(self, offset, value.to_le_bytes())
    }
    fn write_u16(&self, offset: u16, value: u16) -> Result {
        store(self, offset, value.to_le_bytes())
    }
    fn write_u32(&self, offset: u16, value: u32) -> Result {
        store(self, offset, value.to_le_bytes())
    }
}

fn cells<const N: usize>(image: &[Cell<u8>], offset: u16) -> Result<&[Cell<u8>; N]> {
    check_offset(offset, N)?;
    image
        .get(usize::from(offset)..)
        .and_then(<[Cell<u8>]>::first_chunk)
        .ok_or_else(|| Status::UNSUPPORTED.into())
}

fn load<const N: usize>(image: &[Cell<u8>], offset: u16) -> Result<[u8; N]> {
    Ok(cells::<N>(image, offset)?.each_ref().map(Cell::get))
}

fn store<const N: usize>(image: &[Cell<u8>], offset: u16, bytes: [u8; N]) -> Result {
    for (cell, byte) in cells::<N>(image, offset)?.iter().zip(bytes) {
        cell.set(byte);
    }
    Ok(())
}

/// Configuration access to every function under a root bridge.
///
/// Useful before the PCI bus driver has installed [`PciIo`](super::PciIo), for example in a hook
/// of the [host bridge protocol](crate::host_bridge).
#[derive(Clone, Copy)]
pub struct RootBridgeConfig<'a> {
    interface: NonNull<PciRootBridgeIoProtocol>,
    borrowed: PhantomData<&'a PciRootBridgeIo>,
}

impl<'a> RootBridgeConfig<'a> {
    /// Uses the configuration access of a root bridge.
    #[must_use]
    pub fn new(root: &'a mut PciRootBridgeIo) -> Self {
        // SAFETY: the borrow keeps the interface alive for 'a.
        unsafe { Self::from_raw(NonNull::from(root)) }
    }

    /// Uses the configuration access of a root bridge that others use too.
    #[must_use]
    pub const fn shared(root: &'a SharedProtocol<PciRootBridgeIo>) -> Self {
        // SAFETY: open_shared promises that the interface outlives the borrow.
        unsafe { Self::from_raw(root.as_non_null()) }
    }

    /// # Safety
    ///
    /// The interface must stay installed for `'a`.
    pub(crate) const unsafe fn from_raw(root: NonNull<PciRootBridgeIo>) -> Self {
        Self {
            // PciRootBridgeIo is a transparent wrapper of the raw protocol.
            interface: root.cast(),
            borrowed: PhantomData,
        }
    }

    /// The segment group of the root bridge.
    #[must_use]
    pub const fn segment(&self) -> u32 {
        // SAFETY: the interface is live.
        unsafe { (*self.interface.as_ptr()).segment_number }
    }

    /// One function. The segment of the address is that of the root bridge, whatever it says.
    #[must_use]
    pub const fn function(&self, address: PciAddress) -> RootBridgeFunction<'a> {
        RootBridgeFunction {
            root: *self,
            address,
        }
    }
}

const _: () = assert!(size_of::<PciRootBridgeIo>() == size_of::<PciRootBridgeIoProtocol>());

impl fmt::Debug for RootBridgeConfig<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RootBridgeConfig")
            .field("interface", &self.interface)
            .finish()
    }
}

/// The configuration space of one function, reached through its root bridge.
#[derive(Clone, Copy)]
pub struct RootBridgeFunction<'a> {
    root: RootBridgeConfig<'a>,
    address: PciAddress,
}

impl RootBridgeFunction<'_> {
    /// The function.
    #[must_use]
    pub const fn address(&self) -> PciAddress {
        self.address
    }

    fn read<U: ConfigUnit>(&self, offset: u16) -> Result<U> {
        crate::require_boot_services()?;
        check_offset(offset, size_of::<U>())?;
        let interface = self.root.interface.as_ptr();
        let mut value = U::default();
        // SAFETY: the interface is live.
        let read = unsafe { (*interface).pci.read };
        // SAFETY: the buffer holds one value of the width U stands for.
        unsafe {
            read(
                interface,
                PciRootBridgeIoProtocolWidth(U::WIDTH),
                self.address.register(offset),
                1,
                ptr::from_mut(&mut value).cast(),
            )
        }
        .to_result_with_val(|| value)
    }

    fn write<U: ConfigUnit>(&self, offset: u16, value: U) -> Result {
        crate::require_boot_services()?;
        check_offset(offset, size_of::<U>())?;
        let interface = self.root.interface.as_ptr();
        // SAFETY: the interface is live.
        let write = unsafe { (*interface).pci.write };
        // SAFETY: the buffer holds one value of the width U stands for.
        unsafe {
            write(
                interface,
                PciRootBridgeIoProtocolWidth(U::WIDTH),
                self.address.register(offset),
                1,
                ptr::from_ref(&value).cast(),
            )
        }
        .to_result()
    }
}

impl ConfigSpace for RootBridgeFunction<'_> {
    fn read_u8(&self, offset: u16) -> Result<u8> {
        self.read(offset)
    }
    fn read_u16(&self, offset: u16) -> Result<u16> {
        self.read(offset)
    }
    fn read_u32(&self, offset: u16) -> Result<u32> {
        self.read(offset)
    }
    fn write_u8(&self, offset: u16, value: u8) -> Result {
        self.write(offset, value)
    }
    fn write_u16(&self, offset: u16, value: u16) -> Result {
        self.write(offset, value)
    }
    fn write_u32(&self, offset: u16, value: u32) -> Result {
        self.write(offset, value)
    }
}

impl fmt::Debug for RootBridgeFunction<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "RootBridgeFunction({})", self.address)
    }
}

/// The layout of the header after its first 16 bytes.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum HeaderKind {
    /// Type 0: an endpoint with up to six BARs.
    Endpoint,
    /// Type 1: a PCI-to-PCI bridge with up to two BARs.
    Bridge,
    /// Type 2: a `CardBus` bridge.
    CardBus,
    /// A type the specification does not define.
    Unknown(u8),
}

/// Identity of a function.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct FunctionHeader {
    /// Vendor ID.
    pub vendor_id: u16,
    /// Device ID.
    pub device_id: u16,
    /// Revision ID.
    pub revision: u8,
    /// Base class, subclass and programming interface, as in `0x01_08_02` for NVMe.
    pub class: u32,
    /// Layout of the header.
    pub kind: HeaderKind,
    /// Whether the device has functions besides function 0.
    pub multi_function: bool,
    /// Subsystem vendor and device ID, which only an endpoint has in its header.
    pub subsystem: Option<(u16, u16)>,
}

/// Reads the identity of a function, or `None` when nothing answers at the address.
///
/// # Errors
///
/// Whatever the [`ConfigSpace`] returns.
pub fn read_header(config: &(impl ConfigSpace + ?Sized)) -> Result<Option<FunctionHeader>> {
    let identity = config.read_u32(register::VENDOR_ID)?;
    if identity as u16 == u16::MAX {
        return Ok(None);
    }
    let revision = config.read_u32(register::REVISION)?;
    let header_type = config.read_u8(register::HEADER_TYPE)?;
    let kind = match header_type & 0x7f {
        0 => HeaderKind::Endpoint,
        1 => HeaderKind::Bridge,
        2 => HeaderKind::CardBus,
        other => HeaderKind::Unknown(other),
    };
    let subsystem = if kind == HeaderKind::Endpoint {
        let value = config.read_u32(register::SUBSYSTEM)?;
        Some((value as u16, (value >> 16) as u16))
    } else {
        None
    };
    Ok(Some(FunctionHeader {
        vendor_id: identity as u16,
        device_id: (identity >> 16) as u16,
        revision: revision as u8,
        class: revision >> 8,
        kind,
        multi_function: header_type & 0x80 != 0,
        subsystem,
    }))
}

/// The values of some 32-bit registers, to put them back after a temporary change.
///
/// ```no_run
/// # fn example(config: &impl uefi_extras::pci::ConfigSpace) -> uefi::Result {
/// use uefi_extras::pci::SavedRegisters;
///
/// // A bridge: command first, then its memory window.
/// let saved = SavedRegisters::capture(config, [0x04, 0x20])?;
/// // Change and use the window here.
/// saved.restore(config)
/// # }
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "the registers are only put back by `restore`"]
pub struct SavedRegisters<const N: usize> {
    registers: [(u16, u32); N],
}

impl<const N: usize> SavedRegisters<N> {
    /// Reads the registers.
    ///
    /// # Errors
    ///
    /// Whatever the [`ConfigSpace`] returns.
    pub fn capture(config: &(impl ConfigSpace + ?Sized), offsets: [u16; N]) -> Result<Self> {
        let mut registers = offsets.map(|offset| (offset, 0));
        for (offset, value) in &mut registers {
            *value = config.read_u32(*offset)?;
        }
        Ok(Self { registers })
    }

    /// The offsets and values, in the order [`capture`](Self::capture) was given.
    #[must_use]
    pub const fn registers(&self) -> &[(u16, u32); N] {
        &self.registers
    }

    /// Writes the values back in the order [`capture`](Self::capture) was given. A failure does
    /// not stop the others from being restored.
    ///
    /// The status registers share their 32 bits with the command register, and in a bridge with the
    /// I/O window. Their set bits clear when they are written, so they are left out.
    ///
    /// # Errors
    ///
    /// The first failure.
    pub fn restore(&self, config: &(impl ConfigSpace + ?Sized)) -> Result {
        const BRIDGE_IO_WINDOW: u16 = 0x1c;
        let mut result = Ok(());
        for (offset, value) in self.registers {
            let has_status = match offset {
                register::COMMAND => Ok(true),
                BRIDGE_IO_WINDOW => config
                    .read_u8(register::HEADER_TYPE)
                    .map(|header_type| header_type & 0x7f == 1),
                _ => Ok(false),
            };
            let written = has_status.and_then(|has_status| {
                if has_status {
                    config.write_u16(offset, value as u16)
                } else {
                    config.write_u32(offset, value)
                }
            });
            result = result.and(written);
        }
        result
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn image(bytes: &mut [u8]) -> &[Cell<u8>] {
        Cell::from_mut(bytes).as_slice_of_cells()
    }

    #[test]
    fn offsets_are_checked() {
        let mut bytes = [0_u8; 256];
        let config = image(&mut bytes);
        for error in [
            config.read_u16(1).unwrap_err(),
            config.read_u32(2).unwrap_err(),
            config.read_u8(4096).unwrap_err(),
        ] {
            assert_eq!(error.status(), Status::INVALID_PARAMETER);
        }
        let conventional = config.read_u32(0x100).unwrap_err();
        assert_eq!(conventional.status(), Status::UNSUPPORTED);
        config.write_u32(0xfc, 0x0102_0304).unwrap();
        assert_eq!(config.read_u8(0xff).unwrap(), 1);
        assert_eq!(config.read_u16(0xfc).unwrap(), 0x0304);
    }

    #[test]
    fn headers_are_decoded() {
        let mut bytes = [0_u8; 64];
        bytes[..4].copy_from_slice(&[0xde, 0x10, 0x04, 0x1e]);
        bytes[8..12].copy_from_slice(&[0xa1, 0, 0, 3]);
        bytes[14] = 0x80;
        bytes[0x2c..0x30].copy_from_slice(&[0x58, 0x14, 0xcd, 0xab]);
        let header = read_header(image(&mut bytes)).unwrap().unwrap();
        assert_eq!((header.vendor_id, header.device_id), (0x10de, 0x1e04));
        assert_eq!((header.revision, header.class), (0xa1, 0x03_00_00));
        assert_eq!(header.kind, HeaderKind::Endpoint);
        assert!(header.multi_function);
        assert_eq!(header.subsystem, Some((0x1458, 0xabcd)));

        bytes[14] = 1;
        let header = read_header(image(&mut bytes)).unwrap().unwrap();
        assert_eq!(header.kind, HeaderKind::Bridge);
        assert_eq!(header.subsystem, None);

        let mut empty = [0xff_u8; 64];
        assert_eq!(read_header(image(&mut empty)).unwrap(), None);
    }

    #[test]
    fn saved_registers_go_back_without_clearing_the_status() {
        let mut bytes = [0_u8; 64];
        bytes[4..8].copy_from_slice(&[7, 0, 0x10, 0xf9]);
        bytes[0x20] = 0x40;
        let config = image(&mut bytes);
        let saved = SavedRegisters::capture(config, [0x04, 0x20]).unwrap();
        assert_eq!(saved.registers(), &[(0x04, 0xf910_0007), (0x20, 0x40)]);
        config.write_u32(0x04, 0).unwrap();
        config.write_u32(0x20, 0xffff_ffff).unwrap();
        saved.restore(config).unwrap();
        assert_eq!(config.read_u32(0x04).unwrap(), 7);
        assert_eq!(config.read_u32(0x20).unwrap(), 0x40);

        // In a bridge 0x1c is the I/O window with a status register, elsewhere a BAR.
        for (header_type, restored) in [(1, 0xffff_f1e1), (0x81, 0xffff_f1e1), (0, 0x2280_f1e1)] {
            config.write_u8(0x0e, header_type).unwrap();
            config.write_u32(0x1c, 0x2280_f1e1).unwrap();
            let saved = SavedRegisters::capture(config, [0x1c]).unwrap();
            config.write_u32(0x1c, 0xffff_ffff).unwrap();
            saved.restore(config).unwrap();
            assert_eq!(config.read_u32(0x1c).unwrap(), restored);
        }
    }
}
