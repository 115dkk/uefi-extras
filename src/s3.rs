//! The S3 boot script: register writes the firmware repeats when the machine wakes.
//!
//! A register that a driver sets during boot has its reset value again after suspend to RAM, for
//! drivers do not run on that path. What does run is the boot script, a list of operations recorded
//! during boot through the S3 Save State protocol of the Platform Initialization specification.
//! The protocol takes C variable arguments that differ per operation and that nothing checks.
//! [`S3SaveState`] has one typed function for each.
//!
//! Record from a driver that runs before the firmware signals that DXE has ended. Later many
//! firmwares lock the script.

use core::cell::UnsafeCell;
use core::ffi::{CStr, c_void};
use core::fmt;
use core::marker::PhantomPinned;
use core::ptr;
use core::time::Duration;

use uefi::proto::unsafe_protocol;
use uefi::{Result, Status, StatusExt, boot};

use crate::controller::{SharedProtocol, open_shared};
use crate::pci::{ConfigSpace, PciAddress};
use crate::{ConfigUnit, RegisterUnit};

const IO_WRITE: usize = 0x00;
const IO_READ_WRITE: usize = 0x01;
const MEMORY_WRITE: usize = 0x02;
const MEMORY_READ_WRITE: usize = 0x03;
const PCI_WRITE: usize = 0x04;
const PCI_READ_WRITE: usize = 0x05;
const STALL: usize = 0x07;
const DISPATCH: usize = 0x08;
const DISPATCH_2: usize = 0x09;
const INFORMATION: usize = 0x0a;
const PCI2_WRITE: usize = 0x0b;
const PCI2_READ_WRITE: usize = 0x0c;
const IO_POLL: usize = 0x0d;
const MEMORY_POLL: usize = 0x0e;
const PCI_POLL: usize = 0x0f;
const PCI2_POLL: usize = 0x10;

/// Most bytes of data in one entry. EDK II keeps the length of an entry, with its header, in 8
/// bits.
const ENTRY_BYTES: usize = 128;

type Write = unsafe extern "efiapi" fn(this: *const S3SaveState, opcode: usize, ...) -> Status;
type Label = unsafe extern "efiapi" fn(
    this: *const S3SaveState,
    before: uefi_raw::Boolean,
    create: uefi_raw::Boolean,
    position: *mut *mut c_void,
    label: *const u8,
) -> Status;

/// `EFI_S3_SAVE_STATE_PROTOCOL`: appends operations to the boot script.
///
/// The operations run in the order in which they were recorded, before the operating system gets
/// control, with paging off or identity mapped. Addresses are physical.
///
/// ```no_run
/// use uefi::boot;
/// use uefi_extras::pci::PciAddress;
/// use uefi_extras::s3::S3SaveState;
///
/// # fn main() -> uefi::Result {
/// let script = S3SaveState::open()?;
/// let device = PciAddress::new(0, 0, 0x1f, 0).unwrap();
/// // Set bit 3 of the register at 0xdc again on every resume, and leave the others.
/// script.pci_read_write(device, 0xdc, 0x08_u8, !0x08)?;
/// # Ok(())
/// # }
/// ```
#[repr(C)]
#[unsafe_protocol("e857caf6-c046-45dc-be3f-ee0765fba887")]
pub struct S3SaveState {
    /// In a cell and pinned, because every driver has a pointer to the same interface, and safe
    /// code can have both a shared and a mutable reference to it.
    functions: UnsafeCell<Functions>,
    pinned: PhantomPinned,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Functions {
    write: Write,
    insert: *const c_void,
    label: Label,
    compare: *const c_void,
}

const _: () = assert!(size_of::<S3SaveState>() == 4 * size_of::<usize>());

impl S3SaveState {
    /// Opens the protocol without excluding other drivers, all of which share one script.
    ///
    /// # Errors
    ///
    /// Whatever the boot services return, `NOT_FOUND` on a platform without S3, or `UNSUPPORTED`
    /// after `ExitBootServices`.
    pub fn open() -> Result<SharedProtocol<Self>> {
        crate::require_boot_services()?;
        let handle = boot::get_handle_for_protocol::<Self>()?;
        // SAFETY: the driver that provides the script stays loaded, for the firmware uses it until
        // the operating system starts. A mutable reference does no harm, see `functions`.
        unsafe { open_shared(handle) }
    }

    fn functions(&self) -> Result<Functions> {
        crate::require_boot_services()?;
        // SAFETY: the interface is live, and the functions are plain pointers.
        Ok(unsafe { self.functions.get().read() })
    }

    /// Records writes to consecutive I/O ports.
    ///
    /// Here and in the other functions that take several values, more than 128 bytes become several
    /// entries. When one of them fails, those before it stay recorded.
    ///
    /// # Errors
    ///
    /// Whatever the firmware returns, `OUT_OF_RESOURCES` when the script is full, or `UNSUPPORTED`
    /// after `ExitBootServices`. The same holds for the other functions.
    pub fn io_write<U: RegisterUnit>(&self, port: u16, values: &[U]) -> Result {
        // SAFETY: a port is no memory of this program.
        unsafe { self.write_values(IO_WRITE, U::WIDTH, u64::from(port), values) }
    }

    /// Records writes of all values to the same I/O port.
    ///
    /// # Errors
    ///
    /// As [`io_write`](Self::io_write).
    pub fn io_write_fifo<U: RegisterUnit>(&self, port: u16, values: &[U]) -> Result {
        // SAFETY: a port is no memory of this program.
        unsafe { self.write_values(IO_WRITE, U::FIFO, u64::from(port), values) }
    }

    /// Records `port = port & mask | data`.
    ///
    /// # Errors
    ///
    /// As [`io_write`](Self::io_write).
    pub fn io_read_write<U: RegisterUnit>(&self, port: u16, data: U, mask: U) -> Result {
        // SAFETY: a port is no memory of this program.
        unsafe { self.read_write(IO_READ_WRITE, u64::from(port), data, mask) }
    }

    /// Records reading a port until `value & mask == data`, for at most `timeout`.
    ///
    /// # Errors
    ///
    /// As [`io_write`](Self::io_write).
    pub fn io_poll<U: RegisterUnit>(
        &self,
        port: u16,
        data: U,
        mask: U,
        timeout: Duration,
    ) -> Result {
        self.poll(IO_POLL, u64::from(port), data, mask, timeout)
    }

    /// Records writes to consecutive memory addresses.
    ///
    /// # Safety
    ///
    /// On resume the range must be registers of a device, or memory the operating system leaves
    /// alone because its type is `ACPI_NON_VOLATILE` or `RESERVED`.
    ///
    /// # Errors
    ///
    /// As [`io_write`](Self::io_write).
    pub unsafe fn memory_write<U: RegisterUnit>(&self, address: u64, values: &[U]) -> Result {
        // SAFETY: guaranteed by the caller.
        unsafe { self.write_values(MEMORY_WRITE, U::WIDTH, address, values) }
    }

    /// Records `memory = memory & mask | data`.
    ///
    /// # Safety
    ///
    /// As [`memory_write`](Self::memory_write).
    ///
    /// # Errors
    ///
    /// As [`io_write`](Self::io_write).
    pub unsafe fn memory_read_write<U: RegisterUnit>(
        &self,
        address: u64,
        data: U,
        mask: U,
    ) -> Result {
        // SAFETY: guaranteed by the caller.
        unsafe { self.read_write(MEMORY_READ_WRITE, address, data, mask) }
    }

    /// Records reading memory until `value & mask == data`, for at most `timeout`.
    ///
    /// # Errors
    ///
    /// As [`io_write`](Self::io_write).
    pub fn memory_poll<U: RegisterUnit>(
        &self,
        address: u64,
        data: U,
        mask: U,
        timeout: Duration,
    ) -> Result {
        self.poll(MEMORY_POLL, address, data, mask, timeout)
    }

    /// Records writes to consecutive registers in configuration space.
    ///
    /// # Errors
    ///
    /// As [`io_write`](Self::io_write), or `INVALID_PARAMETER` for registers outside the 4096
    /// bytes or an offset that is not a multiple of the width.
    pub fn pci_write<U: ConfigUnit>(
        &self,
        function: PciAddress,
        offset: u16,
        values: &[U],
    ) -> Result {
        check_registers::<U>(offset, values.len())?;
        let (mut offset, mut rest) = (offset, values);
        while !rest.is_empty() {
            // An entry that ends at a multiple of its size never crosses the offset 256, where the
            // encoding of registers changes.
            let room = (ENTRY_BYTES - usize::from(offset) % ENTRY_BYTES) / size_of::<U>();
            let (chunk, later) = rest.split_at(room.min(rest.len()));
            let register = function.register(offset);
            if function.segment() == 0 {
                // SAFETY: configuration space is no memory of this program.
                unsafe { self.write_entry(PCI_WRITE, U::WIDTH, register, chunk) }?;
            } else {
                // SAFETY: the arguments are those of EFI_BOOT_SCRIPT_PCI_CONFIG2_WRITE_OPCODE,
                // where the 16-bit segment is promoted to int, and the values are copied during
                // the call.
                unsafe {
                    (self.functions()?.write)(
                        self,
                        PCI2_WRITE,
                        U::WIDTH,
                        u32::from(function.segment()),
                        register,
                        chunk.len(),
                        chunk.as_ptr().cast::<c_void>(),
                    )
                }
                .to_result()?;
            }
            offset += size_of_val(chunk) as u16;
            rest = later;
        }
        Ok(())
    }

    /// Records `register = register & mask | data` in configuration space.
    ///
    /// # Errors
    ///
    /// As [`pci_write`](Self::pci_write).
    pub fn pci_read_write<U: ConfigUnit>(
        &self,
        function: PciAddress,
        offset: u16,
        data: U,
        mask: U,
    ) -> Result {
        check_registers::<U>(offset, 1)?;
        let register = function.register(offset);
        if function.segment() == 0 {
            // SAFETY: configuration space is no memory of this program.
            return unsafe { self.read_write(PCI_READ_WRITE, register, data, mask) };
        }
        // SAFETY: as in pci_write, for EFI_BOOT_SCRIPT_PCI_CONFIG2_READ_WRITE_OPCODE.
        unsafe {
            (self.functions()?.write)(
                self,
                PCI2_READ_WRITE,
                U::WIDTH,
                u32::from(function.segment()),
                register,
                ptr::from_ref(&data).cast::<c_void>(),
                ptr::from_ref(&mask).cast::<c_void>(),
            )
        }
        .to_result()
    }

    /// Records reading a register in configuration space until `value & mask == data`, for at most
    /// `timeout`.
    ///
    /// # Errors
    ///
    /// As [`pci_write`](Self::pci_write).
    pub fn pci_poll<U: ConfigUnit>(
        &self,
        function: PciAddress,
        offset: u16,
        data: U,
        mask: U,
        timeout: Duration,
    ) -> Result {
        check_registers::<U>(offset, 1)?;
        let register = function.register(offset);
        if function.segment() == 0 {
            return self.poll(PCI_POLL, register, data, mask, timeout);
        }
        // SAFETY: as in pci_write, for EFI_BOOT_SCRIPT_PCI_CONFIG2_POLL_OPCODE.
        unsafe {
            (self.functions()?.write)(
                self,
                PCI2_POLL,
                U::WIDTH,
                u32::from(function.segment()),
                register,
                ptr::from_ref(&data).cast::<c_void>(),
                ptr::from_ref(&mask).cast::<c_void>(),
                crate::hundred_nanoseconds(timeout),
            )
        }
        .to_result()
    }

    /// Records a pause, rounded up to whole microseconds.
    ///
    /// # Errors
    ///
    /// As [`io_write`](Self::io_write), or `INVALID_PARAMETER` for more than `u32::MAX`
    /// microseconds, of which EDK II reads only the lower half.
    pub fn stall(&self, duration: Duration) -> Result {
        let microseconds = u32::try_from(duration.as_nanos().div_ceil(1000))
            .map_err(|_| Status::INVALID_PARAMETER)?;
        // SAFETY: the argument is that of EFI_BOOT_SCRIPT_STALL_OPCODE.
        unsafe { (self.functions()?.write)(self, STALL, microseconds as usize) }.to_result()
    }

    /// Records a call of the function at `entry`.
    ///
    /// # Safety
    ///
    /// On resume there must be a function of type `EFI_STATUS (EFIAPI *)(EFI_HANDLE, VOID *)` for
    /// the mode the script runs in, with everything it uses, in memory the operating system leaves
    /// alone. Code of an ordinary driver does not qualify, since its memory is reused.
    ///
    /// # Errors
    ///
    /// As [`io_write`](Self::io_write).
    pub unsafe fn dispatch(&self, entry: u64) -> Result {
        // SAFETY: the argument is that of EFI_BOOT_SCRIPT_DISPATCH_OPCODE, and the caller answers
        // for the function.
        unsafe { (self.functions()?.write)(self, DISPATCH, entry) }.to_result()
    }

    /// Records a call of the function at `entry` with a pointer to `context`.
    ///
    /// # Safety
    ///
    /// As [`dispatch`](Self::dispatch), and `context` must suit the function.
    ///
    /// # Errors
    ///
    /// As [`io_write`](Self::io_write).
    pub unsafe fn dispatch_with(&self, entry: u64, context: u64) -> Result {
        // SAFETY: the arguments are those of EFI_BOOT_SCRIPT_DISPATCH_2_OPCODE, and the caller
        // answers for the function.
        unsafe { (self.functions()?.write)(self, DISPATCH_2, entry, context) }.to_result()
    }

    /// Records bytes that do nothing, to be found when the script is dumped.
    ///
    /// # Errors
    ///
    /// As [`io_write`](Self::io_write). EDK II has no room for more than some 240 bytes in one
    /// entry and returns `OUT_OF_RESOURCES`. `INVALID_PARAMETER` for more than 4 GiB.
    pub fn information(&self, text: &[u8]) -> Result {
        let length = u32::try_from(text.len()).map_err(|_| Status::INVALID_PARAMETER)?;
        let address = text.as_ptr().expose_provenance() as u64;
        // SAFETY: the arguments are those of EFI_BOOT_SCRIPT_INFORMATION_OPCODE, and the text is
        // copied during the call.
        unsafe { (self.functions()?.write)(self, INFORMATION, length, address) }.to_result()
    }

    /// Marks the end of the script with a name, unless the script has the name already.
    ///
    /// # Errors
    ///
    /// Whatever the firmware returns, `INVALID_PARAMETER` for an empty name.
    pub fn label(&self, name: &CStr) -> Result {
        let mut position = ptr::null_mut();
        // BeforeOrAfter is FALSE for the end of the table when there is no position.
        // SAFETY: the position is live and the name ends with a zero.
        unsafe {
            (self.functions()?.label)(
                self,
                false.into(),
                true.into(),
                &mut position,
                name.as_ptr().cast(),
            )
        }
        .to_result()
    }

    /// # Safety
    ///
    /// The caller answers for what the write does on resume.
    unsafe fn write_values<U: RegisterUnit>(
        &self,
        opcode: usize,
        width: u32,
        address: u64,
        values: &[U],
    ) -> Result {
        let chunks = values.chunks(ENTRY_BYTES / size_of::<U>());
        for (index, chunk) in (0..).zip(chunks) {
            let offset = if width == U::FIFO {
                0
            } else {
                index * ENTRY_BYTES as u64
            };
            // SAFETY: guaranteed by the caller.
            unsafe { self.write_entry(opcode, width, address.wrapping_add(offset), chunk) }?;
        }
        Ok(())
    }

    /// # Safety
    ///
    /// The caller answers for what the write does on resume.
    unsafe fn write_entry<U: RegisterUnit>(
        &self,
        opcode: usize,
        width: u32,
        address: u64,
        values: &[U],
    ) -> Result {
        // SAFETY: the three write opcodes share these arguments, and the values are copied during
        // the call.
        unsafe {
            (self.functions()?.write)(
                self,
                opcode,
                width,
                address,
                values.len(),
                values.as_ptr().cast::<c_void>(),
            )
        }
        .to_result()
    }

    /// # Safety
    ///
    /// The caller answers for what the write does on resume.
    unsafe fn read_write<U: RegisterUnit>(
        &self,
        opcode: usize,
        address: u64,
        data: U,
        mask: U,
    ) -> Result {
        // SAFETY: the three read-write opcodes share these arguments, and both values are copied
        // during the call.
        unsafe {
            (self.functions()?.write)(
                self,
                opcode,
                U::WIDTH,
                address,
                ptr::from_ref(&data).cast::<c_void>(),
                ptr::from_ref(&mask).cast::<c_void>(),
            )
        }
        .to_result()
    }

    fn poll<U: RegisterUnit>(
        &self,
        opcode: usize,
        address: u64,
        data: U,
        mask: U,
        timeout: Duration,
    ) -> Result {
        // SAFETY: the three poll opcodes share these arguments, both values are copied during the
        // call, and on resume the operation only reads.
        unsafe {
            (self.functions()?.write)(
                self,
                opcode,
                U::WIDTH,
                address,
                ptr::from_ref(&data).cast::<c_void>(),
                ptr::from_ref(&mask).cast::<c_void>(),
                crate::hundred_nanoseconds(timeout),
            )
        }
        .to_result()
    }
}

fn check_registers<U: ConfigUnit>(offset: u16, count: usize) -> Result {
    let width = size_of::<U>();
    let fits = usize::from(offset).is_multiple_of(width)
        && count
            .checked_mul(width)
            .and_then(|size| size.checked_add(usize::from(offset)))
            .is_some_and(|end| end <= 4096);
    if fits {
        Ok(())
    } else {
        Err(Status::INVALID_PARAMETER.into())
    }
}

impl fmt::Debug for S3SaveState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("S3SaveState")
            .finish_non_exhaustive()
    }
}

/// Configuration space that also records every write in the boot script.
///
/// Pass it to anything that takes a [`ConfigSpace`], and what that does now happens again on every
/// resume. Reads are not recorded, so a read-modify-write repeats the value that was written, not
/// the modification.
///
/// ```no_run
/// use uefi_extras::pci::{ConfigSpace, PciAddress, resizable_bars, BarSize};
/// use uefi_extras::s3::{RecordedConfig, S3SaveState};
///
/// # fn example(device: &impl ConfigSpace, address: PciAddress) -> uefi::Result {
/// let script = S3SaveState::open()?;
/// let config = RecordedConfig::new(device, address, &script);
/// for bar in resizable_bars(&config)? {
///     bar.resize(&config, BarSize::from_bytes(1 << 30).unwrap())?;
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct RecordedConfig<'a, C> {
    config: C,
    address: PciAddress,
    script: &'a S3SaveState,
}

impl<'a, C: ConfigSpace> RecordedConfig<'a, C> {
    /// Wraps the configuration space of the function at `address`.
    #[must_use]
    pub const fn new(config: C, address: PciAddress, script: &'a S3SaveState) -> Self {
        Self {
            config,
            address,
            script,
        }
    }
}

/// A write that cannot be recorded is an error, but has been carried out.
impl<C: ConfigSpace> ConfigSpace for RecordedConfig<'_, C> {
    fn read_u8(&self, offset: u16) -> Result<u8> {
        self.config.read_u8(offset)
    }
    fn read_u16(&self, offset: u16) -> Result<u16> {
        self.config.read_u16(offset)
    }
    fn read_u32(&self, offset: u16) -> Result<u32> {
        self.config.read_u32(offset)
    }
    fn write_u8(&self, offset: u16, value: u8) -> Result {
        self.config.write_u8(offset, value)?;
        self.script.pci_write(self.address, offset, &[value])
    }
    fn write_u16(&self, offset: u16, value: u16) -> Result {
        self.config.write_u16(offset, value)?;
        self.script.pci_write(self.address, offset, &[value])
    }
    fn write_u32(&self, offset: u16, value: u32) -> Result {
        self.config.write_u32(offset, value)?;
        self.script.pci_write(self.address, offset, &[value])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_outside_configuration_space_are_refused() {
        assert!(check_registers::<u32>(0xffc, 1).is_ok());
        assert!(check_registers::<u8>(0, 4096).is_ok());
        assert!(check_registers::<u32>(0xffc, 2).is_err());
        assert!(check_registers::<u32>(0x102, 1).is_err());
        assert!(check_registers::<u16>(0, usize::MAX).is_err());
        assert!(check_registers::<u8>(4096, 1).is_err());
    }
}
