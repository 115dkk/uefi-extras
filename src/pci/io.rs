use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::fmt;
use core::mem::ManuallyDrop;
use core::ptr::{self, NonNull};
use core::slice;
use core::time::Duration;

use uefi::boot::{MemoryType, PAGE_SIZE};
use uefi::proto::unsafe_protocol;
use uefi::{Result, Status, StatusExt, boot};
use uefi_raw::protocol::pci::io::{
    PciIoProtocol, PciIoProtocolAttributeOperation, PciIoProtocolAttributes,
    PciIoProtocolOperation, PciIoProtocolWidth,
};
use uefi_raw::table::boot::AllocateType;

use super::bar::{Bar, BarKind};
use super::config::{ConfigSpace, check_offset};
use super::resource::{AddressSpace, ResourceKind, read_resources};
use super::{PciAddress, bars};
use crate::RegisterUnit;
use crate::pool::PoolVec;

/// `EFI_PCI_IO_PROTOCOL`: one PCI function, as its driver sees it.
///
/// Open it with [`uefi::boot::open_protocol_exclusive`] to take the device from its driver, or with
/// [`open_shared`](crate::controller::open_shared) to look without disturbing it. Every function
/// returns `UNSUPPORTED` after `ExitBootServices`, besides the errors it names.
///
/// ```no_run
/// use uefi::boot;
/// use uefi_extras::controller::open_shared;
/// use uefi_extras::pci::{ConfigSpace, PciIo, Space, bars};
///
/// # fn main() -> uefi::Result {
/// for &handle in boot::locate_handle_buffer(boot::SearchType::from_proto::<PciIo>())?.iter() {
///     // SAFETY: nobody stops the PCI bus driver meanwhile.
///     let device = unsafe { open_shared::<PciIo>(handle) }?;
///     uefi::println!("{} is {:#010x}", device.location()?, device.read_u32(0)?);
///     for bar in bars(&*device)?.iter() {
///         if let Some(region) = device.bar_region(bar)? {
///             let first: u32 = device.read(Space::Memory, region.number, 0)?;
///             uefi::println!("BAR {}: {:#x} bytes, {first:#x}", bar.register, region.length);
///         }
///     }
/// }
/// # Ok(())
/// # }
/// ```
#[repr(transparent)]
#[unsafe_protocol(PciIoProtocol::GUID)]
pub struct PciIo(UnsafeCell<PciIoProtocol>);

/// Which of the two address spaces a BAR maps.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Space {
    /// Memory.
    Memory,
    /// I/O ports.
    Io,
}

/// What the firmware says about the BAR it gives a number.
#[derive(Debug)]
#[non_exhaustive]
pub struct BarDescription {
    /// The attributes the BAR supports.
    pub supports: PciIoProtocolAttributes,
    /// Its ranges, usually one. A BAR that is not used has none, or one of length zero.
    pub resources: PoolVec<AddressSpace>,
}

/// A BAR as the firmware numbers and describes it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct BarRegion {
    /// The number to pass to [`PciIo::read`] and the other functions that take a BAR.
    pub number: u8,
    /// Address space of the BAR.
    pub space: Space,
    /// First address, as the processor sees it.
    pub base: u64,
    /// Number of bytes.
    pub length: u64,
}

impl PciIo {
    const fn raw(&self) -> *mut PciIoProtocol {
        self.0.get()
    }

    /// A copy of one member of the protocol, or `UNSUPPORTED` after `ExitBootServices`, when the
    /// protocol is gone.
    fn get<F>(&self, select: impl FnOnce(&PciIoProtocol) -> F) -> Result<F> {
        crate::require_boot_services()?;
        // SAFETY: the interface is valid while self is borrowed, and firmware does not change its
        // function pointers while they are copied.
        Ok(select(unsafe { &*self.raw() }))
    }

    /// Where the function is.
    ///
    /// # Errors
    ///
    /// Whatever `GetLocation` returns, or `DEVICE_ERROR` for numbers no PCI function has.
    pub fn location(&self) -> Result<PciAddress> {
        let (mut segment, mut bus, mut device, mut function) = (0, 0, 0, 0);
        // SAFETY: the four outputs are live.
        unsafe {
            self.get(|protocol| protocol.get_location)?(
                self.raw(),
                &mut segment,
                &mut bus,
                &mut device,
                &mut function,
            )
        }
        .to_result()?;
        let address = || {
            PciAddress::new(
                u16::try_from(segment).ok()?,
                u8::try_from(bus).ok()?,
                u8::try_from(device).ok()?,
                u8::try_from(function).ok()?,
            )
        };
        address().ok_or_else(|| Status::DEVICE_ERROR.into())
    }

    /// Fills `values` from consecutive registers of a BAR.
    ///
    /// `bar` is the number the firmware gives the BAR, see [`bar_region`](Self::bar_region).
    /// `offset` counts bytes from the start of the BAR.
    ///
    /// # Errors
    ///
    /// Whatever the firmware returns, `UNSUPPORTED` for a BAR or an offset the function does not
    /// have.
    pub fn read_slice<U: RegisterUnit>(
        &self,
        space: Space,
        bar: u8,
        offset: u64,
        values: &mut [U],
    ) -> Result {
        self.read_width(PciIoProtocolWidth(U::WIDTH), space, bar, offset, values)
    }

    /// Fills `values` by reading one register repeatedly.
    ///
    /// # Errors
    ///
    /// As [`read_slice`](Self::read_slice).
    pub fn read_fifo<U: RegisterUnit>(
        &self,
        space: Space,
        bar: u8,
        offset: u64,
        values: &mut [U],
    ) -> Result {
        self.read_width(PciIoProtocolWidth(U::FIFO), space, bar, offset, values)
    }

    fn read_width<U: RegisterUnit>(
        &self,
        width: PciIoProtocolWidth,
        space: Space,
        bar: u8,
        offset: u64,
        values: &mut [U],
    ) -> Result {
        let read = self.get(|protocol| match space {
            Space::Memory => protocol.mem.read,
            Space::Io => protocol.io.read,
        })?;
        // SAFETY: the buffer is valid for `len` values of the width U stands for.
        unsafe {
            read(
                self.raw(),
                width,
                bar,
                offset,
                values.len(),
                values.as_mut_ptr().cast(),
            )
        }
        .to_result()
    }

    /// Writes `values` to consecutive registers of a BAR.
    ///
    /// # Errors
    ///
    /// As [`read_slice`](Self::read_slice).
    pub fn write_slice<U: RegisterUnit>(
        &self,
        space: Space,
        bar: u8,
        offset: u64,
        values: &[U],
    ) -> Result {
        self.write_width(PciIoProtocolWidth(U::WIDTH), space, bar, offset, values)
    }

    /// Writes `values` one after the other to the same register.
    ///
    /// # Errors
    ///
    /// As [`read_slice`](Self::read_slice).
    pub fn write_fifo<U: RegisterUnit>(
        &self,
        space: Space,
        bar: u8,
        offset: u64,
        values: &[U],
    ) -> Result {
        self.write_width(PciIoProtocolWidth(U::FIFO), space, bar, offset, values)
    }

    fn write_width<U: RegisterUnit>(
        &self,
        width: PciIoProtocolWidth,
        space: Space,
        bar: u8,
        offset: u64,
        values: &[U],
    ) -> Result {
        let write = self.get(|protocol| match space {
            Space::Memory => protocol.mem.write,
            Space::Io => protocol.io.write,
        })?;
        // SAFETY: the buffer is valid for `len` values of the width U stands for.
        unsafe {
            write(
                self.raw(),
                width,
                bar,
                offset,
                values.len(),
                values.as_ptr().cast(),
            )
        }
        .to_result()
    }

    /// Reads one register of a BAR.
    ///
    /// # Errors
    ///
    /// As [`read_slice`](Self::read_slice).
    pub fn read<U: RegisterUnit>(&self, space: Space, bar: u8, offset: u64) -> Result<U> {
        let mut value = [U::default()];
        self.read_slice(space, bar, offset, &mut value)?;
        Ok(value[0])
    }

    /// Writes one register of a BAR.
    ///
    /// # Errors
    ///
    /// As [`read_slice`](Self::read_slice).
    pub fn write<U: RegisterUnit>(&self, space: Space, bar: u8, offset: u64, value: U) -> Result {
        self.write_slice(space, bar, offset, &[value])
    }

    /// Reads a register until `value & mask == expected` and returns the last value read.
    ///
    /// # Errors
    ///
    /// As [`read_slice`](Self::read_slice), or `TIMEOUT`.
    pub fn poll<U: RegisterUnit>(
        &self,
        space: Space,
        bar: u8,
        offset: u64,
        mask: U,
        expected: U,
        timeout: Duration,
    ) -> Result<U> {
        let poll = self.get(|protocol| match space {
            Space::Memory => protocol.poll_mem,
            Space::Io => protocol.poll_io,
        })?;
        let mut result = 0;
        // SAFETY: the output is live.
        unsafe {
            poll(
                self.raw(),
                PciIoProtocolWidth(U::WIDTH),
                bar,
                offset,
                mask.widen(),
                expected.widen(),
                crate::hundred_nanoseconds(timeout),
                &mut result,
            )
        }
        .to_result()?;
        // EDK II reports success after the first read when there is no time to wait.
        if result & mask.widen() == expected.widen() {
            Ok(U::truncate(result))
        } else {
            Err(Status::TIMEOUT.into())
        }
    }

    /// Waits until all posted writes have reached the device.
    ///
    /// # Errors
    ///
    /// Whatever `Flush` returns.
    pub fn flush(&self) -> Result {
        // SAFETY: the call has no argument besides the interface.
        unsafe { self.get(|protocol| protocol.flush)?(self.raw()) }.to_result()
    }

    fn attribute_operation(
        &self,
        operation: PciIoProtocolAttributeOperation,
        attributes: PciIoProtocolAttributes,
    ) -> Result<PciIoProtocolAttributes> {
        let mut result = PciIoProtocolAttributes::empty();
        // SAFETY: the output is live. The operations that ignore it accept a pointer as well.
        unsafe {
            self.get(|protocol| protocol.attributes)?(
                self.raw(),
                operation,
                attributes,
                &mut result,
            )
        }
        .to_result_with_val(|| result)
    }

    /// The attributes that are on.
    ///
    /// # Errors
    ///
    /// Whatever `Attributes` returns.
    pub fn attributes(&self) -> Result<PciIoProtocolAttributes> {
        self.attribute_operation(
            PciIoProtocolAttributeOperation::GET,
            PciIoProtocolAttributes::empty(),
        )
    }

    /// The attributes the function supports.
    ///
    /// # Errors
    ///
    /// Whatever `Attributes` returns.
    pub fn supported_attributes(&self) -> Result<PciIoProtocolAttributes> {
        self.attribute_operation(
            PciIoProtocolAttributeOperation::SUPPORTED,
            PciIoProtocolAttributes::empty(),
        )
    }

    /// Turns attributes on, such as `MEMORY` and `BUS_MASTER`, and leaves the others.
    ///
    /// # Errors
    ///
    /// Whatever `Attributes` returns, `UNSUPPORTED` when the function lacks one of them.
    pub fn enable_attributes(&self, attributes: PciIoProtocolAttributes) -> Result {
        self.attribute_operation(PciIoProtocolAttributeOperation::ENABLE, attributes)
            .map(drop)
    }

    /// Turns attributes off and leaves the others.
    ///
    /// # Errors
    ///
    /// Whatever `Attributes` returns.
    pub fn disable_attributes(&self, attributes: PciIoProtocolAttributes) -> Result {
        self.attribute_operation(PciIoProtocolAttributeOperation::DISABLE, attributes)
            .map(drop)
    }

    /// Turns attributes on until the guard is dropped, which restores all attributes as they were.
    /// The driver model asks every driver to do this in its `Start` and `Stop`.
    ///
    /// # Errors
    ///
    /// As [`enable_attributes`](Self::enable_attributes).
    pub fn enable_attributes_scoped(
        &self,
        attributes: PciIoProtocolAttributes,
    ) -> Result<AttributesGuard<'_>> {
        let original = self.attributes()?;
        self.enable_attributes(attributes)?;
        Ok(AttributesGuard {
            device: self,
            original,
        })
    }

    /// What the firmware says about the BAR it gives this number (`GetBarAttributes`).
    ///
    /// # Errors
    ///
    /// Whatever the firmware returns, `UNSUPPORTED` for a number it does not use, or
    /// `DEVICE_ERROR` for descriptors that cannot be read.
    pub fn bar_attributes(&self, number: u8) -> Result<BarDescription> {
        let mut supports = PciIoProtocolAttributes::empty();
        let mut list = ptr::null_mut();
        // SAFETY: both outputs are live.
        unsafe {
            self.get(|protocol| protocol.get_bar_attributes)?(
                self.raw(),
                number,
                &mut supports,
                &mut list,
            )
        }
        .to_result()?;
        let resources = match NonNull::new(list.cast::<u8>()) {
            None => PoolVec::new(),
            Some(list) => {
                // SAFETY: on success the firmware returns descriptors closed by an End Tag.
                let resources = unsafe { read_resources(list) };
                // SAFETY: the caller of GetBarAttributes frees the list, which is done here once.
                unsafe { boot::free_pool(list) }?;
                resources?
            }
        };
        Ok(BarDescription {
            supports,
            resources,
        })
    }

    /// Finds the number under which the firmware knows a BAR, and its range. `None` when the BAR
    /// has no address.
    ///
    /// The protocol functions take a number of a BAR, and the UEFI specification does not say
    /// whether that counts registers or BARs. The two differ after a 64-bit BAR. EDK II counts
    /// BARs, so the BAR in register 2 of a device whose first BAR has 64 bits is number 1, while
    /// drivers often pass 2. This tries both and accepts the number whose range starts at the
    /// address in the register.
    ///
    /// # Errors
    ///
    /// `NOT_FOUND` when neither number describes the BAR, or what `GetBarAttributes` returned for
    /// the last one tried.
    pub fn bar_region(&self, bar: &Bar) -> Result<Option<BarRegion>> {
        if bar.address == 0 {
            return Ok(None);
        }
        let (space, kind) = match bar.kind {
            BarKind::Io => (Space::Io, ResourceKind::Io),
            BarKind::Memory { .. } => (Space::Memory, ResourceKind::Memory),
        };
        let mut failure = Status::NOT_FOUND.into();
        let numbers = [bar.ordinal, bar.register];
        let numbers = if bar.ordinal == bar.register {
            &numbers[..1]
        } else {
            &numbers[..]
        };
        for &number in numbers {
            match self.bar_attributes(number) {
                Err(error) => failure = error,
                Ok(description) => {
                    let range = description.resources.iter().find(|range| {
                        range.kind == kind
                            && range.length != 0
                            && range.device_address() == bar.address
                    });
                    if let Some(range) = range {
                        return Ok(Some(BarRegion {
                            number,
                            space,
                            base: range.minimum,
                            length: range.length,
                        }));
                    }
                }
            }
        }
        Err(failure)
    }

    /// As [`bar_region`](Self::bar_region), for the BAR that starts at this register.
    ///
    /// # Errors
    ///
    /// As [`bar_region`](Self::bar_region) and [`bars`], or `NOT_FOUND` when no BAR starts there.
    pub fn bar_region_at(&self, register: u8) -> Result<Option<BarRegion>> {
        let bars = bars(self)?;
        self.bar_region(bars.at_register(register).ok_or(Status::NOT_FOUND)?)
    }

    /// The expansion ROM the firmware read from the device.
    #[must_use]
    pub fn rom_image(&self) -> Option<&[u8]> {
        let (image, size) = self
            .get(|protocol| (protocol.rom_image, protocol.rom_size))
            .ok()?;
        let size = usize::try_from(size).ok().filter(|size| *size != 0)?;
        let image = NonNull::new(image)?;
        // SAFETY: the firmware keeps a copy of the ROM of this size as long as the protocol.
        Some(unsafe { slice::from_raw_parts(image.as_ptr().cast(), size) })
    }

    /// Makes host memory reachable for the device.
    ///
    /// The firmware copies memory the device cannot reach. Turn the `DUAL_ADDRESS_CYCLE` attribute
    /// [on](Self::enable_attributes) for a device that can address more than 4 GiB.
    ///
    /// The mapping may be shorter than `host`, see [`DmaMapping::len`]. The device then needs
    /// several transfers. With [`DmaOperation::DeviceWrites`] the data is only in `host` once the
    /// mapping has been [unmapped](DmaMapping::unmap).
    ///
    /// # Safety
    ///
    /// * `host` must be valid for the direction of the transfer and must not be accessed otherwise
    ///   until the mapping is gone.
    /// * The device must have finished before the mapping is dropped, and `host` must not be freed
    ///   or reused before that, also when the mapping is forgotten.
    ///
    /// # Errors
    ///
    /// Whatever `Map` returns, or `DEVICE_ERROR` when it maps nothing.
    pub unsafe fn map(
        &self,
        operation: DmaOperation,
        host: NonNull<[u8]>,
    ) -> Result<DmaMapping<'_>> {
        let operation = match operation {
            DmaOperation::DeviceReads => PciIoProtocolOperation::BUS_MASTER_READ,
            DmaOperation::DeviceWrites => PciIoProtocolOperation::BUS_MASTER_WRITE,
        };
        // SAFETY: guaranteed by the caller.
        unsafe { self.map_raw(operation, host) }
    }

    /// # Safety
    ///
    /// As [`map`](Self::map).
    unsafe fn map_raw(
        &self,
        operation: PciIoProtocolOperation,
        host: NonNull<[u8]>,
    ) -> Result<DmaMapping<'_>> {
        let mut len = host.len();
        let mut device_address = 0;
        let mut mapping = ptr::null_mut();
        // SAFETY: the outputs are live, and the caller answers for the host memory.
        unsafe {
            self.get(|protocol| protocol.map)?(
                self.raw(),
                operation,
                host.as_ptr().cast(),
                &mut len,
                &mut device_address,
                &mut mapping,
            )
        }
        .to_result()?;
        let mapping = DmaMapping {
            device: self,
            mapping,
            device_address,
            len,
        };
        if len == 0 || len > host.len() {
            return Err(Status::DEVICE_ERROR.into());
        }
        Ok(mapping)
    }

    /// Allocates zeroed pages that the device and the processor use at the same time, for
    /// descriptor rings and the like, and maps them.
    ///
    /// `attributes` may contain `MEMORY_WRITE_COMBINE` and `MEMORY_CACHED`. The buffer lies below
    /// 4 GiB unless the `DUAL_ADDRESS_CYCLE` attribute of the device is [on](Self::enable_attributes),
    /// which says that it can reach further.
    ///
    /// # Safety
    ///
    /// The device must have stopped using the buffer before it is dropped.
    ///
    /// # Errors
    ///
    /// Whatever `AllocateBuffer` or `Map` returns, `INVALID_PARAMETER` for zero pages, or
    /// `OUT_OF_RESOURCES` when only a part could be mapped.
    pub unsafe fn allocate_buffer(
        &self,
        pages: usize,
        attributes: PciIoProtocolAttributes,
    ) -> Result<DmaBuffer<'_>> {
        let size = pages
            .checked_mul(PAGE_SIZE)
            .filter(|size| (1..=isize::MAX as usize).contains(size))
            .ok_or(Status::INVALID_PARAMETER)?;
        let mut host = ptr::null_mut();
        // SAFETY: the output is live. The allocation type is ignored but must be a valid one.
        unsafe {
            self.get(|protocol| protocol.allocate_buffer)?(
                self.raw(),
                AllocateType::ANY_PAGES,
                MemoryType::BOOT_SERVICES_DATA,
                pages,
                &mut host,
                attributes,
            )
        }
        .to_result()?;
        let host = NonNull::new(host.cast::<u8>()).ok_or(Status::DEVICE_ERROR)?;
        let memory = BufferMemory {
            device: self,
            host,
            pages,
        };
        // SAFETY: the pages are writable and nobody uses them yet.
        unsafe { host.write_bytes(0, size) };
        let slice = NonNull::slice_from_raw_parts(host, size);
        // SAFETY: the caller stops the device before the buffer, and with it the mapping, ends.
        let mapping =
            unsafe { self.map_raw(PciIoProtocolOperation::BUS_MASTER_COMMON_BUFFER, slice) }?;
        if mapping.len != size {
            return Err(Status::OUT_OF_RESOURCES.into());
        }
        Ok(DmaBuffer { mapping, memory })
    }
}

impl ConfigSpace for PciIo {
    fn read_u8(&self, offset: u16) -> Result<u8> {
        read_config(self, offset)
    }
    fn read_u16(&self, offset: u16) -> Result<u16> {
        read_config(self, offset)
    }
    fn read_u32(&self, offset: u16) -> Result<u32> {
        read_config(self, offset)
    }
    fn write_u8(&self, offset: u16, value: u8) -> Result {
        write_config(self, offset, value)
    }
    fn write_u16(&self, offset: u16, value: u16) -> Result {
        write_config(self, offset, value)
    }
    fn write_u32(&self, offset: u16, value: u32) -> Result {
        write_config(self, offset, value)
    }
}

fn read_config<U: RegisterUnit>(device: &PciIo, offset: u16) -> Result<U> {
    check_offset(offset, size_of::<U>())?;
    let mut value = U::default();
    // SAFETY: the buffer holds one value of the width U stands for.
    unsafe {
        device.get(|protocol| protocol.pci.read)?(
            device.raw(),
            PciIoProtocolWidth(U::WIDTH),
            u32::from(offset),
            1,
            ptr::from_mut(&mut value).cast(),
        )
    }
    .to_result()?;
    Ok(value)
}

fn write_config<U: RegisterUnit>(device: &PciIo, offset: u16, value: U) -> Result {
    check_offset(offset, size_of::<U>())?;
    // SAFETY: the buffer holds one value of the width U stands for.
    unsafe {
        device.get(|protocol| protocol.pci.write)?(
            device.raw(),
            PciIoProtocolWidth(U::WIDTH),
            u32::from(offset),
            1,
            ptr::from_ref(&value).cast(),
        )
    }
    .to_result()
}

impl fmt::Debug for PciIo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("PciIo").finish_non_exhaustive()
    }
}

/// Restores the attributes of a [`PciIo`] when dropped.
#[must_use = "the attributes are restored when this is dropped"]
pub struct AttributesGuard<'a> {
    device: &'a PciIo,
    original: PciIoProtocolAttributes,
}

impl AttributesGuard<'_> {
    /// The attributes that will be restored.
    #[must_use]
    pub const fn original(&self) -> PciIoProtocolAttributes {
        self.original
    }

    /// Restores the attributes.
    ///
    /// # Errors
    ///
    /// Whatever `Attributes` returns.
    pub fn restore(self) -> Result {
        ManuallyDrop::new(self).write_back()
    }

    fn write_back(&self) -> Result {
        self.device
            .attribute_operation(PciIoProtocolAttributeOperation::SET, self.original)
            .map(drop)
    }
}

impl Drop for AttributesGuard<'_> {
    fn drop(&mut self) {
        let _ = self.write_back();
    }
}

impl fmt::Debug for AttributesGuard<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttributesGuard")
            .field("original", &self.original)
            .finish_non_exhaustive()
    }
}

/// Who writes in a DMA transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum DmaOperation {
    /// The device reads what is in host memory now.
    DeviceReads,
    /// The device writes to host memory.
    DeviceWrites,
}

/// Host memory a device can reach, unmapped when dropped.
#[must_use = "the memory is unmapped when this is dropped"]
pub struct DmaMapping<'a> {
    device: &'a PciIo,
    mapping: *mut c_void,
    device_address: u64,
    len: usize,
}

impl DmaMapping<'_> {
    /// The address to give to the device.
    #[must_use]
    pub const fn device_address(&self) -> u64 {
        self.device_address
    }

    /// How many bytes are mapped, which may be less than was asked for.
    #[must_use]
    #[expect(clippy::len_without_is_empty, reason = "a mapping is never empty")]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Ends the mapping. After a transfer to host memory the data is there only if this succeeds.
    ///
    /// # Errors
    ///
    /// Whatever `Unmap` returns, `DEVICE_ERROR` when the data did not arrive.
    pub fn unmap(self) -> Result {
        ManuallyDrop::new(self).end()
    }

    fn end(&self) -> Result {
        // SAFETY: the token comes from Map of the same device and is used once.
        unsafe { self.device.get(|protocol| protocol.unmap)?(self.device.raw(), self.mapping) }
            .to_result()
    }
}

impl Drop for DmaMapping<'_> {
    fn drop(&mut self) {
        let _ = self.end();
    }
}

impl fmt::Debug for DmaMapping<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DmaMapping")
            .field("device_address", &self.device_address)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

struct BufferMemory<'a> {
    device: &'a PciIo,
    host: NonNull<u8>,
    pages: usize,
}

impl Drop for BufferMemory<'_> {
    fn drop(&mut self) {
        // After ExitBootServices the operating system owns the memory.
        let Ok(free) = self.device.get(|protocol| protocol.free_buffer) else {
            return;
        };
        // SAFETY: the pages come from AllocateBuffer of the same device and are freed once.
        let _ = unsafe { free(self.device.raw(), self.pages, self.host.as_ptr().cast()) };
    }
}

/// Memory that a device and the processor share, from [`PciIo::allocate_buffer`].
///
/// The device may change it at any time, so there are no references into it, only volatile
/// accesses.
#[must_use = "the buffer is freed when this is dropped"]
pub struct DmaBuffer<'a> {
    // Dropped in this order: the mapping has to end before its memory is freed.
    mapping: DmaMapping<'a>,
    memory: BufferMemory<'a>,
}

impl<'a> DmaBuffer<'a> {
    /// The address to give to the device.
    #[must_use]
    pub const fn device_address(&self) -> u64 {
        self.mapping.device_address
    }

    /// Size in bytes.
    #[must_use]
    #[expect(clippy::len_without_is_empty, reason = "a buffer is never empty")]
    pub const fn len(&self) -> usize {
        self.mapping.len
    }

    /// First byte, for accesses this type does not offer.
    #[must_use]
    pub const fn as_non_null(&self) -> NonNull<u8> {
        self.memory.host
    }

    /// The device the buffer belongs to.
    #[must_use]
    pub const fn device(&self) -> &'a PciIo {
        self.mapping.device
    }

    /// # Panics
    ///
    /// As documented at the callers.
    #[track_caller]
    fn slot<U: RegisterUnit>(&self, offset: usize) -> NonNull<U> {
        assert!(
            offset.is_multiple_of(size_of::<U>())
                && offset
                    .checked_add(size_of::<U>())
                    .is_some_and(|end| end <= self.len()),
            "access outside the buffer or not aligned"
        );
        // SAFETY: the offset lies in the buffer.
        unsafe { self.memory.host.byte_add(offset) }.cast()
    }

    /// Reads a value the device may have written.
    ///
    /// # Panics
    ///
    /// When `offset` is not a multiple of the width or lies outside the buffer.
    #[must_use]
    #[track_caller]
    pub fn read<U: RegisterUnit>(&self, offset: usize) -> U {
        // SAFETY: slot checked bounds and alignment, and every bit pattern is a value of U.
        unsafe { self.slot::<U>(offset).read_volatile() }
    }

    /// Writes a value for the device to read.
    ///
    /// # Panics
    ///
    /// When `offset` is not a multiple of the width or lies outside the buffer.
    #[track_caller]
    pub fn write<U: RegisterUnit>(&self, offset: usize, value: U) {
        // SAFETY: slot checked bounds and alignment.
        unsafe { self.slot::<U>(offset).write_volatile(value) };
    }
}

impl fmt::Debug for DmaBuffer<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.mapping.fmt(formatter)
    }
}

#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use core::mem::MaybeUninit;
    use std::vec::Vec;

    use super::super::resource::tests::descriptor;
    use super::*;
    use crate::mock;

    std::thread_local! {
        /// The descriptor list for each number the firmware uses.
        static BARS: RefCell<Vec<(u8, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
        static MAPPED: Cell<usize> = const { Cell::new(0) };
        static MAP_LIMIT: Cell<usize> = const { Cell::new(usize::MAX) };
    }

    /// Reads 5 once and, like EDK II, calls that a success when there is no time to wait.
    unsafe extern "efiapi" fn poll(
        _this: *mut PciIoProtocol,
        width: PciIoProtocolWidth,
        _bar: u8,
        _offset: u64,
        mask: u64,
        value: u64,
        delay: u64,
        result: *mut u64,
    ) -> Status {
        assert_eq!(width, PciIoProtocolWidth::UINT16);
        // SAFETY: the caller passes a live output.
        unsafe { result.write(5) };
        if 5 & mask == value || delay == 0 {
            Status::SUCCESS
        } else {
            Status::TIMEOUT
        }
    }

    unsafe extern "efiapi" fn get_bar_attributes(
        _this: *mut PciIoProtocol,
        number: u8,
        _supports: *mut PciIoProtocolAttributes,
        resources: *mut *mut c_void,
    ) -> Status {
        BARS.with_borrow(|bars| {
            let Some((_, list)) = bars.iter().find(|(known, _)| *known == number) else {
                return Status::UNSUPPORTED;
            };
            let mut list = list.clone();
            list.extend([0x79, 0]);
            // SAFETY: the caller passes a live output.
            unsafe { resources.write(mock::hand_over_slice(&list).cast()) };
            Status::SUCCESS
        })
    }

    unsafe extern "efiapi" fn map(
        _this: *mut PciIoProtocol,
        operation: PciIoProtocolOperation,
        _host: *mut c_void,
        size: *mut usize,
        address: *mut u64,
        mapping: *mut *mut c_void,
    ) -> Status {
        assert_eq!(operation, PciIoProtocolOperation::BUS_MASTER_WRITE);
        // SAFETY: the caller passes a live size.
        let wanted = unsafe { size.read() };
        // SAFETY: as above.
        unsafe { size.write(wanted.min(MAP_LIMIT.get())) };
        // SAFETY: the caller passes live outputs.
        unsafe { address.write(0x1000) };
        // SAFETY: as above.
        unsafe { mapping.write(ptr::null_mut()) };
        MAPPED.set(MAPPED.get() + 1);
        Status::SUCCESS
    }

    unsafe extern "efiapi" fn unmap(_this: *mut PciIoProtocol, _mapping: *mut c_void) -> Status {
        MAPPED.set(MAPPED.get() - 1);
        Status::SUCCESS
    }

    /// Runs a test on a device whose other functions are null.
    fn with_device(bars: &[(u8, Vec<u8>)], test: impl FnOnce(&PciIo)) {
        let firmware = mock::boot();
        BARS.set(bars.to_vec());
        let mut protocol = MaybeUninit::<PciIoProtocol>::zeroed();
        let raw = protocol.as_mut_ptr();
        // SAFETY: the protocol is live and not shared yet, here and below.
        unsafe { (*raw).get_bar_attributes = get_bar_attributes };
        // SAFETY: as above.
        unsafe { (*raw).map = map };
        // SAFETY: as above.
        unsafe { (*raw).unmap = unmap };
        // SAFETY: as above.
        unsafe { (*raw).poll_mem = poll };
        // SAFETY: PciIo is transparent, and the protocol outlives the test.
        test(unsafe { &*raw.cast::<PciIo>() });
        assert_eq!(firmware.live_allocations(), 0);
    }

    fn memory(base: u64, translation: u64, length: u64) -> Vec<u8> {
        descriptor(0x8a, 0, [64, base, base + length - 1, translation, length])
    }

    /// The BAR in register 2, after a 64-bit one.
    const BAR: Bar = Bar {
        register: 2,
        ordinal: 1,
        kind: BarKind::Memory {
            wide: false,
            prefetchable: false,
        },
        address: 0xf600_0000,
    };

    #[test]
    fn a_bar_is_found_under_either_numbering() {
        let first = memory(0x60_0000_0000, 0, 1 << 20);
        let second = memory(0xf600_0000, 0, 1 << 16);
        for (list, number) in [
            // EDK II counts BARs, another firmware registers.
            (std::vec![(0, first.clone()), (1, second.clone())], 1),
            (std::vec![(0, first.clone()), (2, second.clone())], 2),
            // Number 1 exists here, but is the upper half of the first BAR.
            (
                std::vec![(0, first.clone()), (1, first.clone()), (2, second)],
                2,
            ),
        ] {
            with_device(&list, |device| {
                let region = device.bar_region(&BAR).unwrap().unwrap();
                assert_eq!(region.number, number);
                assert_eq!((region.base, region.length), (0xf600_0000, 1 << 16));
                assert_eq!(region.space, Space::Memory);
            });
        }
        with_device(&[(0, first)], |device| {
            let error = device.bar_region(&BAR).unwrap_err();
            assert_eq!(error.status(), Status::UNSUPPORTED);
            let unassigned = Bar { address: 0, ..BAR };
            assert_eq!(device.bar_region(&unassigned).unwrap(), None);
        });
    }

    #[test]
    fn a_translated_bar_is_matched_by_its_bus_address() {
        // The processor sees the BAR at 0x4000_0000 + 0xf600_0000.
        let list = [(
            1,
            memory(0x1_3600_0000, 0_u64.wrapping_sub(0x4000_0000), 4096),
        )];
        with_device(&list, |device| {
            let region = device.bar_region(&BAR).unwrap().unwrap();
            assert_eq!(region.base, 0x1_3600_0000);
        });
    }

    #[test]
    fn unreadable_descriptors_are_an_error_and_are_freed() {
        let fixed = std::vec![0x86, 9, 0, 1, 0, 0, 0, 0x80, 0, 0x10, 0, 0];
        with_device(&[(0, fixed)], |device| {
            let error = device.bar_attributes(0).unwrap_err();
            assert_eq!(error.status(), Status::DEVICE_ERROR);
        });
    }

    #[test]
    fn polling_succeeds_only_with_the_expected_value() {
        with_device(&[], |device| {
            let poll = |mask, expected, timeout| {
                device.poll::<u16>(Space::Memory, 0, 0, mask, expected, timeout)
            };
            for timeout in [Duration::ZERO, Duration::from_millis(1)] {
                assert_eq!(poll(4, 4, timeout).unwrap(), 5);
                let error = poll(2, 2, timeout).unwrap_err();
                assert_eq!(error.status(), Status::TIMEOUT);
            }
        });
    }

    #[test]
    fn a_mapping_tells_its_length_and_ends_once() {
        with_device(&[], |device| {
            let mut buffer = [0_u8; 100];
            let mut map = |limit| {
                MAP_LIMIT.set(limit);
                let host = NonNull::from(buffer.as_mut_slice());
                // SAFETY: no device writes to the buffer.
                unsafe { device.map(DmaOperation::DeviceWrites, host) }
            };
            let mapping = map(40).unwrap();
            assert_eq!((mapping.len(), mapping.device_address()), (40, 0x1000));
            assert_eq!(MAPPED.get(), 1);
            mapping.unmap().unwrap();
            assert_eq!(MAPPED.get(), 0);
            drop(map(usize::MAX).unwrap());
            assert_eq!(MAPPED.get(), 0);
            let error = map(0).unwrap_err();
            assert_eq!(error.status(), Status::DEVICE_ERROR);
            assert_eq!(MAPPED.get(), 0);
        });
    }

    #[test]
    fn nothing_is_called_after_boot_services() {
        with_device(&[], |device| {
            MAP_LIMIT.set(usize::MAX);
            let mut buffer = [0_u8; 16];
            let host = NonNull::from(buffer.as_mut_slice());
            // SAFETY: no device writes to the buffer.
            let mapping = unsafe { device.map(DmaOperation::DeviceWrites, host) }.unwrap();
            // SAFETY: with_device holds the firmware.
            unsafe { mock::end_boot_services() };
            // A call of unmap would lower the count.
            drop(mapping);
            assert_eq!(MAPPED.take(), 1);
            // This function is null in the mock.
            let error = device.read_u32(0).unwrap_err();
            assert_eq!(error.status(), Status::UNSUPPORTED);
            assert!(device.rom_image().is_none());
        });
    }
}
