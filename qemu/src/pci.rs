//! PCI, against devices that `xtask` adds to the machine: QEMU's educational device, and an NVMe
//! controller with a memory buffer behind a PCI Express root port.

use core::ptr::NonNull;
use core::time::Duration;

use uefi::boot::{self, ScopedProtocol, SearchType};
use uefi::proto::pci::root_bridge::PciRootBridgeIo;
use uefi::{Handle, Identify, Result, Status};
use uefi_extras::controller::{DetachedController, SharedProtocol, managing_drivers, open_shared};
use uefi_extras::pci::{
    ConfigSpace, DmaOperation, HeaderKind, PciIo, PciIoProtocolAttributes as Attributes,
    RootBridgeConfig, Space, bars, capabilities, extended_capabilities, find_capability,
    measure_bar, read_bridge, read_header, register, resizable_bars,
};

use crate::firmware::Test;
use crate::report::Report;

pub const TESTS: &[Test] = &[
    ("configuration space through both protocols", configuration),
    ("registers of a device", registers),
    ("DMA in both directions", dma),
    ("a BAR after a 64-bit BAR", bar_numbers),
    ("a bridge and its windows", bridge),
    ("a driver is detached and comes back", detach),
    (
        "the driver in the firmware heard the enumeration",
        enumeration,
    ),
];

const EDU: u32 = 0x11e8_1234;
/// Base class, subclass and interface of an NVMe controller.
const NVME: u32 = 0x01_08_02;

/// Opens a device without disturbing its driver.
fn open(handle: Handle) -> Result<SharedProtocol<PciIo>> {
    // SAFETY: nothing here stops the PCI bus driver.
    unsafe { open_shared(handle) }
}

fn find(matches: impl Fn(&PciIo) -> Result<bool>) -> Result<Handle> {
    for &handle in boot::locate_handle_buffer(SearchType::from_proto::<PciIo>())?.iter() {
        if matches(&*open(handle)?)? {
            return Ok(handle);
        }
    }
    Err(Status::NOT_FOUND.into())
}

pub fn edu() -> Result<ScopedProtocol<PciIo>> {
    boot::open_protocol_exclusive(find(|device| Ok(device.read_u32(0)? == EDU))?)
}

fn nvme() -> Result<Handle> {
    find(|device| Ok(read_header(device)?.is_some_and(|header| header.class == NVME)))
}

fn configuration() -> Result {
    let mut express = 0;
    for &handle in boot::locate_handle_buffer(SearchType::from_proto::<PciIo>())?.iter() {
        let device = open(handle)?;
        let address = device.location()?;
        let header = read_header(&*device)?.expect("a device that answers");
        let root = boot::get_handle_for_protocol::<PciRootBridgeIo>()?;
        // SAFETY: the host bridge driver stays loaded.
        let root = unsafe { open_shared::<PciRootBridgeIo>(root) }?;
        let root = RootBridgeConfig::shared(&root);
        assert_eq!(root.segment(), 0);
        let same = root.function(address);
        assert_eq!(read_header(&same)?, Some(header), "{address}");
        for capability in capabilities(&*device) {
            let offset = capability?.offset;
            assert_eq!(device.read_u16(offset)?, same.read_u16(offset)?);
        }
        for capability in extended_capabilities(&*device) {
            let capability = capability?;
            assert_ne!(capability.id, 0, "{address}");
            let offset = capability.offset;
            assert_eq!(device.read_u32(offset)?, same.read_u32(offset)?);
            express += 1;
        }
        assert_eq!(resizable_bars(&*device)?.iter().count(), 0);
        let error = device.read_u32(2).unwrap_err();
        assert_eq!(error.status(), Status::INVALID_PARAMETER);
    }
    assert!(express > 0, "no extended capability anywhere");
    Ok(())
}

fn registers() -> Result {
    let device = edu()?;
    assert_eq!(
        find_capability(&*device, 0x05)?.map(|offset| offset >= 0x40),
        Some(true)
    );
    let before = device.attributes()?;
    assert!(device.supported_attributes()?.contains(Attributes::MEMORY));
    device.disable_attributes(Attributes::MEMORY)?;
    let enabled = device.enable_attributes_scoped(Attributes::MEMORY)?;
    assert!(device.attributes()?.contains(Attributes::MEMORY));
    assert_eq!(
        device.read_u16(register::COMMAND)? & register::COMMAND_MEMORY,
        2
    );

    let list = bars(&*device)?;
    let bar = list.at_register(0).unwrap();
    let region = device.bar_region(bar)?.expect("an assigned BAR");
    assert_eq!((region.number, region.length), (0, 1 << 20));
    assert_eq!(measure_bar(&*device, bar)?, 1 << 20);
    assert_eq!(bars(&*device)?, list);

    // The identification register, and one that inverts what is written to it.
    let read = |offset| device.read::<u32>(Space::Memory, region.number, offset);
    assert_eq!(read(0)? & 0xff, 0xed);
    device.write(Space::Memory, region.number, 4, 0x1234_5678_u32)?;
    device.flush()?;
    assert_eq!(read(4)?, !0x1234_5678);
    let mut values = [0_u32; 2];
    device.read_slice(Space::Memory, region.number, 0, &mut values)?;
    assert_eq!(values, [read(0)?, read(4)?]);
    device.read_fifo(Space::Memory, region.number, 4, &mut values)?;
    assert_eq!(values, [!0x1234_5678; 2]);

    // The device computes a factorial and clears bit 0 of its status when it is done.
    device.write(Space::Memory, region.number, 8, 5_u32)?;
    let second = Duration::from_secs(1);
    device.poll(Space::Memory, region.number, 0x20, 1_u32, 0, second)?;
    assert_eq!(read(8)?, 120);
    let never = device.poll(
        Space::Memory,
        region.number,
        4,
        u32::MAX,
        0,
        Duration::from_millis(1),
    );
    assert_eq!(never.unwrap_err().status(), Status::TIMEOUT);

    let outside = device.read::<u32>(Space::Memory, region.number, region.length);
    assert!(outside.is_err());
    enabled.restore()?;
    assert!(!device.attributes()?.contains(Attributes::MEMORY));
    device.enable_attributes(before)
}

/// The buffer inside the educational device.
const EDU_BUFFER: u64 = 0x4_0000;

fn transfer(device: &PciIo, source: u64, destination: u64, length: u64, command: u64) -> Result {
    for (offset, value) in [
        (0x80, source),
        (0x88, destination),
        (0x90, length),
        (0x98, command),
    ] {
        device.write(Space::Memory, 0, offset, value)?;
    }
    let second = Duration::from_secs(1);
    device
        .poll(Space::Memory, 0, 0x98, 1_u64, 0, second)
        .map(drop)
}

fn dma() -> Result {
    const START: u64 = 1;
    const TO_HOST: u64 = 2;
    let device = edu()?;
    let _enabled = device.enable_attributes_scoped(Attributes::MEMORY | Attributes::BUS_MASTER)?;

    let mut source = [0_u8; 256];
    for (value, byte) in (0..=255).zip(&mut source) {
        *byte = value;
    }
    let host = NonNull::from(source.as_mut_slice());
    // SAFETY: the array outlives the mapping, and the transfer is over before it ends.
    let mapping = unsafe { device.map(DmaOperation::DeviceReads, host) }?;
    assert_eq!(mapping.len(), 256);
    transfer(&device, mapping.device_address(), EDU_BUFFER, 256, START)?;
    mapping.unmap()?;

    let mut destination = [0_u8; 256];
    let host = NonNull::from(destination.as_mut_slice());
    // SAFETY: as above.
    let mapping = unsafe { device.map(DmaOperation::DeviceWrites, host) }?;
    let command = START | TO_HOST;
    transfer(&device, EDU_BUFFER, mapping.device_address(), 256, command)?;
    mapping.unmap()?;
    assert!(destination.into_iter().eq(0..=255));

    // SAFETY: every transfer is over before the buffer is dropped.
    let buffer = unsafe { device.allocate_buffer(1, Attributes::empty()) }?;
    assert_eq!(buffer.len(), 4096);
    assert_eq!(buffer.read::<u64>(0), 0);
    transfer(
        &device,
        EDU_BUFFER,
        buffer.device_address() + 16,
        16,
        command,
    )?;
    assert_eq!(buffer.read::<u32>(8), 0);
    assert_eq!(buffer.read::<u32>(16), 0x0302_0100);
    assert_eq!(buffer.read::<u16>(30), 0x0f0e);
    buffer.write(16, 0xa5a5_u16);
    assert_eq!(buffer.read::<u32>(16), 0x0302_a5a5);
    Ok(())
}

fn bar_numbers() -> Result {
    let device = open(nvme()?)?;
    let list = bars(&*device)?;
    // Registers 0 and 1 hold the first BAR, so the buffer in register 2 is the second.
    let first = list.at_register(0).unwrap();
    let buffer = list.at_register(2).unwrap();
    assert_eq!((first.ordinal, buffer.ordinal), (0, 1));
    let region = device.bar_region(buffer)?.expect("an assigned BAR");
    assert_eq!(region.number, 1, "EDK II counts BARs");
    assert_eq!(region.length, 2 << 20);
    assert_eq!(device.bar_region_at(2)?, Some(region));
    assert_eq!(region.base, buffer.address);
    let error = device.bar_region_at(1).unwrap_err();
    assert_eq!(error.status(), Status::NOT_FOUND);
    // What a driver gets that takes the register for the number.
    assert!(device.bar_attributes(2).is_err());
    let _enabled = device.enable_attributes_scoped(Attributes::MEMORY)?;
    // The version register of the controller, NVMe 1.x.
    let first = device.bar_region(first)?.unwrap();
    let version: u32 = device.read(Space::Memory, first.number, 8)?;
    assert_eq!(version >> 16, 1);
    Ok(())
}

fn bridge() -> Result {
    let device = open(nvme()?)?;
    let bus = device.location()?.bus();
    assert_ne!(bus, 0);
    let port = open(find(|device| {
        Ok(
            read_header(device)?.is_some_and(|header| header.kind == HeaderKind::Bridge)
                && read_bridge(device)?.secondary == bus,
        )
    })?)?;
    let windows = read_bridge(&*port)?;
    assert_eq!(windows.subordinate, bus);
    for bar in bars(&*device)?.iter() {
        if let Some(region) = device.bar_region(bar)? {
            let inside = [windows.memory, windows.prefetchable, windows.io]
                .into_iter()
                .flatten()
                .any(|window| {
                    window.base <= region.base && region.base + region.length - 1 <= window.limit
                });
            assert!(inside, "{region:?} outside {windows:?}");
        }
    }
    Ok(())
}

fn detach() -> Result {
    let handle = nvme()?;
    // The boot manager may have left the device alone.
    let _ = boot::connect_controller(handle, &[], None, true);
    let drivers = || managing_drivers(handle, &PciIo::GUID);
    let before = drivers()?;
    assert_eq!(before.len(), 1);
    let detached = DetachedController::detach::<PciIo>(handle)?;
    assert!(drivers()?.is_empty());
    detached.reattach()?;
    assert_eq!(drivers()?, before);
    drop(DetachedController::detach::<PciIo>(handle)?);
    assert_eq!(drivers()?, before);
    Ok(())
}

fn enumeration() -> Result {
    let report = Report::read()?;
    let devices = boot::locate_handle_buffer(SearchType::from_proto::<PciIo>())?.len();
    assert_eq!(report.controllers, devices as u64);
    assert_eq!(report.late, 0);
    Ok(())
}
