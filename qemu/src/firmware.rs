//! Everything except PCI.

use core::mem::offset_of;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;

use uefi::boot::{self, AllocateType, MemoryType, TimerTrigger, Tpl};
use uefi::proto::pci::PciIoAddress;
use uefi::proto::pci::root_bridge::PciRootBridgeIo;
use uefi::proto::unsafe_protocol;
use uefi::runtime::{self, VariableVendor};
use uefi::{Guid, Handle, Identify, Result, Status, cstr16, guid};
use uefi_extras::controller::open_shared;
use uefi_extras::dxe::{DxeServices, GcdAllocate, GcdMemoryType};
use uefi_extras::event::{NotifyEvent, ProtocolWatch};
use uefi_extras::hook::ProtocolHook;
use uefi_extras::host_bridge::{self, ControllerPhase, HostBridgeResourceAllocation};
use uefi_extras::load_option::{self, LoadOption, LoadOptionAttributes, OptionKind};
use uefi_extras::pages::Pages;
use uefi_extras::pci::{ConfigSpace, PciAddress, RootBridgeConfig};
use uefi_extras::pool::{PoolBox, PoolVec};
use uefi_extras::sync::{BspOnly, TplCell, TplCellError};
use uefi_extras::tpl::{self, NotifyTpl};
use uefi_extras::variable::{self, VariableNames};

pub type Test = (&'static str, fn() -> Result);

pub const TESTS: &[Test] = &[
    ("pool memory", pool_memory),
    ("pages", pages),
    ("task priority", task_priority),
    ("a timer runs its closure", timer),
    (
        "an event group and an event that drops itself",
        event_lifetime,
    ),
    ("protocols are watched", protocol_watch),
    ("a protocol function is hooked", protocol_hook),
    ("the GCD map and an MMIO reservation", gcd),
    ("variables", variables),
    ("load options", load_options),
    ("the host bridge announces controllers", host_bridge),
];

fn pool_memory() -> Result {
    // More than the machine has. A Vec would end the program here.
    let error = PoolVec::<u8>::with_capacity(1 << 40).unwrap_err();
    assert_eq!(error.status(), Status::OUT_OF_RESOURCES);

    #[repr(align(4096))]
    #[derive(Clone, Copy)]
    struct Aligned(u32);
    let mut array = PoolVec::new();
    for index in 0..50 {
        array.push(Aligned(index))?;
    }
    assert!(array.as_ptr().addr().is_multiple_of(4096));
    assert!(array.iter().map(|value| value.0).eq(0..50));

    let boxed = PoolBox::new_in(MemoryType::RUNTIME_SERVICES_DATA, [7_u64; 100])?;
    assert_eq!(boxed.into_inner(), [7; 100]);

    // The firmware can free what into_raw_parts returns.
    let (pointer, ..) = PoolVec::from_slice(&[1_u32, 2, 3])?.into_raw_parts();
    // SAFETY: the array gave the allocation up.
    unsafe { boot::free_pool(pointer.cast()) }
}

fn pages() -> Result {
    let limit = 0xffff_ffff;
    let mut pages = Pages::allocate(
        AllocateType::MaxAddress(limit),
        MemoryType::BOOT_SERVICES_DATA,
        3,
    )?;
    assert!(pages.physical_address() < limit);
    assert!(pages.iter().all(|byte| *byte == 0));
    pages.fill(0xff);
    let address = pages.physical_address();
    drop(pages);
    // The range is free again.
    Pages::allocate(
        AllocateType::Address(address),
        MemoryType::BOOT_SERVICES_DATA,
        3,
    )
    .map(drop)
}

fn task_priority() -> Result {
    static CELL: TplCell<u32> = TplCell::new(NotifyTpl::Callback, 1);

    assert_eq!(tpl::current(), Tpl::APPLICATION);
    CELL.with(|value| {
        assert_eq!(tpl::current(), Tpl::CALLBACK);
        assert_eq!(CELL.with(|_| ()), Err(TplCellError::Busy));
        *value += 1;
    })
    .unwrap();
    tpl::with_raised(NotifyTpl::Notify, || {
        assert_eq!(tpl::current(), Tpl::NOTIFY);
        assert_eq!(CELL.with(|_| ()), Err(TplCellError::AboveCeiling));
        let lower = tpl::with_raised(NotifyTpl::Callback, || ());
        assert_eq!(lower.unwrap_err().status(), Status::ACCESS_DENIED);
    })?;
    assert_eq!(tpl::current(), Tpl::APPLICATION);
    assert_eq!(CELL.with(|value| *value), Ok(2));
    Ok(())
}

fn timer() -> Result {
    static TICKS: TplCell<u32> = TplCell::new(NotifyTpl::Notify, 0);
    let ticks = || TICKS.with(|ticks| *ticks).unwrap();

    // SAFETY: the event is dropped in this function.
    let timer = unsafe {
        NotifyEvent::timer(NotifyTpl::Notify, |_| {
            assert_eq!(tpl::current(), Tpl::NOTIFY);
            TICKS.with(|ticks| *ticks += 1).unwrap();
        })
    }?;
    timer.set_timer(TimerTrigger::Periodic(Duration::from_millis(10)))?;
    while ticks() < 3 {
        boot::stall(Duration::from_millis(1));
    }
    // Interrupts still arrive, but the notification waits until the value is free.
    TICKS
        .with(|ticks| {
            let before = *ticks;
            boot::stall(Duration::from_millis(50));
            assert_eq!(*ticks, before);
        })
        .unwrap();
    timer.set_timer(TimerTrigger::Cancel)?;
    let last = ticks();
    assert!(last > 3);
    boot::stall(Duration::from_millis(50));
    assert_eq!(ticks(), last);
    Ok(())
}

fn event_lifetime() -> Result {
    const GROUP: Guid = guid!("2b8a54ce-0d2c-4a35-9d1f-6e0f7e6e3a01");
    static RUNS: AtomicU32 = AtomicU32::new(0);
    type Callback = fn(&uefi::Event);
    static SELF: TplCell<BspOnly<Option<NotifyEvent<Callback>>>> =
        // SAFETY: this program runs on the bootstrap processor only.
        TplCell::new(NotifyTpl::Callback, unsafe { BspOnly::new(None) });

    let count: Callback = |_| {
        RUNS.fetch_add(1, Ordering::Relaxed);
    };
    // SAFETY: both events are dropped in this function.
    let first = unsafe { NotifyEvent::on_group(&GROUP, NotifyTpl::Callback, count) }?;
    // SAFETY: as above.
    let second = unsafe { NotifyEvent::on_group(&GROUP, NotifyTpl::Callback, count) }?;
    first.signal()?;
    assert_eq!(RUNS.load(Ordering::Relaxed), 2);
    drop(first);
    second.signal()?;
    assert_eq!(RUNS.load(Ordering::Relaxed), 3);

    let suicide: Callback = |_| {
        let own = SELF.with(|own| own.take()).unwrap();
        assert!(own.is_some());
        drop(own);
        RUNS.store(100, Ordering::Relaxed);
    };
    // SAFETY: the event drops itself when it is signaled below.
    let event = unsafe { NotifyEvent::on_signal(NotifyTpl::Callback, suicide) }?;
    // SAFETY: the clone is used once, before the event is closed.
    let handle = unsafe { event.event().unsafe_clone() };
    SELF.with(|own| **own = Some(event)).unwrap();
    boot::signal_event(&handle)?;
    assert_eq!(RUNS.load(Ordering::Relaxed), 100);
    assert!(SELF.with(|own| own.is_none()).unwrap());
    Ok(())
}

type Answer = unsafe extern "efiapi" fn(this: *mut Oracle, value: u32) -> u32;

#[repr(C)]
#[unsafe_protocol("77d05b0c-9c9b-4d52-9b8c-6a5f2f6d1c02")]
struct Oracle {
    answer: Answer,
}

unsafe extern "efiapi" fn double(_this: *mut Oracle, value: u32) -> u32 {
    value * 2
}

/// Installs a protocol on a new handle. It is never removed, like that of a driver.
fn install_oracle() -> Result<Handle> {
    let oracle = PoolBox::new(Oracle { answer: double })?.into_raw();
    // SAFETY: the interface stays in memory and suits the GUID.
    unsafe {
        boot::install_protocol_interface(None, &Oracle::GUID, oracle.as_ptr().cast_const().cast())
    }
}

fn protocol_watch() -> Result {
    static SEEN: TplCell<BspOnly<PoolVec<Handle>>> =
        // SAFETY: this program runs on the bootstrap processor only.
        TplCell::new(NotifyTpl::Callback, unsafe { BspOnly::new(PoolVec::new()) });
    let seen = || SEEN.with(|seen| PoolVec::from_slice(seen)).unwrap();

    let first = install_oracle()?;
    // SAFETY: the watch is dropped in this function.
    let watch = unsafe {
        ProtocolWatch::<Oracle, _>::new(NotifyTpl::Callback, |handle| {
            SEEN.with(|seen| seen.push(handle)).unwrap().unwrap();
        })
    }?;
    assert_eq!(seen()?.as_slice(), [first]);
    let second = install_oracle()?;
    assert_eq!(seen()?.as_slice(), [first, second]);
    drop(watch);
    install_oracle()?;
    assert_eq!(seen()?.len(), 2);
    Ok(())
}

fn protocol_hook() -> Result {
    // SAFETY: `answer` is a function pointer of type Answer.
    static HOOK: ProtocolHook<Oracle, Answer> =
        unsafe { ProtocolHook::at_offset(offset_of!(Oracle, answer)) };
    unsafe extern "efiapi" fn hooked(this: *mut Oracle, value: u32) -> u32 {
        // SAFETY: the arguments are the caller's own.
        1 + unsafe { HOOK.original(this).unwrap()(this, value) }
    }
    let ask = |handle| -> Result<u32> {
        let mut oracle = boot::open_protocol_exclusive::<Oracle>(handle)?;
        let oracle = ptr::from_mut(&mut *oracle);
        // SAFETY: the interface is live.
        let answer = unsafe { (*oracle).answer };
        // SAFETY: the function belongs to the interface.
        Ok(unsafe { answer(oracle, 21) })
    };
    let handle = install_oracle()?;
    assert_eq!(ask(handle)?, 42);
    // SAFETY: the hook is uninstalled below.
    let count = unsafe { HOOK.install(hooked) }?;
    assert!(count >= 4);
    assert_eq!(ask(handle)?, 43);
    // SAFETY: no call of the hook is running.
    unsafe { HOOK.uninstall() }?;
    assert_eq!(ask(handle)?, 42);
    Ok(())
}

fn gcd() -> Result {
    let services = DxeServices::get()?;
    let map = services.memory_space_map()?;
    let mut next = 0;
    for range in &map {
        assert_eq!(range.base, next, "the map has a gap");
        next = range.base + range.length;
    }
    let code = gcd as fn() -> Result as usize as u64;
    let here = services.memory_space_descriptor(code)?;
    assert_eq!(here.memory_type, GcdMemoryType::SYSTEM_MEMORY);
    assert!(!here.is_free());

    let size = 1 << 20;
    let reserve = |place| {
        services.allocate_memory_space(place, GcdMemoryType::MEMORY_MAPPED_IO, size, size, None)
    };
    // Give the firmware a range of its own if it has none left.
    let free = map
        .iter()
        .find(|range| range.is_free() && range.memory_type == GcdMemoryType::NON_EXISTENT)
        .expect("a range that nothing decodes");
    let base = (free.base + free.length - size) & !(size - 1);
    // SAFETY: nothing decodes the range, and this program does not touch it.
    unsafe {
        services.add_memory_space(
            GcdMemoryType::MEMORY_MAPPED_IO,
            base,
            size,
            uefi_raw::table::boot::MemoryAttribute::UNCACHEABLE,
        )
    }?;
    let range = reserve(GcdAllocate::At(base))?;
    assert_eq!((range.base(), range.length()), (base, size));
    let owner = services.memory_space_descriptor(base)?.image;
    assert_eq!(owner, Some(boot::image_handle()));
    assert!(reserve(GcdAllocate::At(base)).is_err());
    drop(range);
    assert!(services.memory_space_descriptor(base)?.is_free());
    reserve(GcdAllocate::At(base))?.release()?;
    services.remove_memory_space(base, size)?;
    assert!(!services.io_space_map()?.is_empty());
    services.io_space_descriptor(0x80).map(drop)
}

fn variables() -> Result {
    let vendor = VariableVendor(guid!("0a3a1f3e-5c5b-4c61-8d6d-3f2a7b1c4d03"));
    let name = cstr16!("UefiExtras");
    let attributes = runtime::VariableAttributes::BOOTSERVICE_ACCESS;
    runtime::set_variable(name, &vendor, attributes, &[9; 200])?;
    let (data, read_attributes) = variable::read(name, &vendor, 200)?;
    assert_eq!(data.as_slice(), [9; 200]);
    assert_eq!(read_attributes, attributes);
    let error = variable::read(name, &vendor, 199).unwrap_err();
    assert_eq!(error.status(), Status::BAD_BUFFER_SIZE);

    let mut names = VariableNames::new()?;
    let (mut count, mut found) = (0, false);
    while let Some((listed, listed_vendor)) = names.next()? {
        count += 1;
        found |= listed == name && listed_vendor == vendor;
    }
    assert!(found && count > 10, "{count} variables");
    runtime::delete_variable(name, &vendor)?;
    // This build of EDK II has no Secure Boot support or no key.
    let state = variable::secure_boot_state()?;
    assert!(state.is_none_or(|state| !state.enabled && state.setup_mode));
    Ok(())
}

fn load_options() -> Result {
    let order = load_option::order(OptionKind::Boot)?;
    assert!(!order.is_empty());
    for &number in &order {
        let bytes = load_option::read(OptionKind::Boot, number)?;
        let option = LoadOption::parse(&bytes).unwrap();
        assert!(option.device_path().is_some());
        assert_eq!(option.encode()?, bytes);
    }

    let image = boot::image_handle();
    let path =
        boot::open_protocol_exclusive::<uefi::proto::device_path::LoadedImageDevicePath>(image)?;
    let option = LoadOption::new(
        LoadOptionAttributes::ACTIVE,
        cstr16!("uefi-extras"),
        &path,
        b"data",
    )
    .unwrap();
    let number = load_option::add(OptionKind::Boot, &option)?;
    assert!(!order.contains(&number));
    let bytes = load_option::read(OptionKind::Boot, number)?;
    let read = LoadOption::parse(&bytes).unwrap();
    assert!(read.description().eq("uefi-extras".chars()));
    assert_eq!(read.optional_data, b"data");
    assert_eq!(read.device_path().unwrap().as_bytes(), path.as_bytes());
    load_option::set_next(Some(number))?;
    assert_eq!(load_option::next()?, Some(number));
    load_option::set_next(None)?;
    load_option::remove(OptionKind::Boot, number)?;
    assert_eq!(load_option::order(OptionKind::Boot)?, order);
    Ok(())
}

/// The protocol again, written down independently of the crate, to call it as the PCI bus driver
/// does.
#[repr(C)]
#[unsafe_protocol("cf8034be-6768-4d8b-b739-7cce683a9fbe")]
struct RawHostBridge {
    others: [usize; 7],
    preprocess_controller:
        unsafe extern "efiapi" fn(*mut Self, *mut core::ffi::c_void, PciIoAddress, u32) -> Status,
}

fn host_bridge() -> Result {
    static HEARD: TplCell<BspOnly<PoolVec<(ControllerPhase, u32)>>> =
        // SAFETY: this program runs on the bootstrap processor only.
        TplCell::new(NotifyTpl::Notify, unsafe { BspOnly::new(PoolVec::new()) });

    assert!(host_bridge::is_enumeration_complete()?);
    let handle = boot::get_handle_for_protocol::<HostBridgeResourceAllocation>()?;
    let root = {
        let bridge = boot::open_protocol_exclusive::<HostBridgeResourceAllocation>(handle)?;
        let root = bridge.root_bridges().next().expect("a root bridge");
        bridge.allocation_attributes(root)?;
        assert!(bridge.allocation_attributes(handle).is_err());
        root
    };

    // SAFETY: this image never returns, but resets the machine.
    let count = unsafe {
        host_bridge::on_controller(|controller| {
            assert_eq!(controller.status, Status::SUCCESS);
            let config = controller.config().unwrap();
            assert_eq!(config.address(), PciAddress::new(0, 0, 0, 0).unwrap());
            let identity = config.read_u32(0).unwrap();
            HEARD
                .with(|heard| heard.push((controller.phase, identity)))
                .unwrap()
                .unwrap();
        })
    }?;
    assert_eq!(count, 1);
    // SAFETY: refused.
    let again = unsafe { host_bridge::on_controller(|_| ()) };
    assert_eq!(again.unwrap_err().status(), Status::ALREADY_STARTED);

    let mut bridge = boot::open_protocol_exclusive::<RawHostBridge>(handle)?;
    let bridge = NonNull::from(&mut *bridge).as_ptr();
    // SAFETY: the interface is live.
    let announce = unsafe { (*bridge).preprocess_controller };
    let address = PciIoAddress::new(0, 0, 0);
    for phase in 0..2 {
        // SAFETY: these are the arguments the PCI bus driver passes for this function.
        let status = unsafe { announce(bridge, root.as_ptr(), address, phase) };
        assert_eq!(status, Status::SUCCESS);
    }
    // SAFETY: the host bridge driver stays loaded, and nobody has a mutable reference.
    let root = unsafe { open_shared::<PciRootBridgeIo>(root) }?;
    let function = PciAddress::new(0, 0, 0, 0).unwrap();
    let identity = RootBridgeConfig::shared(&root)
        .function(function)
        .read_u32(0)?;
    let heard = HEARD.with(|heard| PoolVec::from_slice(heard)).unwrap()?;
    assert_eq!(
        heard.as_slice(),
        [
            (ControllerPhase::BeforeChildBusEnumeration, identity),
            (ControllerPhase::BeforeResourceCollection, identity),
        ]
    );
    Ok(())
}
