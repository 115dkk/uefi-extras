//! Enough of a firmware to run this crate on the host, also under Miri.
//!
//! It is strict where a real one is lenient: a freed pointer, a level restored in the wrong order
//! or a service called after `ExitBootServices` ends the test.

use std::alloc::{Layout, alloc, dealloc};
use std::boxed::Box;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::vec::Vec;

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr::{self, NonNull};

use uefi::boot::{MemoryType, PAGE_SIZE, Tpl};
use uefi::proto::unsafe_protocol;
use uefi::runtime::{VariableAttributes, VariableVendor};
use uefi::{Guid, Handle, Identify, Status};
use uefi_raw::table::boot::{
    AllocateType, BootServices, EventNotifyFn, EventType, OpenProtocolInformationEntry,
};
use uefi_raw::table::configuration::ConfigurationTable;
use uefi_raw::table::runtime::RuntimeServices;
use uefi_raw::table::system::SystemTable;
use uefi_raw::table::{Header, Revision};

struct Allocation {
    block: *mut u8,
    layout: Layout,
}

struct Event {
    level: Tpl,
    notify: Option<EventNotifyFn>,
    context: *mut c_void,
    pending: bool,
}

struct Interface {
    handle: usize,
    guid: Guid,
    pointer: *mut c_void,
}

struct Registration {
    guid: Guid,
    event: usize,
    /// How many interfaces with this GUID the owner has seen.
    seen: usize,
}

struct Variable {
    name: Vec<u16>,
    vendor: Guid,
    attributes: VariableAttributes,
    data: Vec<u8>,
}

struct State {
    level: Tpl,
    allocations: BTreeMap<usize, Allocation>,
    allocations_left: usize,
    next_id: usize,
    events: BTreeMap<usize, Event>,
    fail_events: bool,
    interfaces: Vec<Interface>,
    protocols: Vec<*mut FakeProtocol>,
    registrations: Vec<Registration>,
    /// Device and driver.
    drivers: Vec<(usize, usize)>,
    disconnected: Vec<(usize, usize)>,
    drivers_stay: bool,
    variables: Vec<Variable>,
    variables_repeat: bool,
    published: Option<*mut ConfigurationTable>,
}

impl State {
    const fn new() -> Self {
        Self {
            level: Tpl::APPLICATION,
            allocations: BTreeMap::new(),
            allocations_left: usize::MAX,
            next_id: 1,
            events: BTreeMap::new(),
            fail_events: false,
            interfaces: Vec::new(),
            protocols: Vec::new(),
            registrations: Vec::new(),
            drivers: Vec::new(),
            disconnected: Vec::new(),
            drivers_stay: false,
            variables: Vec::new(),
            variables_repeat: false,
            published: None,
        }
    }

    fn id(&mut self) -> usize {
        self.next_id += 1;
        self.next_id * 16
    }

    /// Memory of exactly the alignment the pool guarantees and no more.
    fn allocate(&mut self, size: usize, align: usize) -> Option<*mut u8> {
        self.allocations_left = self.allocations_left.checked_sub(1)?;
        let layout = Layout::from_size_align(size + align, align * 2).unwrap();
        // SAFETY: the layout is not empty.
        let block = unsafe { alloc(layout) };
        assert!(!block.is_null());
        let pointer = block.wrapping_add(align);
        self.allocations
            .insert(pointer.addr(), Allocation { block, layout });
        Some(pointer)
    }

    fn free(&mut self, address: usize) {
        let allocation = self
            .allocations
            .remove(&address)
            .expect("freed memory that is not allocated");
        // SAFETY: the block was allocated with this layout and is removed from the list.
        unsafe { dealloc(allocation.block, allocation.layout) };
    }
}

// SAFETY: the pointers are only used while the firmware lock is held.
unsafe impl Send for State {}

static STATE: Mutex<State> = Mutex::new(State::new());
static RUNNING: Mutex<()> = Mutex::new(());

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A freshly started firmware. Tests that use one run one after the other.
pub(crate) struct Firmware {
    _running: MutexGuard<'static, ()>,
}

struct Tables {
    system: *mut SystemTable,
    boot: *mut BootServices,
}

// SAFETY: the tables are only changed while the firmware lock is held.
unsafe impl Send for Tables {}
// SAFETY: as above.
unsafe impl Sync for Tables {}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let header = Header {
            revision: Revision::EFI_2_100,
            ..Header::default()
        };
        // Services the crate does not use stay null, so a call of one ends the test.
        let boot: *mut BootServices =
            Box::into_raw(Box::new(MaybeUninit::<BootServices>::zeroed())).cast();
        let runtime: *mut RuntimeServices =
            Box::into_raw(Box::new(MaybeUninit::<RuntimeServices>::zeroed())).cast();
        macro_rules! set {
            ($table:ident: $($field:ident = $value:expr),* $(,)?) => {
                // SAFETY: the table is allocated and nobody else uses it yet.
                $(unsafe { (&raw mut (*$table).$field).write($value) };)*
            };
        }
        set!(boot:
            header = header,
            raise_tpl = raise_tpl,
            restore_tpl = restore_tpl,
            allocate_pages = allocate_pages,
            free_pages = free_pages,
            allocate_pool = allocate_pool,
            free_pool = free_pool,
            create_event = create_event,
            create_event_ex = create_event_ex,
            signal_event = signal_event,
            close_event = close_event,
            handle_protocol = handle_protocol,
            open_protocol = open_protocol,
            register_protocol_notify = register_protocol_notify,
            locate_handle = locate_handle,
            locate_handle_buffer = locate_handle_buffer,
            open_protocol_information = open_protocol_information,
            connect_controller = connect_controller,
            disconnect_controller = disconnect_controller,
        );
        set!(runtime:
            header = header,
            get_variable = get_variable,
            get_next_variable_name = get_next_variable_name,
            set_variable = set_variable,
        );
        let system = Box::into_raw(Box::new(SystemTable {
            header,
            runtime_services: runtime,
            ..SystemTable::default()
        }));
        Tables { system, boot }
    })
}

pub(crate) fn boot() -> Firmware {
    let running = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
    let mut state = state();
    let leftover: Vec<_> = state.allocations.keys().copied().collect();
    for address in leftover {
        state.free(address);
    }
    for protocol in core::mem::take(&mut state.protocols) {
        // SAFETY: install boxed it, and no interface refers to it after the reset below.
        drop(unsafe { Box::from_raw(protocol) });
    }
    if let Some(table) = state.published {
        // SAFETY: publish_table boxed it, and the system table forgets it below.
        drop(unsafe { Box::from_raw(table) });
    }
    *state = State::new();
    let tables = tables();
    // SAFETY: the lock keeps every other test from using the table.
    unsafe { (*tables.system).boot_services = tables.boot };
    // SAFETY: as above.
    unsafe { (*tables.system).number_of_configuration_table_entries = 0 };
    // SAFETY: the tables are valid for the rest of the program.
    unsafe { uefi::table::set_system_table(tables.system) };
    // SAFETY: the mock accepts any handle.
    unsafe { uefi::boot::set_image_handle(to_handle(8)) };
    Firmware { _running: running }
}

/// # Safety
///
/// The caller must hold the [`Firmware`].
pub(crate) unsafe fn end_boot_services() {
    // SAFETY: the lock keeps every other test from using the table.
    unsafe { (*tables().system).boot_services = ptr::null_mut() };
}

fn to_handle(id: usize) -> Handle {
    let pointer = NonNull::new(ptr::without_provenance_mut(id)).unwrap();
    // SAFETY: the mock never dereferences a handle.
    unsafe { Handle::new(pointer) }
}

fn address<T>(pointer: *const T) -> usize {
    pointer.addr()
}

impl Firmware {
    pub(crate) fn live_allocations(&self) -> usize {
        state().allocations.len()
    }

    pub(crate) fn open_events(&self) -> usize {
        state().events.len()
    }

    /// Lets this many allocations succeed and refuses all after them.
    pub(crate) fn limit_allocations(&self, count: usize) {
        state().allocations_left = count;
    }

    pub(crate) fn fail_events(&self) {
        state().fail_events = true;
    }

    pub(crate) fn exit_boot_services(&self) {
        // SAFETY: self is the lock.
        unsafe { end_boot_services() };
    }

    pub(crate) fn install(&self, protocol: FakeProtocol) -> Handle {
        let pointer = Box::into_raw(Box::new(protocol));
        state().protocols.push(pointer);
        self.install_pointer(pointer)
    }

    /// Another handle with the interface of `handle`.
    pub(crate) fn install_shared(&self, handle: Handle) -> Handle {
        self.install_pointer(self.interface(handle))
    }

    fn install_pointer(&self, pointer: *mut FakeProtocol) -> Handle {
        let mut state = state();
        let handle = state.id();
        state.interfaces.push(Interface {
            handle,
            guid: FakeProtocol::GUID,
            pointer: pointer.cast(),
        });
        let events: Vec<_> = state
            .registrations
            .iter()
            .filter(|registration| registration.guid == FakeProtocol::GUID)
            .map(|registration| registration.event)
            .collect();
        for event in events {
            if let Some(event) = state.events.get_mut(&event) {
                event.pending = true;
            }
        }
        drop(state);
        dispatch();
        to_handle(handle)
    }

    fn interface(&self, handle: Handle) -> *mut FakeProtocol {
        state()
            .interfaces
            .iter()
            .find(|interface| interface.handle == address(handle.as_ptr()))
            .unwrap()
            .pointer
            .cast()
    }

    /// Calls the protocol as another driver would.
    pub(crate) fn call(&self, handle: Handle, value: u32) -> u32 {
        let interface = self.interface(handle);
        // SAFETY: the interface is live.
        let function = unsafe { (*interface).function };
        // SAFETY: the function belongs to the interface.
        unsafe { function(interface, value) }
    }

    pub(crate) fn replace_function(&self, handle: Handle, function: FakeFunction) -> FakeFunction {
        // SAFETY: the interface is live.
        unsafe { ptr::replace(&raw mut (*self.interface(handle)).function, function) }
    }

    pub(crate) fn connect(&self, device: Handle, driver: Handle) {
        state()
            .drivers
            .push((address(device.as_ptr()), address(driver.as_ptr())));
    }

    pub(crate) fn keep_drivers_connected(&self) {
        state().drivers_stay = true;
    }

    pub(crate) fn set_variable(&self, name: &str, vendor: VariableVendor, data: &[u8]) {
        let name = name.encode_utf16().collect();
        let attributes = VariableAttributes::BOOTSERVICE_ACCESS;
        store_variable(name, vendor.0, attributes, data.to_vec());
    }

    /// Publishes one configuration table until the next test.
    pub(crate) fn publish_table(&self, guid: Guid, table: *mut c_void) {
        let entry = Box::into_raw(Box::new(ConfigurationTable {
            vendor_guid: guid,
            vendor_table: table,
        }));
        state().published = Some(entry);
        let system = tables().system;
        // SAFETY: the lock keeps every other test from using the table.
        unsafe { (*system).configuration_table = entry };
        // SAFETY: as above.
        unsafe { (*system).number_of_configuration_table_entries = 1 };
    }

    pub(crate) fn repeat_variables(&self) {
        state().variables_repeat = true;
    }
}

pub(crate) type FakeFunction =
    unsafe extern "efiapi" fn(this: *mut FakeProtocol, value: u32) -> u32;

#[repr(C)]
#[unsafe_protocol("d2a4c1de-52a5-4f0e-8c39-7d2f5a1b9e60")]
pub(crate) struct FakeProtocol {
    pub(crate) addend: u32,
    pub(crate) function: FakeFunction,
}

impl FakeProtocol {
    pub(crate) fn adding(addend: u32) -> Self {
        unsafe extern "efiapi" fn add(this: *mut FakeProtocol, value: u32) -> u32 {
            // SAFETY: the caller passes the interface.
            value + unsafe { (*this).addend }
        }
        Self {
            addend,
            function: add,
        }
    }
}

impl Default for FakeProtocol {
    fn default() -> Self {
        Self::adding(0)
    }
}

/// Runs what is pending above the current level, highest first.
fn dispatch() {
    loop {
        let mut state = state();
        let previous = state.level;
        let next = state
            .events
            .iter_mut()
            .filter(|(_, event)| event.pending && event.level > previous)
            .max_by_key(|(_, event)| event.level);
        let Some((&id, event)) = next else { return };
        event.pending = false;
        let (level, notify, context) = (event.level, event.notify, event.context);
        state.level = level;
        drop(state);
        if let Some(notify) = notify {
            // SAFETY: the context is the one the event was created with.
            unsafe { notify(ptr::without_provenance_mut(id), context) };
        }
        self::state().level = previous;
    }
}

unsafe extern "efiapi" fn raise_tpl(new: Tpl) -> Tpl {
    let mut state = state();
    assert!(new >= state.level, "raised to a lower level");
    core::mem::replace(&mut state.level, new)
}

unsafe extern "efiapi" fn restore_tpl(old: Tpl) {
    {
        let mut state = state();
        assert!(old <= state.level, "restored a higher level");
        state.level = old;
    }
    dispatch();
}

unsafe extern "efiapi" fn allocate_pages(
    _kind: AllocateType,
    _memory_type: MemoryType,
    count: usize,
    address: *mut u64,
) -> Status {
    // A real firmware has no such range either.
    if count > 1 << 20 {
        return Status::OUT_OF_RESOURCES;
    }
    let Some(pointer) = state().allocate(count * PAGE_SIZE, PAGE_SIZE) else {
        return Status::OUT_OF_RESOURCES;
    };
    // SAFETY: the caller passes a live output.
    unsafe { address.write(pointer.expose_provenance() as u64) };
    Status::SUCCESS
}

unsafe extern "efiapi" fn free_pages(address: u64, _count: usize) -> Status {
    state().free(address as usize);
    Status::SUCCESS
}

unsafe extern "efiapi" fn allocate_pool(
    _memory_type: MemoryType,
    size: usize,
    buffer: *mut *mut u8,
) -> Status {
    let mut state = state();
    assert!(state.level <= Tpl::NOTIFY, "allocated above TPL_NOTIFY");
    if size > 1 << 30 {
        return Status::OUT_OF_RESOURCES;
    }
    let Some(pointer) = state.allocate(size, crate::POOL_ALIGNMENT) else {
        return Status::OUT_OF_RESOURCES;
    };
    // SAFETY: the caller passes a live output.
    unsafe { buffer.write(pointer) };
    Status::SUCCESS
}

unsafe extern "efiapi" fn free_pool(buffer: *mut u8) -> Status {
    state().free(address(buffer));
    Status::SUCCESS
}

unsafe extern "efiapi" fn create_event(
    _kind: EventType,
    level: Tpl,
    notify: Option<EventNotifyFn>,
    context: *mut c_void,
    out: *mut *mut c_void,
) -> Status {
    let mut state = state();
    if state.fail_events {
        return Status::OUT_OF_RESOURCES;
    }
    let id = state.id();
    state.events.insert(
        id,
        Event {
            level,
            notify,
            context,
            pending: false,
        },
    );
    // SAFETY: the caller passes a live output.
    unsafe { out.write(ptr::without_provenance_mut(id)) };
    Status::SUCCESS
}

unsafe extern "efiapi" fn create_event_ex(
    kind: EventType,
    level: Tpl,
    notify: Option<EventNotifyFn>,
    context: *const c_void,
    _group: *const Guid,
    out: *mut *mut c_void,
) -> Status {
    // SAFETY: the arguments are the caller's.
    unsafe { create_event(kind, level, notify, context.cast_mut(), out) }
}

unsafe extern "efiapi" fn signal_event(event: *mut c_void) -> Status {
    match state().events.get_mut(&address(event)) {
        None => return Status::INVALID_PARAMETER,
        Some(event) => event.pending = true,
    }
    dispatch();
    Status::SUCCESS
}

unsafe extern "efiapi" fn close_event(event: *mut c_void) -> Status {
    let mut state = state();
    let id = address(event);
    state
        .events
        .remove(&id)
        .expect("closed an event that is not open");
    state
        .registrations
        .retain(|registration| registration.event != id);
    Status::SUCCESS
}

unsafe extern "efiapi" fn handle_protocol(
    handle: *mut c_void,
    guid: *const Guid,
    out: *mut *mut c_void,
) -> Status {
    // SAFETY: the caller passes a live GUID.
    let guid = unsafe { guid.read() };
    let found = state()
        .interfaces
        .iter()
        .find(|interface| interface.handle == address(handle) && interface.guid == guid)
        .map(|interface| interface.pointer);
    let Some(pointer) = found else {
        return Status::UNSUPPORTED;
    };
    // SAFETY: the caller passes a live output.
    unsafe { out.write(pointer) };
    Status::SUCCESS
}

unsafe extern "efiapi" fn open_protocol(
    handle: *mut c_void,
    guid: *const Guid,
    out: *mut *mut c_void,
    agent: *mut c_void,
    _controller: *mut c_void,
    attributes: u32,
) -> Status {
    assert!(!agent.is_null());
    assert_eq!(attributes, 2, "only GET_PROTOCOL is mocked");
    // SAFETY: the arguments are the caller's.
    unsafe { handle_protocol(handle, guid, out) }
}

unsafe extern "efiapi" fn register_protocol_notify(
    guid: *const Guid,
    event: *mut c_void,
    registration: *mut *mut c_void,
) -> Status {
    // SAFETY: the caller passes a live GUID.
    let guid = unsafe { guid.read() };
    state().registrations.push(Registration {
        guid,
        event: address(event),
        seen: 0,
    });
    // The event identifies its registration.
    // SAFETY: the caller passes a live output.
    unsafe { registration.write(event) };
    Status::SUCCESS
}

unsafe extern "efiapi" fn locate_handle(
    kind: i32,
    _guid: *const Guid,
    key: *const c_void,
    size: *mut usize,
    buffer: *mut *mut c_void,
) -> Status {
    assert_eq!(kind, 1, "only searches by registration are mocked");
    let mut state = state();
    let state = &mut *state;
    let registration = state
        .registrations
        .iter_mut()
        .find(|registration| registration.event == address(key))
        .unwrap();
    let next = state
        .interfaces
        .iter()
        .filter(|interface| interface.guid == registration.guid)
        .nth(registration.seen);
    let Some(next) = next else {
        return Status::NOT_FOUND;
    };
    registration.seen += 1;
    // SAFETY: the caller passes a live size.
    assert!(unsafe { size.replace(size_of::<usize>()) } >= size_of::<usize>());
    // SAFETY: the buffer has room for a handle.
    unsafe { buffer.write(ptr::without_provenance_mut(next.handle)) };
    Status::SUCCESS
}

unsafe extern "efiapi" fn locate_handle_buffer(
    kind: i32,
    guid: *const Guid,
    _key: *const c_void,
    count: *mut usize,
    out: *mut *mut *mut c_void,
) -> Status {
    assert_eq!(kind, 2, "only searches by protocol are mocked");
    // SAFETY: the caller passes a live GUID.
    let guid = unsafe { guid.read() };
    let mut state = state();
    let handles: Vec<_> = state
        .interfaces
        .iter()
        .filter(|interface| interface.guid == guid)
        .map(|interface| ptr::without_provenance_mut::<c_void>(interface.handle))
        .collect();
    if handles.is_empty() {
        return Status::NOT_FOUND;
    }
    let buffer = hand_over(&mut state, &handles);
    // SAFETY: the caller passes live outputs.
    unsafe { count.write(handles.len()) };
    // SAFETY: as above.
    unsafe { out.write(buffer) };
    Status::SUCCESS
}

/// Copies values to a pool allocation that the caller of a service frees.
pub(crate) fn hand_over_slice<T: Copy>(values: &[T]) -> *mut T {
    hand_over(&mut state(), values)
}

fn hand_over<T: Copy>(state: &mut State, values: &[T]) -> *mut T {
    let pointer = state
        .allocate(size_of_val(values).max(1), crate::POOL_ALIGNMENT)
        .expect("no test limits this allocation")
        .cast::<T>();
    // SAFETY: the allocation has room for the values.
    unsafe { pointer.copy_from_nonoverlapping(values.as_ptr(), values.len()) };
    pointer
}

unsafe extern "efiapi" fn open_protocol_information(
    handle: *mut c_void,
    guid: *const Guid,
    entries: *mut *mut OpenProtocolInformationEntry,
    count: *mut usize,
) -> Status {
    // SAFETY: the caller passes a live GUID.
    let guid = unsafe { guid.read() };
    let mut state = state();
    if !state
        .interfaces
        .iter()
        .any(|interface| interface.handle == address(handle) && interface.guid == guid)
    {
        return Status::NOT_FOUND;
    }
    let users: Vec<_> = state
        .drivers
        .iter()
        .filter(|(device, _)| *device == address(handle))
        .map(|(device, driver)| {
            (
                ptr::without_provenance_mut::<c_void>(*driver),
                ptr::without_provenance_mut::<c_void>(*device),
                0x10_u32,
                1_u32,
            )
        })
        .collect();
    let buffer = state
        .allocate(
            (users.len() * size_of::<OpenProtocolInformationEntry>()).max(1),
            crate::POOL_ALIGNMENT,
        )
        .unwrap()
        .cast::<OpenProtocolInformationEntry>();
    for (index, (agent_handle, controller_handle, attributes, open_count)) in
        users.iter().copied().enumerate()
    {
        let entry = OpenProtocolInformationEntry {
            agent_handle,
            controller_handle,
            attributes,
            open_count,
        };
        // SAFETY: the allocation has room for every user.
        unsafe { buffer.add(index).write(entry) };
    }
    // SAFETY: the caller passes live outputs.
    unsafe { entries.write(buffer) };
    // SAFETY: as above.
    unsafe { count.write(users.len()) };
    Status::SUCCESS
}

unsafe extern "efiapi" fn connect_controller(
    controller: *mut c_void,
    _driver: *const *mut c_void,
    _remaining: *const uefi_raw::protocol::device_path::DevicePathProtocol,
    _recursive: uefi_raw::Boolean,
) -> Status {
    let mut state = state();
    let back: Vec<_> = state
        .disconnected
        .extract_if(.., |(device, _)| *device == address(controller))
        .collect();
    if back.is_empty() {
        return Status::NOT_FOUND;
    }
    state.drivers.extend(back);
    Status::SUCCESS
}

unsafe extern "efiapi" fn disconnect_controller(
    controller: *mut c_void,
    _driver: *mut c_void,
    _child: *mut c_void,
) -> Status {
    let mut state = state();
    if !state.drivers_stay {
        let gone: Vec<_> = state
            .drivers
            .extract_if(.., |(device, _)| *device == address(controller))
            .collect();
        state.disconnected.extend(gone);
    }
    Status::SUCCESS
}

/// # Safety
///
/// `name` must end with a zero.
unsafe fn read_name(name: *const u16) -> Vec<u16> {
    // SAFETY: the name ends with a zero, where the iteration stops.
    (0..)
        .map(|index| unsafe { name.add(index).read() })
        .take_while(|unit| *unit != 0)
        .collect()
}

fn store_variable(name: Vec<u16>, vendor: Guid, attributes: VariableAttributes, data: Vec<u8>) {
    let mut state = state();
    let known = state
        .variables
        .iter_mut()
        .find(|variable| variable.name == name && variable.vendor == vendor);
    match known {
        Some(variable) => variable.data = data,
        None => state.variables.push(Variable {
            name,
            vendor,
            attributes,
            data,
        }),
    }
}

unsafe extern "efiapi" fn get_variable(
    name: *const u16,
    vendor: *const Guid,
    attributes: *mut VariableAttributes,
    size: *mut usize,
    data: *mut u8,
) -> Status {
    // SAFETY: the caller passes a terminated name.
    let name = unsafe { read_name(name) };
    // SAFETY: the caller passes a live GUID.
    let vendor = unsafe { vendor.read() };
    let state = state();
    let Some(variable) = state
        .variables
        .iter()
        .find(|variable| variable.name == name && variable.vendor == vendor)
    else {
        return Status::NOT_FOUND;
    };
    // SAFETY: the caller passes a live size.
    let room = unsafe { size.replace(variable.data.len()) };
    if room < variable.data.len() {
        return Status::BUFFER_TOO_SMALL;
    }
    if !attributes.is_null() {
        // SAFETY: the pointer is not null.
        unsafe { attributes.write(variable.attributes) };
    }
    // SAFETY: the buffer is large enough.
    unsafe { data.copy_from(variable.data.as_ptr(), variable.data.len()) };
    Status::SUCCESS
}

unsafe extern "efiapi" fn get_next_variable_name(
    size: *mut usize,
    name: *mut u16,
    vendor: *mut Guid,
) -> Status {
    // SAFETY: the caller passes a terminated name.
    let previous = unsafe { read_name(name) };
    // SAFETY: the caller passes a live GUID.
    let previous_vendor = unsafe { vendor.read() };
    let state = state();
    let next = if previous.is_empty() || state.variables_repeat {
        0
    } else {
        let known = state
            .variables
            .iter()
            .position(|variable| variable.name == previous && variable.vendor == previous_vendor);
        match known {
            Some(index) => index + 1,
            None => return Status::INVALID_PARAMETER,
        }
    };
    let Some(variable) = state.variables.get(next) else {
        return Status::NOT_FOUND;
    };
    let needed = (variable.name.len() + 1) * 2;
    // SAFETY: the caller passes a live size.
    if unsafe { size.replace(needed) } < needed {
        // A firmware may leave garbage in the outputs when it fails.
        // SAFETY: the name has room for its first unit.
        unsafe { name.write(0xffff) };
        return Status::BUFFER_TOO_SMALL;
    }
    for (index, unit) in variable.name.iter().copied().chain([0]).enumerate() {
        // SAFETY: the buffer is large enough.
        unsafe { name.add(index).write(unit) };
    }
    // SAFETY: the caller passes a live GUID.
    unsafe { vendor.write(variable.vendor) };
    Status::SUCCESS
}

unsafe extern "efiapi" fn set_variable(
    name: *const u16,
    vendor: *const Guid,
    attributes: VariableAttributes,
    size: usize,
    data: *const u8,
) -> Status {
    // SAFETY: the caller passes a terminated name.
    let name = unsafe { read_name(name) };
    // SAFETY: the caller passes a live GUID.
    let vendor = unsafe { vendor.read() };
    if size == 0 {
        let mut state = state();
        let before = state.variables.len();
        state
            .variables
            .retain(|variable| variable.name != name || variable.vendor != vendor);
        return if state.variables.len() == before {
            Status::NOT_FOUND
        } else {
            Status::SUCCESS
        };
    }
    // SAFETY: the caller passes `size` bytes.
    let data = unsafe { core::slice::from_raw_parts(data, size) }.to_vec();
    store_variable(name, vendor, attributes, data);
    Status::SUCCESS
}
