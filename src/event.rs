//! Events whose notification function is a closure.
//!
//! `uefi::boot::create_event` takes an `extern "efiapi"` function and a raw context pointer, and
//! nothing closes the event or frees the context. [`NotifyEvent`] owns both. It also settles what
//! is easy to get wrong by hand: the callback cannot run twice at once, and an event may be
//! dropped from inside its own callback.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::fmt;
use core::marker::PhantomData;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, Ordering};

use uefi::boot::{self, EventType, SearchType, TimerTrigger};
use uefi::proto::ProtocolPointer;
use uefi::{Event, Guid, Handle, Result, Status};
use uefi_raw::table::boot::event_group;

use crate::pool::PoolBox;
use crate::tpl::{self, NotifyTpl};

const IDLE: u8 = 0;
const RUNNING: u8 = 1;
/// The owner dropped the event while the callback ran, so the callback frees the context.
const ORPHANED: u8 = 2;

struct Context<C> {
    state: AtomicU8,
    callback: UnsafeCell<C>,
}

trait Callback {
    /// `state` stops being `RUNNING` when the event is closed meanwhile.
    fn call(&mut self, event: &Event, state: &AtomicU8);
}

impl<F: FnMut(&Event)> Callback for F {
    fn call(&mut self, event: &Event, _state: &AtomicU8) {
        self(event);
    }
}

/// An event that runs a closure when it is signaled, closed on drop.
///
/// The closure must keep to what the specification allows at its level: it must not wait for
/// events, and in an `ExitBootServices` callback it must not allocate or free memory.
///
/// ```no_run
/// use core::time::Duration;
/// use uefi::boot::TimerTrigger;
/// use uefi_extras::event::NotifyEvent;
/// use uefi_extras::sync::TplCell;
/// use uefi_extras::tpl::NotifyTpl;
///
/// static TICKS: TplCell<u32> = TplCell::new(NotifyTpl::Callback, 0);
///
/// # fn main() -> uefi::Result {
/// // SAFETY: the event is dropped before this image can be unloaded.
/// let timer = unsafe {
///     NotifyEvent::timer(NotifyTpl::Callback, |_| {
///         let _ = TICKS.with(|ticks| *ticks += 1);
///     })
/// }?;
/// timer.set_timer(TimerTrigger::Periodic(Duration::from_millis(10)))?;
/// uefi::boot::stall(Duration::from_millis(100));
/// drop(timer);
/// # Ok(())
/// # }
/// ```
#[must_use = "the event is closed when it is dropped"]
pub struct NotifyEvent<F> {
    event: ManuallyDrop<Event>,
    context: NonNull<Context<F>>,
}

impl<F: FnMut(&Event) + 'static> NotifyEvent<F> {
    /// An event that runs `callback` at `level` each time it is signaled.
    ///
    /// # Safety
    ///
    /// * The image must stay in memory while the event is open. Drop the event before an
    ///   application returns or exits, which includes one kept in a `static`, or build the image as
    ///   a driver that stays resident. The same holds for a driver that can be unloaded.
    /// * A callback that runs above `level` must not drop the event. It may have interrupted the
    ///   firmware between taking the event from its queue and calling the closure. The closure
    ///   itself may drop the event.
    ///
    /// # Errors
    ///
    /// Whatever `AllocatePool` or `CreateEvent` returns, or `UNSUPPORTED` after
    /// `ExitBootServices`.
    pub unsafe fn on_signal(level: NotifyTpl, callback: F) -> Result<Self> {
        // SAFETY: the caller keeps the image in memory.
        unsafe { create(EventType::NOTIFY_SIGNAL, level, None, callback) }
    }

    /// As [`on_signal`](Self::on_signal), for an event [`set_timer`](Self::set_timer) can arm.
    ///
    /// # Safety
    ///
    /// As [`on_signal`](Self::on_signal).
    ///
    /// # Errors
    ///
    /// As [`on_signal`](Self::on_signal).
    pub unsafe fn timer(level: NotifyTpl, callback: F) -> Result<Self> {
        let kind = EventType::TIMER | EventType::NOTIFY_SIGNAL;
        // SAFETY: the caller keeps the image in memory.
        unsafe { create(kind, level, None, callback) }
    }

    /// An event the firmware signals together with everybody else's in `group`. The constants are
    /// in [`uefi_raw::table::boot::event_group`], among them `READY_TO_BOOT` and
    /// `EXIT_BOOT_SERVICES`.
    ///
    /// # Safety
    ///
    /// As [`on_signal`](Self::on_signal).
    ///
    /// # Errors
    ///
    /// As [`on_signal`](Self::on_signal), and `INVALID_PARAMETER` for `VIRTUAL_ADDRESS_CHANGE`,
    /// whose callbacks run after boot-services memory, where the closure lives, is gone.
    pub unsafe fn on_group(group: &Guid, level: NotifyTpl, callback: F) -> Result<Self> {
        if *group == event_group::VIRTUAL_ADDRESS_CHANGE {
            return Err(Status::INVALID_PARAMETER.into());
        }
        // SAFETY: the caller keeps the image in memory.
        unsafe { create(EventType::NOTIFY_SIGNAL, level, Some(group), callback) }
    }
}

/// # Safety
///
/// The image must stay in memory while the event is open, and `kind` must not make it outlast
/// boot services.
unsafe fn create<C: Callback + 'static>(
    kind: EventType,
    level: NotifyTpl,
    group: Option<&Guid>,
    callback: C,
) -> Result<NotifyEvent<C>> {
    let context = PoolBox::new(Context {
        state: AtomicU8::new(IDLE),
        callback: UnsafeCell::new(callback),
    })?
    .into_raw();
    let argument = Some(context.cast::<c_void>());
    let event = match group {
        None => {
            // SAFETY: `notify` takes this context, which outlives the event, and does nothing
            // that boot services must outlive.
            unsafe { boot::create_event(kind, level.tpl(), Some(notify::<C>), argument) }
        }
        Some(_) => {
            // SAFETY: as above.
            unsafe { boot::create_event_ex(kind, level.tpl(), Some(notify::<C>), argument, group) }
        }
    };
    match event {
        Ok(event) => Ok(NotifyEvent {
            event: ManuallyDrop::new(event),
            context,
        }),
        Err(error) => {
            // SAFETY: no event was created, so nothing else has the context.
            drop(unsafe { PoolBox::from_raw(context) });
            Err(error)
        }
    }
}

impl<F> NotifyEvent<F> {
    /// The event, to signal or register it elsewhere.
    #[must_use]
    pub fn event(&self) -> &Event {
        &self.event
    }

    /// Queues the callback. It runs as soon as the current level is below its own.
    ///
    /// # Errors
    ///
    /// Whatever `SignalEvent` returns, or `UNSUPPORTED` after `ExitBootServices`.
    pub fn signal(&self) -> Result {
        crate::require_boot_services()?;
        boot::signal_event(&self.event)
    }

    /// Arms or cancels the timer of an event made with [`timer`](Self::timer).
    ///
    /// # Errors
    ///
    /// Whatever `SetTimer` returns, `INVALID_PARAMETER` for an event that is no timer, or
    /// `UNSUPPORTED` after `ExitBootServices`.
    pub fn set_timer(&self, trigger: TimerTrigger) -> Result {
        crate::require_boot_services()?;
        boot::set_timer(&self.event, trigger)
    }
}

impl<F> Drop for NotifyEvent<F> {
    fn drop(&mut self) {
        // The event and the context are gone together with boot services.
        if crate::require_boot_services().is_err() {
            return;
        }
        // SAFETY: the event is taken once, here, and not used afterwards.
        let event = unsafe { ManuallyDrop::take(&mut self.event) };
        if boot::close_event(event).is_err() {
            // The firmware may still call back, so the context has to stay.
            return;
        }
        // CloseEvent also removed a queued notification. What can still use the context is the
        // callback, when it dropped the event itself.
        // SAFETY: the context is freed below or by that callback, not before.
        let state = unsafe { &self.context.as_ref().state };
        if state
            .compare_exchange(RUNNING, ORPHANED, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // SAFETY: the event is closed and no callback runs, so this is the last user.
            drop(unsafe { PoolBox::from_raw(self.context) });
        }
    }
}

impl<F> fmt::Debug for NotifyEvent<F> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NotifyEvent")
            .field("event", &*self.event)
            .finish_non_exhaustive()
    }
}

/// # Safety
///
/// `context` must be the `Context<C>` the event was created with.
unsafe extern "efiapi" fn notify<C: Callback>(event: Event, context: Option<NonNull<c_void>>) {
    let Some(context) = context.map(NonNull::cast::<Context<C>>) else {
        return;
    };
    // SAFETY: the context lives until the event is closed, and an owner that closes it while this
    // function runs leaves the context to this function.
    let state = unsafe { &context.as_ref().state };
    if state
        .compare_exchange(IDLE, RUNNING, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    // SAFETY: as above.
    let callback = unsafe { context.as_ref().callback.get() };
    // SAFETY: the RUNNING state admits only this call.
    unsafe { (*callback).call(&event, state) };
    if state
        .compare_exchange(RUNNING, IDLE, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        // SAFETY: the owner closed the event and left the context here.
        drop(unsafe { PoolBox::from_raw(context) });
    }
}

/// Runs a closure for every handle that has protocol `P`, including those that get it later.
///
/// This is how a driver waits for a protocol another driver has not installed yet.
///
/// ```no_run
/// use uefi::proto::media::block::BlockIO;
/// use uefi_extras::event::ProtocolWatch;
/// use uefi_extras::tpl::NotifyTpl;
///
/// # fn main() -> uefi::Result {
/// // SAFETY: the watch is dropped before this image can be unloaded.
/// let watch = unsafe {
///     ProtocolWatch::<BlockIO, _>::new(NotifyTpl::Callback, |handle| {
///         uefi::println!("disk {handle:?}");
///     })
/// }?;
/// # drop(watch);
/// # Ok(())
/// # }
/// ```
#[must_use = "the closure is no longer called once the watch is dropped"]
pub struct ProtocolWatch<P: ?Sized, F> {
    event: NotifyEvent<Watcher<F>>,
    protocol: PhantomData<fn(&P)>,
}

struct Watcher<F> {
    registration: Option<SearchType<'static>>,
    callback: F,
}

impl<F: FnMut(Handle)> Callback for Watcher<F> {
    fn call(&mut self, _event: &Event, state: &AtomicU8) {
        let Some(registration) = self.registration else {
            return;
        };
        // The registration ends with the event, which the callback may drop.
        while state.load(Ordering::Acquire) == RUNNING {
            // Each search yields one handle the registration has not yielded before.
            let mut slot = [MaybeUninit::uninit()];
            let Ok(&[handle]) = boot::locate_handle(registration, &mut slot) else {
                break;
            };
            (self.callback)(handle);
        }
    }
}

impl<P: ProtocolPointer + ?Sized, F: FnMut(Handle) + 'static> ProtocolWatch<P, F> {
    /// Calls `callback` at `level` for each handle that has the protocol now, and for each handle
    /// it is installed on later. When the current level is below `level`, the present handles are
    /// done before this function returns.
    ///
    /// # Safety
    ///
    /// As [`NotifyEvent::on_signal`].
    ///
    /// # Errors
    ///
    /// Whatever `AllocatePool`, `CreateEvent` or `RegisterProtocolNotify` returns, `ACCESS_DENIED`
    /// above `TPL_NOTIFY`, or `UNSUPPORTED` after `ExitBootServices`.
    pub unsafe fn new(level: NotifyTpl, callback: F) -> Result<Self> {
        let watcher = Watcher {
            registration: None,
            callback,
        };
        // SAFETY: the caller keeps the image in memory.
        let event = unsafe { create(EventType::NOTIFY_SIGNAL, level, None, watcher) }?;
        tpl::with_raised(NotifyTpl::Notify, || -> Result {
            let registration = boot::register_protocol_notify(&P::GUID, event.event())?;
            // SAFETY: the context lives as long as the event.
            let watcher = unsafe { event.context.as_ref() }.callback.get();
            // SAFETY: the callback runs at TPL_NOTIFY at most, so not during this closure.
            unsafe { (*watcher).registration = Some(registration) };
            Ok(())
        })??;
        event.signal()?;
        Ok(Self {
            event,
            protocol: PhantomData,
        })
    }
}

impl<P: ?Sized, F> fmt::Debug for ProtocolWatch<P, F> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtocolWatch")
            .field("event", &self.event)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::vec::Vec;

    use super::*;
    use crate::mock::{self, FakeProtocol};

    #[test]
    fn the_closure_runs_per_signal_and_the_context_is_freed() {
        let firmware = mock::boot();
        let count = Rc::new(Cell::new(0));
        let seen = Rc::clone(&count);
        // SAFETY: test code stays in memory.
        let event = unsafe {
            NotifyEvent::on_signal(NotifyTpl::Callback, move |_| seen.set(seen.get() + 1))
        }
        .unwrap();
        event.signal().unwrap();
        event.signal().unwrap();
        assert_eq!(count.get(), 2);
        drop(event);
        assert_eq!(Rc::strong_count(&count), 1);
        assert_eq!(firmware.live_allocations(), 0);
        assert_eq!(firmware.open_events(), 0);
    }

    #[test]
    fn a_raised_level_defers_the_closure() {
        let _firmware = mock::boot();
        let count = Rc::new(Cell::new(0));
        let seen = Rc::clone(&count);
        // SAFETY: test code stays in memory.
        let event = unsafe {
            NotifyEvent::on_signal(NotifyTpl::Callback, move |_| seen.set(seen.get() + 1))
        }
        .unwrap();
        tpl::with_raised(NotifyTpl::Callback, || {
            event.signal().unwrap();
            assert_eq!(count.get(), 0);
        })
        .unwrap();
        assert_eq!(count.get(), 1);
    }

    #[test]
    fn dropping_a_queued_event_cancels_it() {
        let firmware = mock::boot();
        let count = Rc::new(Cell::new(0));
        let seen = Rc::clone(&count);
        // SAFETY: test code stays in memory.
        let event = unsafe {
            NotifyEvent::on_signal(NotifyTpl::Callback, move |_| seen.set(seen.get() + 1))
        }
        .unwrap();
        tpl::with_raised(NotifyTpl::Callback, || {
            event.signal().unwrap();
            drop(event);
        })
        .unwrap();
        assert_eq!(count.get(), 0);
        assert_eq!(firmware.live_allocations(), 0);
    }

    type Slot = Rc<RefCell<Option<NotifyEvent<Box<dyn FnMut(&Event)>>>>>;

    #[test]
    fn an_event_can_be_dropped_from_its_own_callback() {
        let firmware = mock::boot();
        let slot = Slot::default();
        let own = Rc::clone(&slot);
        let finished = Rc::new(Cell::new(false));
        let mark = Rc::clone(&finished);
        let callback: Box<dyn FnMut(&Event)> = Box::new(move |_| {
            drop(own.borrow_mut().take());
            // The closure and what it captured are still alive after its owner is gone.
            mark.set(true);
        });
        // SAFETY: test code stays in memory.
        let event = unsafe { NotifyEvent::on_signal(NotifyTpl::Notify, callback) }.unwrap();
        *slot.borrow_mut() = Some(event);
        let raw = slot.borrow().as_ref().unwrap().event().as_ptr();
        // SAFETY: the clone is used once, before the event is closed.
        let event = unsafe { Event::from_ptr(raw) }.unwrap();
        boot::signal_event(&event).unwrap();
        assert!(finished.get());
        assert_eq!(Rc::strong_count(&slot), 1);
        assert_eq!(firmware.live_allocations(), 0);
        assert_eq!(firmware.open_events(), 0);
    }

    #[test]
    fn a_failed_creation_frees_the_context() {
        let firmware = mock::boot();
        firmware.fail_events();
        // SAFETY: test code stays in memory.
        let event = unsafe { NotifyEvent::timer(NotifyTpl::Callback, |_| ()) };
        assert_eq!(event.unwrap_err().status(), Status::OUT_OF_RESOURCES);
        assert_eq!(firmware.live_allocations(), 0);
    }

    #[test]
    fn a_closure_cannot_join_the_virtual_address_change() {
        let _firmware = mock::boot();
        let group = &event_group::VIRTUAL_ADDRESS_CHANGE;
        // SAFETY: test code stays in memory.
        let event = unsafe { NotifyEvent::on_group(group, NotifyTpl::Notify, |_| ()) };
        assert_eq!(event.unwrap_err().status(), Status::INVALID_PARAMETER);
    }

    #[test]
    fn a_watch_can_be_dropped_when_it_has_seen_enough() {
        type Watch = ProtocolWatch<FakeProtocol, Box<dyn FnMut(Handle)>>;
        let firmware = mock::boot();
        let slot: Rc<RefCell<Option<Watch>>> = Rc::default();
        let own = Rc::clone(&slot);
        let count = Rc::new(Cell::new(0));
        let seen = Rc::clone(&count);
        let callback: Box<dyn FnMut(Handle)> = Box::new(move |_| {
            seen.set(seen.get() + 1);
            drop(own.borrow_mut().take());
        });
        // SAFETY: test code stays in memory.
        let watch = unsafe { Watch::new(NotifyTpl::Callback, callback) }.unwrap();
        *slot.borrow_mut() = Some(watch);
        tpl::with_raised(NotifyTpl::Callback, || {
            firmware.install(FakeProtocol::default());
            firmware.install(FakeProtocol::default());
        })
        .unwrap();
        assert_eq!(count.get(), 1);
        assert_eq!(firmware.open_events(), 0);
        assert_eq!(firmware.live_allocations(), 0);
    }

    #[test]
    fn a_watch_reports_present_and_later_handles_once() {
        let firmware = mock::boot();
        let first = firmware.install(FakeProtocol::default());
        let seen = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&seen);
        // SAFETY: test code stays in memory.
        let watch = unsafe {
            ProtocolWatch::<FakeProtocol, _>::new(NotifyTpl::Callback, move |handle| {
                log.borrow_mut().push(handle);
            })
        }
        .unwrap();
        assert_eq!(*seen.borrow(), [first]);
        let second = firmware.install(FakeProtocol::default());
        assert_eq!(*seen.borrow(), [first, second]);
        drop(watch);
        firmware.install(FakeProtocol::default());
        assert_eq!(seen.borrow().len(), 2);
    }
}
