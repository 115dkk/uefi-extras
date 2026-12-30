use core::fmt::Write;
use std::rc::Rc;
use std::vec::Vec;

use uefi::Status;
use uefi::boot::MemoryType;

use super::*;
use crate::mock;

#[repr(align(64))]
#[derive(Clone, Copy, Debug, PartialEq)]
struct CacheLine(u8);

#[test]
fn a_box_moves_drops_and_frees() {
    let firmware = mock::boot();
    let value = Rc::new(1);
    let mut boxed = PoolBox::new(Rc::clone(&value)).unwrap();
    assert_eq!(Rc::strong_count(&value), 2);
    *boxed = Rc::clone(&value);
    assert_eq!(Rc::strong_count(&value), 2);
    drop(boxed);
    assert_eq!(Rc::strong_count(&value), 1);

    let boxed = PoolBox::new(Rc::clone(&value)).unwrap();
    assert!(Rc::ptr_eq(&boxed.into_inner(), &value));
    let raw = PoolBox::new(Rc::clone(&value)).unwrap().into_raw();
    // SAFETY: the pointer comes from into_raw.
    drop(unsafe { PoolBox::from_raw(raw) });
    assert_eq!(Rc::strong_count(&value), 1);
    assert_eq!(firmware.live_allocations(), 0);
}

#[test]
fn large_alignments_are_met() {
    let firmware = mock::boot();
    let boxed = PoolBox::new(CacheLine(7)).unwrap();
    assert!(core::ptr::from_ref(&*boxed).addr().is_multiple_of(64));
    assert_eq!(*boxed, CacheLine(7));
    let mut lines = PoolVec::new_in(MemoryType::RUNTIME_SERVICES_DATA);
    for index in 0..10 {
        lines.push(CacheLine(index)).unwrap();
        assert!(lines.as_ptr().addr().is_multiple_of(64));
    }
    assert!(lines.iter().map(|line| line.0).eq(0..10));
    drop((boxed, lines));
    assert_eq!(firmware.live_allocations(), 0);
}

#[test]
fn values_without_size_need_no_memory() {
    let firmware = mock::boot();
    firmware.limit_allocations(0);
    let unit = PoolBox::new(()).unwrap();
    let mut units = PoolVec::new();
    for _ in 0..100 {
        units.push(()).unwrap();
    }
    assert_eq!(units.len(), 100);
    assert_eq!(units.into_iter().count(), 100);
    drop(unit);
}

#[test]
fn running_out_of_memory_changes_nothing() {
    let firmware = mock::boot();
    let value = Rc::new(());
    let mut array = PoolVec::with_capacity(2).unwrap();
    array.push(Rc::clone(&value)).unwrap();
    array.push(Rc::clone(&value)).unwrap();
    firmware.limit_allocations(0);
    let error = array.push(Rc::clone(&value)).unwrap_err();
    assert_eq!(error.status(), Status::OUT_OF_RESOURCES);
    let refused = array.push_within_capacity(Rc::clone(&value)).unwrap_err();
    drop(refused);
    assert!(array.extend_from_slice(&[Rc::clone(&value)]).is_err());
    assert!(array.insert(0, Rc::clone(&value)).is_err());
    assert!(PoolBox::new(Rc::clone(&value)).is_err());
    assert_eq!(array.len(), 2);
    assert_eq!(Rc::strong_count(&value), 3);
    drop(array);
    assert_eq!(Rc::strong_count(&value), 1);
    assert_eq!(firmware.live_allocations(), 0);
}

#[test]
fn sizes_that_overflow_are_errors() {
    let _firmware = mock::boot();
    let error = PoolVec::<u64>::with_capacity(usize::MAX / 4).unwrap_err();
    assert_eq!(error.status(), Status::BAD_BUFFER_SIZE);
    let mut array = PoolVec::from_slice(&[1_u8]).unwrap();
    assert!(array.reserve(usize::MAX).is_err());
    assert_eq!(array.as_slice(), [1]);
}

#[test]
fn elements_are_edited_like_those_of_a_vec() {
    let firmware = mock::boot();
    let mut array = PoolVec::try_from_iter(0..6).unwrap();
    array.insert(0, 10).unwrap();
    array.insert(7, 11).unwrap();
    assert_eq!(array.as_slice(), [10, 0, 1, 2, 3, 4, 5, 11]);
    assert_eq!(array.remove(0), 10);
    assert_eq!(array.remove(6), 11);
    array.retain(|value| value % 2 == 0);
    assert_eq!(array.as_slice(), [0, 2, 4]);
    array.resize(5, 9).unwrap();
    assert_eq!(array.pop(), Some(9));
    array.resize(1, 0).unwrap();
    assert_eq!(array, PoolVec::filled(1, 0).unwrap());
    array.clear();
    assert_eq!(array.pop(), None);
    assert!(array.capacity() >= 6);
    drop(array);
    assert_eq!(firmware.live_allocations(), 0);
}

#[test]
fn an_iterator_that_is_dropped_early_drops_the_rest() {
    let firmware = mock::boot();
    let value = Rc::new(());
    let array = PoolVec::filled(5, Rc::clone(&value)).unwrap();
    let mut iterator = array.into_iter();
    assert_eq!(iterator.len(), 5);
    drop(iterator.next());
    drop(iterator.next_back());
    assert_eq!(Rc::strong_count(&value), 4);
    drop(iterator);
    assert_eq!(Rc::strong_count(&value), 1);
    assert_eq!(firmware.live_allocations(), 0);
    let numbers = PoolVec::try_from_iter(0..4).unwrap();
    let reversed: Vec<_> = numbers.into_iter().rev().collect();
    assert_eq!(reversed, [3, 2, 1, 0]);
}

#[test]
fn raw_parts_go_out_and_come_back() {
    let firmware = mock::boot();
    let mut array = PoolVec::<u32>::with_capacity(4).unwrap();
    array.spare_capacity_mut()[..2].write_copy_of_slice(&[5, 6]);
    // SAFETY: the first two elements were just written.
    unsafe { array.set_len(2) };
    let (pointer, len, capacity) = array.into_raw_parts();
    assert_eq!(firmware.live_allocations(), 1);
    // SAFETY: the parts come from into_raw_parts.
    let array = unsafe { PoolVec::from_raw_parts(pointer, len, capacity) };
    assert_eq!(array.leak(), [5, 6]);
    assert_eq!(firmware.live_allocations(), 1);
}

#[test]
fn text_is_formatted_into_bytes() {
    let firmware = mock::boot();
    let mut text = PoolVec::new();
    write!(text, "{:#x} and ä", 255).unwrap();
    assert_eq!(text.as_slice(), "0xff and ä".as_bytes());
    firmware.limit_allocations(0);
    assert!(write!(text, "{}", "x".repeat(1000)).is_err());
}

#[test]
fn after_boot_services_nothing_is_allocated_or_freed() {
    let firmware = mock::boot();
    let array = PoolVec::from_slice(&[1, 2]).unwrap();
    let boxed = PoolBox::new(3).unwrap();
    firmware.exit_boot_services();
    assert_eq!(array.as_slice(), [1, 2]);
    assert_eq!(boxed.into_inner(), 3);
    drop(array);
    let error = PoolBox::new(1).unwrap_err();
    assert_eq!(error.status(), Status::UNSUPPORTED);
    assert_eq!(firmware.live_allocations(), 2);
}
