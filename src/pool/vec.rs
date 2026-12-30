use core::alloc::Layout;
use core::fmt;
use core::iter::FusedIterator;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ops::{Deref, DerefMut};
use core::ptr::{self, NonNull};
use core::slice;

use uefi::boot::MemoryType;
use uefi::{Result, Status};

use super::raw;

/// A growable array in pool memory whose every allocation can fail without aborting.
///
/// It needs no global allocator, so a driver can use it before it knows whether memory is left,
/// and it can adopt a buffer the firmware allocated, see [`from_raw_parts`](Self::from_raw_parts).
///
/// ```no_run
/// use uefi_extras::pool::PoolVec;
///
/// # fn main() -> uefi::Result {
/// let mut handles = PoolVec::with_capacity(16)?;
/// handles.push(1_u64)?;
/// assert_eq!(handles.as_slice(), &[1]);
/// # Ok(())
/// # }
/// ```
pub struct PoolVec<T> {
    pointer: NonNull<T>,
    len: usize,
    capacity: usize,
    memory_type: MemoryType,
}

impl<T> PoolVec<T> {
    const IS_ZERO_SIZED: bool = size_of::<T>() == 0;

    /// An empty array that allocates `BOOT_SERVICES_DATA` when it first grows.
    #[must_use]
    pub const fn new() -> Self {
        Self::new_in(MemoryType::BOOT_SERVICES_DATA)
    }

    /// An empty array that allocates `memory_type` when it first grows.
    #[must_use]
    pub const fn new_in(memory_type: MemoryType) -> Self {
        Self {
            pointer: NonNull::dangling(),
            len: 0,
            capacity: if Self::IS_ZERO_SIZED { usize::MAX } else { 0 },
            memory_type,
        }
    }

    /// An empty array with room for `capacity` elements in `BOOT_SERVICES_DATA`.
    ///
    /// # Errors
    ///
    /// Whatever `AllocatePool` returns, `BAD_BUFFER_SIZE` when the size overflows, or
    /// `UNSUPPORTED` after `ExitBootServices`.
    pub fn with_capacity(capacity: usize) -> Result<Self> {
        Self::with_capacity_in(MemoryType::BOOT_SERVICES_DATA, capacity)
    }

    /// An empty array with room for `capacity` elements in memory of the given type.
    ///
    /// # Errors
    ///
    /// As [`with_capacity`](Self::with_capacity).
    pub fn with_capacity_in(memory_type: MemoryType, capacity: usize) -> Result<Self> {
        let mut array = Self::new_in(memory_type);
        if capacity > array.capacity {
            array.reallocate(capacity)?;
        }
        Ok(array)
    }

    /// `len` copies of `value`.
    ///
    /// # Errors
    ///
    /// As [`with_capacity`](Self::with_capacity).
    pub fn filled(len: usize, value: T) -> Result<Self>
    where
        T: Clone,
    {
        let mut array = Self::with_capacity(len)?;
        array.resize(len, value)?;
        Ok(array)
    }

    /// A copy of `values`.
    ///
    /// # Errors
    ///
    /// As [`with_capacity`](Self::with_capacity).
    pub fn from_slice(values: &[T]) -> Result<Self>
    where
        T: Clone,
    {
        let mut array = Self::with_capacity(values.len())?;
        array.extend_from_slice(values)?;
        Ok(array)
    }

    /// Collects an iterator.
    ///
    /// # Errors
    ///
    /// As [`with_capacity`](Self::with_capacity). The elements collected so far are dropped.
    pub fn try_from_iter(values: impl IntoIterator<Item = T>) -> Result<Self> {
        let mut array = Self::new();
        array.try_extend(values)?;
        Ok(array)
    }

    /// Takes ownership of an array in pool memory, typically one the firmware allocated for its
    /// caller to free. Growing it later allocates `BOOT_SERVICES_DATA`.
    ///
    /// # Safety
    ///
    /// * `pointer` must come from [`into_raw_parts`](Self::into_raw_parts), or be the start of an
    ///   `AllocatePool` allocation while `T` has a size and an alignment of at most
    ///   [`POOL_ALIGNMENT`](crate::POOL_ALIGNMENT). With a capacity of zero it may be dangling and
    ///   is not freed.
    /// * The allocation must hold `capacity` elements, of which the first `len` are initialized.
    /// * Nothing else may own or free it.
    #[must_use]
    pub const unsafe fn from_raw_parts(pointer: NonNull<T>, len: usize, capacity: usize) -> Self {
        Self {
            pointer,
            len,
            capacity: if Self::IS_ZERO_SIZED {
                usize::MAX
            } else {
                capacity
            },
            memory_type: MemoryType::BOOT_SERVICES_DATA,
        }
    }

    /// Takes over an array of exactly `count` elements that the firmware allocated. An empty one is
    /// freed at once, for its allocation has no room for an element.
    ///
    /// # Safety
    ///
    /// `pointer` must be the start of an `AllocatePool` allocation with `count` initialized
    /// elements that nothing else owns, and `T` must have a size and an alignment of at most
    /// [`POOL_ALIGNMENT`](crate::POOL_ALIGNMENT).
    pub(crate) unsafe fn adopt(pointer: NonNull<T>, count: usize) -> Self {
        const { assert!(size_of::<T>() != 0 && align_of::<T>() <= crate::POOL_ALIGNMENT) };
        if count == 0 {
            // SAFETY: the caller hands the allocation over.
            unsafe { raw::free(pointer.cast(), align_of::<T>()) };
            return Self::new();
        }
        // SAFETY: guaranteed by the caller.
        unsafe { Self::from_raw_parts(pointer, count, count) }
    }

    /// Gives up ownership and returns the pointer, length and capacity.
    ///
    /// When `T` has a size and an alignment of at most [`POOL_ALIGNMENT`](crate::POOL_ALIGNMENT)
    /// and the capacity is not zero, the pointer is exactly what `AllocatePool` returned, so
    /// firmware may call `FreePool` on it.
    #[must_use]
    pub fn into_raw_parts(self) -> (NonNull<T>, usize, usize) {
        let this = ManuallyDrop::new(self);
        (this.pointer, this.len, this.capacity)
    }

    /// Never frees the array. The slice is valid until `ExitBootServices` ends boot-services
    /// memory, or beyond it for a runtime memory type.
    pub fn leak<'a>(self) -> &'a mut [T]
    where
        T: 'a,
    {
        let (pointer, len, _) = self.into_raw_parts();
        // SAFETY: the first len elements are initialized and are never freed.
        unsafe { slice::from_raw_parts_mut(pointer.as_ptr(), len) }
    }

    /// Number of elements.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether there is no element.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of elements the current allocation holds.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// The elements.
    #[must_use]
    pub const fn as_slice(&self) -> &[T] {
        // SAFETY: the first len elements are initialized and borrowed from self.
        unsafe { slice::from_raw_parts(self.pointer.as_ptr(), self.len) }
    }

    /// The elements, mutable.
    #[must_use]
    pub const fn as_mut_slice(&mut self) -> &mut [T] {
        // SAFETY: as in as_slice, and self is borrowed exclusively.
        unsafe { slice::from_raw_parts_mut(self.pointer.as_ptr(), self.len) }
    }

    /// The part of the allocation that holds no element yet. Pass it to firmware, then call
    /// [`set_len`](Self::set_len).
    #[must_use]
    pub const fn spare_capacity_mut(&mut self) -> &mut [MaybeUninit<T>] {
        // SAFETY: len is at most capacity, so the start lies in or one past the allocation.
        let start = unsafe { self.pointer.add(self.len) };
        // SAFETY: capacity - len slots follow, and MaybeUninit needs no initialization.
        unsafe { slice::from_raw_parts_mut(start.as_ptr().cast(), self.capacity - self.len) }
    }

    /// Declares the first `len` elements initialized.
    ///
    /// # Safety
    ///
    /// `len` must be at most [`capacity`](Self::capacity), and the first `len` elements must be
    /// initialized.
    pub const unsafe fn set_len(&mut self, len: usize) {
        debug_assert!(len <= self.capacity);
        self.len = len;
    }

    /// Makes room for `additional` more elements, growing geometrically.
    ///
    /// # Errors
    ///
    /// As [`with_capacity`](Self::with_capacity). The array is unchanged.
    pub fn reserve(&mut self, additional: usize) -> Result {
        let required = self
            .len
            .checked_add(additional)
            .ok_or(Status::BAD_BUFFER_SIZE)?;
        if required <= self.capacity {
            return Ok(());
        }
        self.reallocate(required.max(self.capacity.saturating_mul(2)))
    }

    /// Moves the elements to a new allocation of exactly `capacity` elements. The pool has no
    /// service that grows an allocation in place.
    fn reallocate(&mut self, capacity: usize) -> Result {
        let layout = Layout::array::<T>(capacity).map_err(|_| Status::BAD_BUFFER_SIZE)?;
        let pointer = raw::allocate(self.memory_type, layout)?.cast::<T>();
        // SAFETY: the new allocation holds capacity >= len elements and overlaps nothing.
        unsafe { pointer.copy_from_nonoverlapping(self.pointer, self.len) };
        // SAFETY: the elements have moved out, so the old allocation has no owner left.
        unsafe { self.free_allocation() };
        self.pointer = pointer;
        self.capacity = capacity;
        Ok(())
    }

    /// # Safety
    ///
    /// The current allocation must not be used again.
    unsafe fn free_allocation(&mut self) {
        if !Self::IS_ZERO_SIZED && self.capacity != 0 {
            // SAFETY: a nonzero capacity means the pointer is an allocation this array owns.
            unsafe { raw::free(self.pointer.cast(), align_of::<T>()) };
        }
    }

    /// Appends an element.
    ///
    /// # Errors
    ///
    /// As [`with_capacity`](Self::with_capacity). `value` is dropped and the array is unchanged.
    pub fn push(&mut self, value: T) -> Result {
        self.reserve(1)?;
        // SAFETY: reserve made room for the element at len.
        unsafe { self.push_unchecked(value) };
        Ok(())
    }

    /// Appends an element without allocating, or gives it back when the array is full.
    ///
    /// # Errors
    ///
    /// Returns `value` when [`len`](Self::len) equals [`capacity`](Self::capacity).
    pub fn push_within_capacity(&mut self, value: T) -> core::result::Result<(), T> {
        if self.len == self.capacity {
            return Err(value);
        }
        // SAFETY: len is below capacity.
        unsafe { self.push_unchecked(value) };
        Ok(())
    }

    /// # Safety
    ///
    /// `len` must be below `capacity`.
    unsafe fn push_unchecked(&mut self, value: T) {
        // SAFETY: the slot at len lies in the allocation and holds no element.
        let slot = unsafe { self.pointer.add(self.len) };
        // SAFETY: as above.
        unsafe { slot.write(value) };
        self.len += 1;
    }

    /// Removes the last element.
    pub fn pop(&mut self) -> Option<T> {
        self.len = self.len.checked_sub(1)?;
        // SAFETY: the element was initialized and no longer counts as one.
        let slot = unsafe { self.pointer.add(self.len) };
        // SAFETY: as above.
        Some(unsafe { slot.read() })
    }

    /// Inserts an element at `index` and moves the later ones back.
    ///
    /// # Errors
    ///
    /// As [`with_capacity`](Self::with_capacity). `value` is dropped and the array is unchanged.
    ///
    /// # Panics
    ///
    /// When `index` is above [`len`](Self::len).
    pub fn insert(&mut self, index: usize, value: T) -> Result {
        assert!(index <= self.len, "insertion index out of bounds");
        self.push(value)?;
        self.as_mut_slice()[index..].rotate_right(1);
        Ok(())
    }

    /// Removes the element at `index` and moves the later ones forward.
    ///
    /// # Panics
    ///
    /// When `index` is out of bounds.
    pub fn remove(&mut self, index: usize) -> T {
        self.as_mut_slice()[index..].rotate_left(1);
        self.pop().expect("indexing proved the array is not empty")
    }

    /// Drops every element from `len` on. The allocation stays.
    pub fn truncate(&mut self, len: usize) {
        while self.len > len {
            drop(self.pop());
        }
    }

    /// Drops every element. The allocation stays.
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    /// Keeps the elements `keep` returns true for, in order.
    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        let mut kept = 0;
        for index in 0..self.len {
            if keep(&self[index]) {
                self.as_mut_slice().swap(kept, index);
                kept += 1;
            }
        }
        self.truncate(kept);
    }

    /// Grows with copies of `value`, or truncates, to `len` elements.
    ///
    /// # Errors
    ///
    /// As [`with_capacity`](Self::with_capacity). The array is unchanged.
    pub fn resize(&mut self, len: usize, value: T) -> Result
    where
        T: Clone,
    {
        if len <= self.len {
            self.truncate(len);
            return Ok(());
        }
        self.reserve(len - self.len)?;
        while self.len + 1 < len {
            // SAFETY: reserve made room for len elements.
            unsafe { self.push_unchecked(value.clone()) };
        }
        // SAFETY: as above.
        unsafe { self.push_unchecked(value) };
        Ok(())
    }

    /// Appends copies of `values`.
    ///
    /// # Errors
    ///
    /// As [`with_capacity`](Self::with_capacity). The array is unchanged.
    pub fn extend_from_slice(&mut self, values: &[T]) -> Result
    where
        T: Clone,
    {
        self.reserve(values.len())?;
        for value in values {
            // SAFETY: reserve made room for all of values.
            unsafe { self.push_unchecked(value.clone()) };
        }
        Ok(())
    }

    /// Appends everything `values` yields.
    ///
    /// # Errors
    ///
    /// As [`with_capacity`](Self::with_capacity). What was appended before the failure stays.
    pub fn try_extend(&mut self, values: impl IntoIterator<Item = T>) -> Result {
        let values = values.into_iter();
        self.reserve(values.size_hint().0)?;
        for value in values {
            self.push(value)?;
        }
        Ok(())
    }
}

impl<T> Default for PoolVec<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Deref for PoolVec<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T> DerefMut for PoolVec<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

impl<T> AsRef<[T]> for PoolVec<T> {
    fn as_ref(&self) -> &[T] {
        self
    }
}

impl<T> Drop for PoolVec<T> {
    fn drop(&mut self) {
        // SAFETY: the first len elements are initialized and dropped once.
        unsafe { ptr::drop_in_place(self.as_mut_slice()) };
        // SAFETY: the array ends here.
        unsafe { self.free_allocation() };
    }
}

impl<T: fmt::Debug> fmt::Debug for PoolVec<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(formatter)
    }
}

impl<T: PartialEq<U>, U> PartialEq<PoolVec<U>> for PoolVec<T> {
    fn eq(&self, other: &PoolVec<U>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<T: Eq> Eq for PoolVec<T> {}

/// Formats into the array with `write!`, as UTF-8.
impl fmt::Write for PoolVec<u8> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.extend_from_slice(text.as_bytes())
            .map_err(|_| fmt::Error)
    }
}

// SAFETY: a PoolVec owns its elements exclusively, as Vec does.
unsafe impl<T: Send> Send for PoolVec<T> {}
// SAFETY: a shared PoolVec gives out only &[T].
unsafe impl<T: Sync> Sync for PoolVec<T> {}

impl<'a, T> IntoIterator for &'a PoolVec<T> {
    type Item = &'a T;
    type IntoIter = slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, T> IntoIterator for &'a mut PoolVec<T> {
    type Item = &'a mut T;
    type IntoIter = slice::IterMut<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

impl<T> IntoIterator for PoolVec<T> {
    type Item = T;
    type IntoIter = IntoIter<T>;

    fn into_iter(mut self) -> IntoIter<T> {
        // From here the iterator owns the elements, and the array only the memory.
        let end = core::mem::take(&mut self.len);
        IntoIter {
            array: self,
            next: 0,
            end,
        }
    }
}

/// Moves the elements out of a [`PoolVec`].
pub struct IntoIter<T> {
    /// Holds the allocation and has length zero.
    array: PoolVec<T>,
    next: usize,
    end: usize,
}

impl<T> Iterator for IntoIter<T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        if self.next == self.end {
            return None;
        }
        // SAFETY: next is below end, which was the length of the array.
        let slot = unsafe { self.array.pointer.add(self.next) };
        self.next += 1;
        // SAFETY: the element is initialized and next has moved past it.
        Some(unsafe { slot.read() })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.end - self.next;
        (left, Some(left))
    }
}

impl<T> DoubleEndedIterator for IntoIter<T> {
    fn next_back(&mut self) -> Option<T> {
        if self.next == self.end {
            return None;
        }
        self.end -= 1;
        // SAFETY: end was above next, so the element at the new end is still owned.
        let slot = unsafe { self.array.pointer.add(self.end) };
        // SAFETY: the element is initialized and end has moved before it.
        Some(unsafe { slot.read() })
    }
}

impl<T> ExactSizeIterator for IntoIter<T> {}
impl<T> FusedIterator for IntoIter<T> {}

impl<T> Drop for IntoIter<T> {
    fn drop(&mut self) {
        self.for_each(drop);
    }
}

impl<T> fmt::Debug for IntoIter<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IntoIter")
            .field("remaining", &(self.end - self.next))
            .finish_non_exhaustive()
    }
}
