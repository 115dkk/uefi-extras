use core::alloc::Layout;
use core::fmt;
use core::mem::ManuallyDrop;
use core::ops::{Deref, DerefMut};
use core::ptr::NonNull;

use uefi::Result;
use uefi::boot::MemoryType;

use super::raw;

/// One value in pool memory, dropped and freed with its owner.
///
/// Like `Box`, but every allocation reports failure and no global allocator is needed.
///
/// ```no_run
/// use uefi_extras::pool::PoolBox;
///
/// # fn main() -> uefi::Result {
/// let mut table = PoolBox::new([0_u32; 256])?;
/// table[7] = 1;
/// # Ok(())
/// # }
/// ```
pub struct PoolBox<T> {
    pointer: NonNull<T>,
}

impl<T> PoolBox<T> {
    /// Moves `value` into `BOOT_SERVICES_DATA` pool memory.
    ///
    /// # Errors
    ///
    /// Whatever `AllocatePool` returns, or `UNSUPPORTED` after `ExitBootServices`. `value` is
    /// dropped.
    pub fn new(value: T) -> Result<Self> {
        Self::new_in(MemoryType::BOOT_SERVICES_DATA, value)
    }

    /// Moves `value` into pool memory of the given type, for example `RUNTIME_SERVICES_DATA`.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    pub fn new_in(memory_type: MemoryType, value: T) -> Result<Self> {
        let pointer = if size_of::<T>() == 0 {
            NonNull::dangling()
        } else {
            raw::allocate(memory_type, Layout::new::<T>())?.cast()
        };
        // SAFETY: the allocation has the size and alignment of T and is not shared yet.
        unsafe { pointer.write(value) };
        Ok(Self { pointer })
    }

    /// Moves the value out and frees the memory.
    #[must_use]
    pub fn into_inner(self) -> T {
        let this = ManuallyDrop::new(self);
        // SAFETY: the value is initialized, and `this` does not drop it again.
        let value = unsafe { this.pointer.read() };
        // SAFETY: `this` owned the allocation and is not used after this.
        unsafe { free_box(this.pointer) };
        value
    }

    /// Gives up ownership without dropping the value. [`from_raw`](Self::from_raw) takes it back.
    ///
    /// When `T` has a size and an alignment of at most [`POOL_ALIGNMENT`](crate::POOL_ALIGNMENT),
    /// the pointer is exactly what `AllocatePool` returned, so firmware may call `FreePool` on it.
    #[must_use]
    pub fn into_raw(self) -> NonNull<T> {
        ManuallyDrop::new(self).pointer
    }

    /// Takes ownership of a value in pool memory.
    ///
    /// # Safety
    ///
    /// `pointer` must come from [`into_raw`](Self::into_raw), or point to an initialized `T` at
    /// the start of an `AllocatePool` allocation while `T` has a size and an alignment of at most
    /// [`POOL_ALIGNMENT`](crate::POOL_ALIGNMENT). Nothing else may own or free it.
    #[must_use]
    pub const unsafe fn from_raw(pointer: NonNull<T>) -> Self {
        Self { pointer }
    }

    /// Never frees the value. The reference is valid until `ExitBootServices` ends boot-services
    /// memory, or beyond it for a runtime memory type.
    pub fn leak<'a>(self) -> &'a mut T
    where
        T: 'a,
    {
        // SAFETY: the allocation is never freed and this was its only owner.
        unsafe { self.into_raw().as_mut() }
    }
}

/// # Safety
///
/// `pointer` must be the allocation of a `PoolBox<T>` that is not used again.
unsafe fn free_box<T>(pointer: NonNull<T>) {
    if size_of::<T>() != 0 {
        // SAFETY: PoolBox allocated this with the alignment of T.
        unsafe { raw::free(pointer.cast(), align_of::<T>()) };
    }
}

impl<T> Deref for PoolBox<T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the value is initialized and lives as long as the box.
        unsafe { self.pointer.as_ref() }
    }
}

impl<T> DerefMut for PoolBox<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as in deref, and the box is borrowed exclusively.
        unsafe { self.pointer.as_mut() }
    }
}

impl<T> Drop for PoolBox<T> {
    fn drop(&mut self) {
        // SAFETY: the value was initialized once and is dropped once.
        unsafe { self.pointer.drop_in_place() };
        // SAFETY: the box owns the allocation and ends here.
        unsafe { free_box(self.pointer) };
    }
}

impl<T: fmt::Debug> fmt::Debug for PoolBox<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        (**self).fmt(formatter)
    }
}

// SAFETY: a PoolBox owns its value exclusively, as Box does.
unsafe impl<T: Send> Send for PoolBox<T> {}
// SAFETY: a shared PoolBox gives out only &T.
unsafe impl<T: Sync> Sync for PoolBox<T> {}
