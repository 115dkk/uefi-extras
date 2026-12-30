//! `AllocatePool` with Rust layouts.

use core::alloc::Layout;
use core::ptr::NonNull;

use uefi::boot::{self, MemoryType};
use uefi::{Result, Status};

use crate::POOL_ALIGNMENT;

/// Allocates `layout` from the pool. An alignment above [`POOL_ALIGNMENT`] is met by allocating
/// more and keeping the address `AllocatePool` returned in the word before the returned pointer.
pub(crate) fn allocate(memory_type: MemoryType, layout: Layout) -> Result<NonNull<u8>> {
    if layout.size() == 0 {
        return Err(Status::BAD_BUFFER_SIZE.into());
    }
    crate::require_boot_services()?;
    if layout.align() <= POOL_ALIGNMENT {
        return boot::allocate_pool(memory_type, layout.size());
    }
    let size = layout
        .size()
        .checked_add(layout.align())
        .ok_or(Status::BAD_BUFFER_SIZE)?;
    let block = boot::allocate_pool(memory_type, size)?;
    // The pool aligns `block` to 8 bytes, so the offset lies in 8..=align.
    let address = block.addr().get();
    let offset = (address + POOL_ALIGNMENT).next_multiple_of(layout.align()) - address;
    // SAFETY: offset + layout.size() is at most `size`.
    let aligned = unsafe { block.add(offset) };
    // SAFETY: at least 8 bytes of the allocation lie before `aligned`.
    let header = unsafe { aligned.cast::<NonNull<u8>>().sub(1) };
    // SAFETY: as above, and `aligned` is at least 16-aligned.
    unsafe { header.write(block) };
    Ok(aligned)
}

/// Returns memory that [`allocate`] handed out. Does nothing after `ExitBootServices`, when the
/// pool belongs to the operating system.
///
/// # Safety
///
/// `pointer` must come from [`allocate`] with this alignment, or from `AllocatePool` when the
/// alignment is at most [`POOL_ALIGNMENT`], and must not be used again.
pub(crate) unsafe fn free(pointer: NonNull<u8>, align: usize) {
    if crate::require_boot_services().is_err() {
        return;
    }
    let block = if align <= POOL_ALIGNMENT {
        pointer
    } else {
        // SAFETY: allocate left room for the pool address before the pointer.
        let header = unsafe { pointer.cast::<NonNull<u8>>().sub(1) };
        // SAFETY: allocate stored it there.
        unsafe { header.read() }
    };
    // SAFETY: the caller hands over the only pointer to this pool allocation.
    let _ = unsafe { boot::free_pool(block) };
}
