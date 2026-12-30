//! Owned 4 KiB pages.

use core::fmt;
use core::mem::ManuallyDrop;
use core::ops::{Deref, DerefMut};
use core::ptr::NonNull;
use core::slice;

use uefi::boot::{self, AllocateType, MemoryType, PAGE_SIZE};
use uefi::data_types::PhysicalAddress;
use uefi::{Result, Status};

/// Zero-filled pages from `AllocatePages`, freed on drop.
///
/// ```no_run
/// use uefi::boot::{AllocateType, MemoryType};
/// use uefi_extras::pages::Pages;
///
/// # fn main() -> uefi::Result {
/// // A page a 32-bit waking vector can reach, kept by the operating system across S3.
/// let mut page = Pages::allocate(
///     AllocateType::MaxAddress(0xf_ffff),
///     MemoryType::ACPI_NON_VOLATILE,
///     1,
/// )?;
/// page[0] = 0xf4;
/// let address = page.physical_address();
/// page.leak();
/// # let _ = address;
/// # Ok(())
/// # }
/// ```
pub struct Pages {
    start: NonNull<u8>,
    count: usize,
}

impl Pages {
    /// Allocates `count` pages and fills them with zeros.
    ///
    /// # Errors
    ///
    /// Whatever `AllocatePages` returns, `INVALID_PARAMETER` for zero pages, `BAD_BUFFER_SIZE`
    /// when the size overflows, or `UNSUPPORTED` after `ExitBootServices`.
    pub fn allocate(kind: AllocateType, memory_type: MemoryType, count: usize) -> Result<Self> {
        if count == 0 {
            return Err(Status::INVALID_PARAMETER.into());
        }
        let size = count
            .checked_mul(PAGE_SIZE)
            .filter(|size| *size <= isize::MAX as usize)
            .ok_or(Status::BAD_BUFFER_SIZE)?;
        crate::require_boot_services()?;
        let start = boot::allocate_pages(kind, memory_type, count)?;
        // SAFETY: AllocatePages returned `size` writable bytes nobody else uses.
        unsafe { start.write_bytes(0, size) };
        Ok(Self { start, count })
    }

    /// Takes ownership of pages.
    ///
    /// # Safety
    ///
    /// `start` must be the start of `count` initialized pages from `AllocatePages` that nothing
    /// else owns or frees.
    #[must_use]
    pub const unsafe fn from_raw_parts(start: NonNull<u8>, count: usize) -> Self {
        Self { start, count }
    }

    /// Gives up ownership and returns the start and the number of pages.
    #[must_use]
    pub fn into_raw_parts(self) -> (NonNull<u8>, usize) {
        let this = ManuallyDrop::new(self);
        (this.start, this.count)
    }

    /// Never frees the pages.
    pub fn leak<'a>(self) -> &'a mut [u8] {
        let (start, count) = self.into_raw_parts();
        // SAFETY: the pages are initialized and are never freed.
        unsafe { slice::from_raw_parts_mut(start.as_ptr(), count * PAGE_SIZE) }
    }

    /// Number of pages.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// First byte, for a device or firmware interface that takes a pointer.
    #[must_use]
    pub const fn as_non_null(&self) -> NonNull<u8> {
        self.start
    }

    /// Address of the first byte. UEFI maps boot-services memory one to one.
    #[must_use]
    pub fn physical_address(&self) -> PhysicalAddress {
        self.start.addr().get() as PhysicalAddress
    }
}

impl Deref for Pages {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: the pages are initialized and live as long as self.
        unsafe { slice::from_raw_parts(self.start.as_ptr(), self.count * PAGE_SIZE) }
    }
}

impl DerefMut for Pages {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as in deref, and self is borrowed exclusively.
        unsafe { slice::from_raw_parts_mut(self.start.as_ptr(), self.count * PAGE_SIZE) }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        if crate::require_boot_services().is_ok() {
            // SAFETY: self owns these pages and ends here.
            let _ = unsafe { boot::free_pages(self.start, self.count) };
        }
    }
}

impl fmt::Debug for Pages {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Pages")
            .field("start", &self.start)
            .field("count", &self.count)
            .finish()
    }
}

// SAFETY: Pages owns its bytes exclusively.
unsafe impl Send for Pages {}
// SAFETY: a shared Pages gives out only &[u8] and its address.
unsafe impl Sync for Pages {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock;

    #[test]
    fn pages_are_zeroed_and_freed_once() {
        let firmware = mock::boot();
        let mut pages =
            Pages::allocate(AllocateType::AnyPages, MemoryType::LOADER_DATA, 2).unwrap();
        assert_eq!(pages.len(), 2 * PAGE_SIZE);
        assert!(pages.iter().all(|byte| *byte == 0));
        assert!(pages.physical_address().is_multiple_of(PAGE_SIZE as u64));
        pages[PAGE_SIZE] = 1;
        assert_eq!(firmware.live_allocations(), 1);
        drop(pages);
        assert_eq!(firmware.live_allocations(), 0);
    }

    #[test]
    fn impossible_sizes_are_errors() {
        let _firmware = mock::boot();
        for count in [0, usize::MAX, usize::MAX / PAGE_SIZE] {
            let result = Pages::allocate(AllocateType::AnyPages, MemoryType::LOADER_DATA, count);
            assert!(result.is_err());
        }
    }
}
