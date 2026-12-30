//! Owned values in pool memory, without a global allocator.
//!
//! The `uefi` crate offers `allocate_pool`, which returns a raw pointer, and a global allocator,
//! whose failure aborts the image. A driver that runs inside somebody else's boot wants neither:
//! it should notice that memory ran out, undo its work and return a status. [`PoolBox`] and
//! [`PoolVec`] report every failure, free on drop, choose the memory type per allocation, and
//! support alignments above the 8 bytes the pool guarantees.
//!
//! Dropping them after `ExitBootServices` frees nothing, because the memory belongs to the
//! operating system by then.

mod boxed;
pub(crate) mod raw;
mod vec;

pub use boxed::PoolBox;
pub use vec::{IntoIter, PoolVec};

#[cfg(test)]
mod tests;
