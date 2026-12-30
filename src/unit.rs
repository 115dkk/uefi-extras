mod sealed {
    pub trait Sealed {}
}

/// A register width: `u8`, `u16`, `u32` or `u64`.
///
/// PCI I/O and the boot script use the same encoding of widths.
pub trait RegisterUnit: Copy + Default + sealed::Sealed + 'static {
    /// Consecutive values go to consecutive registers.
    #[doc(hidden)]
    const WIDTH: u32;
    /// Consecutive values go to the same register.
    #[doc(hidden)]
    const FIFO: u32 = Self::WIDTH + 4;
    #[doc(hidden)]
    fn widen(self) -> u64;
    #[doc(hidden)]
    fn truncate(value: u64) -> Self;
}

macro_rules! register_unit {
    ($($unit:ty = $width:literal),*) => {$(
        impl sealed::Sealed for $unit {}
        impl RegisterUnit for $unit {
            const WIDTH: u32 = $width;
            fn widen(self) -> u64 {
                u64::from(self)
            }
            fn truncate(value: u64) -> Self {
                value as Self
            }
        }
    )*};
}

register_unit!(u8 = 0, u16 = 1, u32 = 2, u64 = 3);

/// A width of configuration space registers: `u8`, `u16` or `u32`.
pub trait ConfigUnit: RegisterUnit {}

impl ConfigUnit for u8 {}
impl ConfigUnit for u16 {}
impl ConfigUnit for u32 {}

const _: () = {
    use uefi_raw::protocol::pci::io::PciIoProtocolWidth as Width;
    assert!(u8::WIDTH == Width::UINT8.0 && u8::FIFO == Width::FIFO_UINT8.0);
    assert!(u64::WIDTH == Width::UINT64.0 && u64::FIFO == Width::FIFO_UINT64.0);
};
