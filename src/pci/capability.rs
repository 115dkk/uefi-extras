use uefi::{Result, Status};

use super::config::{ConfigSpace, register};

const FIRST_EXTENDED: u16 = 0x100;
/// Capabilities are 4-byte aligned, which bounds how many a list without a loop can have.
const MOST_CAPABILITIES: u16 = (0x100 - 0x40) / 4;
const MOST_EXTENDED: u16 = (0x1000 - FIRST_EXTENDED) / 4;

/// An entry of the capability list in the first 256 bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Capability {
    /// The capability ID, for example `0x10` for PCI Express.
    pub id: u8,
    /// Where the capability starts.
    pub offset: u16,
}

/// An entry of the PCI Express extended capability list.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ExtendedCapability {
    /// The capability ID, for example `0x15` for Resizable BAR.
    pub id: u16,
    /// The capability version.
    pub version: u8,
    /// Where the capability starts.
    pub offset: u16,
}

/// Walks the capability list. A function without one yields nothing.
///
/// A list that loops ends with `DEVICE_ERROR` when it has yielded more entries than fit. After an
/// error the iterator is finished.
pub fn capabilities<C: ConfigSpace + ?Sized>(
    config: &C,
) -> impl Iterator<Item = Result<Capability>> {
    let mut next = None;
    let mut left = MOST_CAPABILITIES;
    let mut done = false;
    core::iter::from_fn(move || {
        if done {
            return None;
        }
        let step = (|| {
            let offset = match next {
                Some(offset) => offset,
                None => {
                    let status = config.read_u16(register::STATUS)?;
                    if status & register::STATUS_CAPABILITIES == 0 || status == u16::MAX {
                        return Ok(None);
                    }
                    config.read_u8(register::CAPABILITIES)? & 0xfc
                }
            };
            if offset < 0x40 {
                return Ok(None);
            }
            left = left.checked_sub(1).ok_or(Status::DEVICE_ERROR)?;
            let header = config.read_u16(u16::from(offset))?;
            // All ones means that the function stopped answering.
            if header == u16::MAX {
                return Err(Status::DEVICE_ERROR.into());
            }
            next = Some((header >> 8) as u8 & 0xfc);
            Ok(Some(Capability {
                id: header as u8,
                offset: u16::from(offset),
            }))
        })();
        done = !matches!(step, Ok(Some(_)));
        step.transpose()
    })
}

/// Walks the extended capability list. A function without one, such as a conventional PCI
/// function, yields nothing, also when it answers with an error or with its first 256 bytes again.
///
/// A list that loops ends with `DEVICE_ERROR` when it has yielded more entries than fit. After an
/// error the iterator is finished.
pub fn extended_capabilities<C: ConfigSpace + ?Sized>(
    config: &C,
) -> impl Iterator<Item = Result<ExtendedCapability>> {
    let mut offset = FIRST_EXTENDED;
    let mut left = MOST_EXTENDED;
    core::iter::from_fn(move || {
        if offset < FIRST_EXTENDED {
            return None;
        }
        let step = (|| {
            left = left.checked_sub(1).ok_or(Status::DEVICE_ERROR)?;
            let header = match config.read_u32(offset) {
                // PCI I/O answers UNSUPPORTED for a conventional function, and a root bridge without
                // extended configuration space INVALID_PARAMETER.
                Err(error)
                    if offset == FIRST_EXTENDED
                        && matches!(
                            error.status(),
                            Status::UNSUPPORTED | Status::INVALID_PARAMETER
                        ) =>
                {
                    return Ok(None);
                }
                header => header?,
            };
            if offset == FIRST_EXTENDED
                && (header == 0 || header == u32::MAX || header == config.read_u32(0)?)
            {
                return Ok(None);
            }
            if header == u32::MAX {
                return Err(Status::DEVICE_ERROR.into());
            }
            let capability = ExtendedCapability {
                id: header as u16,
                version: (header >> 16) as u8 & 0xf,
                offset,
            };
            offset = (header >> 20) as u16 & 0xffc;
            Ok(Some(capability))
        })();
        if !matches!(step, Ok(Some(_))) {
            offset = 0;
        }
        step.transpose()
    })
}

/// The offset of the first capability with this ID.
///
/// # Errors
///
/// Whatever the [`ConfigSpace`] returns, or `DEVICE_ERROR` for a list that loops.
pub fn find_capability(config: &(impl ConfigSpace + ?Sized), id: u8) -> Result<Option<u16>> {
    for capability in capabilities(config) {
        let capability = capability?;
        if capability.id == id {
            return Ok(Some(capability.offset));
        }
    }
    Ok(None)
}

/// The offset of the first extended capability with this ID.
///
/// # Errors
///
/// Whatever the [`ConfigSpace`] returns, or `DEVICE_ERROR` for a list that loops.
pub fn find_extended_capability(
    config: &(impl ConfigSpace + ?Sized),
    id: u16,
) -> Result<Option<u16>> {
    for capability in extended_capabilities(config) {
        let capability = capability?;
        if capability.id == id {
            return Ok(Some(capability.offset));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::super::config::tests::image;
    use super::*;

    fn put(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn both_lists_are_walked_in_order() {
        let mut bytes = std::vec![0_u8; 4096];
        put(&mut bytes, 0, 0x1234_8086);
        put(&mut bytes, 4, 0x0010_0000);
        bytes[0x34] = 0x41; // The low two bits are reserved.
        put(&mut bytes, 0x40, 0x0000_5005);
        put(&mut bytes, 0x50, 0x0000_0010);
        put(&mut bytes, 0x100, 0x1402_0001);
        put(&mut bytes, 0x140, 0x0001_0015);
        let config = image(&mut bytes);
        let list: Vec<_> = capabilities(config).map(Result::unwrap).collect();
        assert_eq!(
            list,
            [
                Capability {
                    id: 5,
                    offset: 0x40
                },
                Capability {
                    id: 0x10,
                    offset: 0x50
                }
            ]
        );
        let list: Vec<_> = extended_capabilities(config).map(Result::unwrap).collect();
        assert_eq!(
            list,
            [
                ExtendedCapability {
                    id: 1,
                    version: 2,
                    offset: 0x100
                },
                ExtendedCapability {
                    id: 0x15,
                    version: 1,
                    offset: 0x140
                }
            ]
        );
        assert_eq!(find_capability(config, 0x10).unwrap(), Some(0x50));
        assert_eq!(find_capability(config, 0x11).unwrap(), None);
        assert_eq!(find_extended_capability(config, 0x15).unwrap(), Some(0x140));
        assert_eq!(find_extended_capability(config, 0x16).unwrap(), None);
    }

    #[test]
    fn functions_without_a_list_yield_nothing() {
        let mut conventional = std::vec![0_u8; 256];
        put(&mut conventional, 0, 0x1234_8086);
        assert_eq!(capabilities(image(&mut conventional)).count(), 0);
        assert_eq!(extended_capabilities(image(&mut conventional)).count(), 0);

        let mut absent = std::vec![0xff_u8; 4096];
        assert_eq!(capabilities(image(&mut absent)).count(), 0);
        assert_eq!(extended_capabilities(image(&mut absent)).count(), 0);

        // Some chipsets repeat the first 256 bytes for a conventional function.
        let mut aliased = conventional.repeat(16);
        assert_eq!(extended_capabilities(image(&mut aliased)).count(), 0);
    }

    #[test]
    fn a_loop_is_an_error_and_ends_the_walk() {
        let mut bytes = std::vec![0_u8; 4096];
        put(&mut bytes, 0, 0x1234_8086);
        put(&mut bytes, 4, 0x0010_0000);
        bytes[0x34] = 0x40;
        put(&mut bytes, 0x40, 0x4005);
        put(&mut bytes, 0x100, 0x1001_0001);
        let config = image(&mut bytes);
        let mut list = capabilities(config);
        assert!(list.by_ref().take(48).all(|entry| entry.is_ok()));
        assert_eq!(
            list.next().unwrap().unwrap_err().status(),
            Status::DEVICE_ERROR
        );
        assert!(list.next().is_none());
        assert_eq!(
            find_extended_capability(config, 2).unwrap_err().status(),
            Status::DEVICE_ERROR
        );
    }
}
