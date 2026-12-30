//! ACPI address space descriptors, the format in which PCI protocols report ranges.
//!
//! The specification promises descriptors closed by an End Tag. EDK II always answers with QWORD
//! descriptors, but firmware of other vendors also uses the DWORD and WORD forms, so a reader that
//! expects one fixed layout fails on real machines.

use core::fmt;
use core::ptr::NonNull;
use core::slice;

use uefi::{Result, Status};

use crate::pool::PoolVec;

/// What a descriptor describes.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ResourceKind {
    /// Memory addresses.
    Memory,
    /// I/O ports.
    Io,
    /// Bus numbers.
    Bus,
    /// A type the ACPI specification leaves to vendors.
    Other(u8),
}

/// One address space descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct AddressSpace {
    /// What the range consists of.
    pub kind: ResourceKind,
    /// General flags.
    pub general_flags: u8,
    /// Flags that depend on the kind. Bits 1 and 2 of memory are its cacheability, 3 for
    /// prefetchable.
    pub type_flags: u8,
    /// 32 or 64 for PCI memory. Whether it is an address width or a mask varies with the source.
    pub granularity: u64,
    /// First address, as the processor sees it.
    pub minimum: u64,
    /// Last address, or an alignment mask, depending on the protocol.
    pub maximum: u64,
    /// What to add to an address of the processor for the one on the PCI bus. Zero on every PC.
    pub translation: u64,
    /// Number of addresses.
    pub length: u64,
}

impl AddressSpace {
    /// The first address as it appears on the PCI bus, and so in a BAR.
    #[must_use]
    pub const fn device_address(&self) -> u64 {
        self.minimum.wrapping_add(self.translation)
    }
}

/// A descriptor list could not be read.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum ResourceError {
    /// The bytes end before the End Tag, or a descriptor is shorter than its type requires.
    Truncated,
    /// There is a descriptor that is no address space descriptor. The field is its tag.
    Unsupported(u8),
}

impl fmt::Display for ResourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => formatter.write_str("the descriptor list is truncated"),
            Self::Unsupported(tag) => {
                write!(formatter, "descriptor {tag:#04x} is no address space")
            }
        }
    }
}

impl core::error::Error for ResourceError {}

/// Reads a list of WORD, DWORD and QWORD address space descriptors up to its End Tag.
///
/// Descriptors of length zero stay in the list. Firmware uses them for a BAR that is not used.
/// After an error the iterator is finished.
///
/// ```
/// use uefi_extras::pci::parse_resources;
///
/// assert_eq!(parse_resources(&[0x79, 0]).count(), 0);
/// assert!(parse_resources(&[]).next().unwrap().is_err());
/// ```
pub fn parse_resources(
    bytes: &[u8],
) -> impl Iterator<Item = core::result::Result<AddressSpace, ResourceError>> {
    let mut rest = Some(bytes);
    core::iter::from_fn(move || {
        let step = parse_one(rest?);
        rest = match step {
            Ok(Some((_, rest))) => Some(rest),
            _ => None,
        };
        step.map(|step| step.map(|(descriptor, _)| descriptor))
            .transpose()
    })
}

fn is_end_tag(tag: u8) -> bool {
    tag & 0xf8 == 0x78
}

fn parse_one(bytes: &[u8]) -> core::result::Result<Option<(AddressSpace, &[u8])>, ResourceError> {
    let (&tag, rest) = bytes.split_first().ok_or(ResourceError::Truncated)?;
    if is_end_tag(tag) {
        return Ok(None);
    }
    // The three descriptors share one layout with three field widths.
    let width = match tag {
        0x8a => 8,
        0x87 => 4,
        0x88 => 2,
        _ => return Err(ResourceError::Unsupported(tag)),
    };
    let (length, rest) = rest.split_first_chunk().ok_or(ResourceError::Truncated)?;
    let (body, rest) = rest
        .split_at_checked(usize::from(u16::from_le_bytes(*length)))
        .ok_or(ResourceError::Truncated)?;
    let (&[kind, general_flags, type_flags], fields) = body
        .split_first_chunk()
        .filter(|(_, fields)| fields.len() >= 5 * width)
        .ok_or(ResourceError::Truncated)?;
    let field = |index: usize| {
        let mut value = [0; 8];
        value[..width].copy_from_slice(&fields[index * width..][..width]);
        u64::from_le_bytes(value)
    };
    let descriptor = AddressSpace {
        kind: match kind {
            0 => ResourceKind::Memory,
            1 => ResourceKind::Io,
            2 => ResourceKind::Bus,
            other => ResourceKind::Other(other),
        },
        general_flags,
        type_flags,
        granularity: field(0),
        minimum: field(1),
        maximum: field(2),
        translation: field(3),
        length: field(4),
    };
    Ok(Some((descriptor, rest)))
}

/// Reads a list the firmware points to.
///
/// # Safety
///
/// `list` must point to descriptors closed by an End Tag.
pub(crate) unsafe fn read_resources(list: NonNull<u8>) -> Result<PoolVec<AddressSpace>> {
    let mut length = 0;
    loop {
        // SAFETY: no End Tag came yet, so another descriptor starts here.
        let start = unsafe { list.add(length) };
        // SAFETY: as above.
        let tag = unsafe { start.read() };
        if is_end_tag(tag) {
            length += 1;
            break;
        }
        length += if tag & 0x80 == 0 {
            1 + usize::from(tag & 7)
        } else {
            // SAFETY: the 16-bit length follows the tag of a large descriptor.
            let [_, low, high] = unsafe { start.cast::<[u8; 3]>().read() };
            3 + usize::from(u16::from_le_bytes([low, high]))
        };
    }
    // SAFETY: the loop walked over exactly these bytes, up to the End Tag.
    let bytes = unsafe { slice::from_raw_parts(list.as_ptr(), length) };
    let mut resources = PoolVec::new();
    for resource in parse_resources(bytes) {
        resources.push(resource.map_err(|_| Status::DEVICE_ERROR)?)?;
    }
    Ok(resources)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::vec::Vec;

    use super::*;

    pub(crate) fn descriptor(tag: u8, kind: u8, fields: [u64; 5]) -> Vec<u8> {
        let width = match tag {
            0x8a => 8,
            0x87 => 4,
            _ => 2,
        };
        let mut bytes = std::vec![tag];
        bytes.extend_from_slice(&(3 + 5 * width as u16).to_le_bytes());
        bytes.extend_from_slice(&[kind, 0, 6]);
        for field in fields {
            bytes.extend_from_slice(&field.to_le_bytes()[..width]);
        }
        bytes
    }

    #[test]
    fn all_three_widths_are_read() {
        let mut list = descriptor(0x8a, 0, [64, 0x60_0000_0000, 0xfff_ffff, 0, 0x1000_0000]);
        assert_eq!(list[..3], [0x8a, 0x2b, 0]);
        list.extend(descriptor(
            0x87,
            0,
            [32, 0xf600_0000, 0xff_ffff, 0, 0x100_0000],
        ));
        list.extend(descriptor(0x88, 1, [0, 0xe000, 0x7f, 0, 0x80]));
        list.extend(descriptor(0x88, 2, [0, 0, 255, 0, 256]));
        list.extend(descriptor(0x8a, 0xc0, [0; 5]));
        list.extend([0x79, 0]);
        let list: Vec<_> = parse_resources(&list).map(|entry| entry.unwrap()).collect();
        let summary: Vec<_> = list
            .iter()
            .map(|entry| (entry.kind, entry.minimum, entry.length))
            .collect();
        assert_eq!(
            summary,
            [
                (ResourceKind::Memory, 0x60_0000_0000, 0x1000_0000),
                (ResourceKind::Memory, 0xf600_0000, 0x100_0000),
                (ResourceKind::Io, 0xe000, 0x80),
                (ResourceKind::Bus, 0, 256),
                (ResourceKind::Other(0xc0), 0, 0),
            ]
        );
        assert_eq!(list[0].type_flags, 6);
        assert_eq!(list[0].granularity, 64);
    }

    #[test]
    fn malformed_lists_end_with_an_error() {
        let whole = descriptor(0x8a, 0, [64, 1 << 32, 0xfff, 0, 0x1000]);
        for length in 0..whole.len() {
            let mut list = parse_resources(&whole[..length]);
            assert_eq!(list.next(), Some(Err(ResourceError::Truncated)));
            assert_eq!(list.next(), None);
        }
        // Without an End Tag the descriptor itself is still good.
        assert_eq!(parse_resources(&whole).flatten().count(), 1);
        let short = [0x8a, 3, 0, 0, 0, 0, 0x79, 0];
        assert_eq!(
            parse_resources(&short).next(),
            Some(Err(ResourceError::Truncated))
        );
        // Memory32Fixed is a real descriptor, but none a PCI protocol returns.
        let fixed = [0x86, 9, 0, 1, 0, 0, 0, 0x80, 0, 0x10, 0, 0, 0x79, 0];
        assert_eq!(
            parse_resources(&fixed).next(),
            Some(Err(ResourceError::Unsupported(0x86)))
        );
    }

    #[test]
    fn a_firmware_list_is_read_up_to_its_end_tag() {
        let _firmware = crate::mock::boot();
        let mut list = descriptor(0x87, 0, [32, 0xf600_0000, 0xff_ffff, 0, 0x100_0000]);
        list.extend([0x79, 0]);
        // SAFETY: the list is closed by an End Tag.
        let resources = unsafe { read_resources(NonNull::from(list.as_slice()).cast()) }.unwrap();
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].length, 0x100_0000);
        list[0] = 0x86;
        // SAFETY: the list is still closed by an End Tag.
        let error = unsafe { read_resources(NonNull::from(list.as_slice()).cast()) }.unwrap_err();
        assert_eq!(error.status(), Status::DEVICE_ERROR);
    }
}
