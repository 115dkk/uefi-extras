//! Adds a driver to an EDK II firmware image, so that it runs before PCI enumeration.
//!
//! The images QEMU boots contain a firmware volume whose last file is compressed, and in that the
//! volume from which the DXE core loads its drivers. The driver becomes one more file there.

use std::io::{Read, Write};

use lzma_rust2::{LzmaOptions, LzmaReader, LzmaWriter};

use crate::Result;

/// `EE4E5898-3914-4259-9D6E-DC7BD79403CF`, a section compressed with LZMA.
const LZMA_SECTION: [u8; 16] = [
    0x98, 0x58, 0x4e, 0xee, 0x14, 0x39, 0x59, 0x42, 0x9d, 0x6e, 0xdc, 0x7b, 0xd7, 0x94, 0x03, 0xcf,
];
const FILE_HEADER: usize = 24;
const DXE_CORE: u8 = 0x05;
const DRIVER: u8 = 0x07;
const PADDING: u8 = 0xf0;

pub fn with_driver(image: &[u8], driver: &[u8]) -> Result<Vec<u8>> {
    let (volume, file) = Volume::all(image)
        .find_map(|volume| {
            let file = volume
                .files(image)
                .filter(|file| file.kind != PADDING)
                .last()?;
            lzma_section(&image[file.start..file.end])?;
            Some((volume, file))
        })
        .ok_or("the image has no volume that ends with a compressed file")?;

    let bytes = &image[file.start..file.end];
    let section = lzma_section(bytes).ok_or("the file has no compressed section")?;
    let payload = section + usize::from(u16_at(bytes, section + 20));
    let mut contents = Vec::new();
    LzmaReader::new_mem_limit(&bytes[payload..], u32::MAX, None)?.read_to_end(&mut contents)?;
    insert(&mut contents, driver)?;

    let mut options = LzmaOptions::with_preset(6);
    // The dictionary has to cover what the firmware expects to unpack.
    options.dict_size = 1 << 24;
    let size = contents.len() as u64;
    let mut writer = LzmaWriter::new_use_header(Vec::new(), &options, Some(size))?;
    writer.write_all(&contents)?;
    let compressed = writer.finish()?;

    let mut file_bytes = bytes[..payload].to_vec();
    file_bytes.extend(compressed);
    let length = file_bytes.len();
    set_u24(&mut file_bytes, section, length - section);
    finish_file(&mut file_bytes, length);
    if file.start + length > volume.end {
        return Err("the volume is too small for the compressed file".into());
    }
    let mut output = image.to_vec();
    output[file.start..volume.end].fill(0xff);
    output[file.start..file.start + length].copy_from_slice(&file_bytes);
    Ok(output)
}

/// Appends the driver to the volume with the DXE core.
fn insert(contents: &mut Vec<u8>, driver: &[u8]) -> Result<()> {
    let volume = Volume::all(contents)
        .find(|volume| volume.files(contents).any(|file| file.kind == DXE_CORE))
        .ok_or("there is no volume with a DXE core")?;
    let used = volume
        .files(contents)
        .filter(|file| file.kind != PADDING)
        .last()
        .map_or(volume.first_file, |file| file.end);
    let start = align(used - volume.start, 8) + volume.start;

    let mut file = vec![0; FILE_HEADER];
    file[..16].copy_from_slice(b"uefi-extras-test");
    file[18] = DRIVER;
    file.extend([0, 0, 0, 0x10]);
    file.extend(driver);
    let length = file.len();
    set_u24(&mut file, FILE_HEADER, length - FILE_HEADER);
    finish_file(&mut file, length);

    let end = start + length;
    if end > volume.end {
        grow(contents, &volume, end)?;
    }
    let free = &mut contents[start..end];
    free.copy_from_slice(&file);
    Ok(())
}

/// Makes the last volume larger, as volumes without free space need it.
fn grow(contents: &mut Vec<u8>, volume: &Volume, end: usize) -> Result<()> {
    if align(volume.end, 4) < contents.len() {
        return Err("the volume with the DXE core is full and not the last".into());
    }
    let blocks = u32_at(contents, volume.start + 56);
    let block_size = u32_at(contents, volume.start + 60) as usize;
    let added = (end - volume.end).div_ceil(block_size);
    contents.truncate(volume.end);
    contents.resize(volume.end + added * block_size, 0xff);
    let length = (contents.len() - volume.start) as u64;
    contents[volume.start + 32..][..8].copy_from_slice(&length.to_le_bytes());
    contents[volume.start + 56..][..4].copy_from_slice(&(blocks + added as u32).to_le_bytes());

    let header = volume.start..volume.start + usize::from(u16_at(contents, volume.start + 48));
    contents[volume.start + 50..][..2].fill(0);
    let sum = contents[header]
        .as_chunks()
        .0
        .iter()
        .fold(0_u16, |sum, word| {
            sum.wrapping_add(u16::from_le_bytes(*word))
        });
    contents[volume.start + 50..][..2].copy_from_slice(&sum.wrapping_neg().to_le_bytes());

    // The section around the volume, with a 24-bit or a 32-bit length.
    let new_size = contents.len();
    if volume.start >= 8 && contents[volume.start - 8..][..4] == [0xff, 0xff, 0xff, 0x17] {
        let size = (new_size - (volume.start - 8)) as u32;
        contents[volume.start - 4..][..4].copy_from_slice(&size.to_le_bytes());
    } else if volume.start >= 4 && contents[volume.start - 1] == 0x17 {
        let size = new_size - (volume.start - 4);
        if size >= 0xff_ffff {
            return Err("the volume outgrows its section header".into());
        }
        set_u24(contents, volume.start - 4, size);
    } else {
        return Err("the volume is not in a section of its own".into());
    }
    Ok(())
}

/// Writes the length, the checksums and the state of a file.
fn finish_file(file: &mut [u8], length: usize) {
    const FIXED_CHECKSUM: u8 = 0xaa;
    const CHECKSUM_ATTRIBUTE: u8 = 0x40;
    set_u24(file, 20, length);
    file[16] = 0;
    file[17] = 0;
    file[23] = 0;
    let sum = |bytes: &[u8]| {
        bytes
            .iter()
            .fold(0_u8, |sum, byte| sum.wrapping_add(*byte))
            .wrapping_neg()
    };
    let header = sum(&file[..FILE_HEADER]);
    let data = if file[19] & CHECKSUM_ATTRIBUTE == 0 {
        FIXED_CHECKSUM
    } else {
        sum(&file[FILE_HEADER..])
    };
    file[16] = header;
    file[17] = data;
    // Header and data are valid. The bits are inverted because erased flash reads as ones.
    file[23] = 0xf8;
}

struct Volume {
    start: usize,
    end: usize,
    first_file: usize,
}

struct File {
    start: usize,
    end: usize,
    kind: u8,
}

impl Volume {
    fn all(image: &[u8]) -> impl Iterator<Item = Self> {
        image
            .windows(4)
            .enumerate()
            .filter(|(_, window)| window == b"_FVH")
            .filter_map(|(signature, _)| Self::parse(image, signature.checked_sub(40)?))
    }

    fn parse(image: &[u8], start: usize) -> Option<Self> {
        let header = image.get(start..start + 56)?;
        let length = usize::try_from(u64::from_le_bytes(header[32..40].try_into().ok()?)).ok()?;
        let header_length = usize::from(u16_at(header, 48));
        let extended = usize::from(u16_at(header, 52));
        let end = start
            .checked_add(length)
            .filter(|end| *end <= image.len())?;
        if header_length < 56 || header_length > length || header_length % 2 != 0 {
            return None;
        }
        let sum = image[start..start + header_length]
            .as_chunks()
            .0
            .iter()
            .fold(0_u16, |sum, word| {
                sum.wrapping_add(u16::from_le_bytes(*word))
            });
        if sum != 0 {
            return None;
        }
        let first = if extended == 0 {
            header_length
        } else {
            extended + u32_at(image, start + extended + 16) as usize
        };
        Some(Self {
            start,
            end,
            first_file: start + align(first, 8),
        })
    }

    fn files<'a>(&self, image: &'a [u8]) -> impl Iterator<Item = File> + use<'a> {
        let (volume, end, mut next) = (self.start, self.end, self.first_file);
        std::iter::from_fn(move || {
            let start = next;
            let header = image.get(start..start + FILE_HEADER)?;
            if start + FILE_HEADER > end || header.iter().all(|byte| *byte == 0xff) {
                return None;
            }
            const LARGE: u8 = 0x01;
            let length = if header[19] & LARGE == 0 {
                u24_at(header, 20)
            } else {
                u32_at(image, start + FILE_HEADER) as usize
            };
            let file_end = start + length;
            if length < FILE_HEADER || file_end > end {
                return None;
            }
            next = align(file_end - volume, 8) + volume;
            Some(File {
                start,
                end: file_end,
                kind: header[18],
            })
        })
    }
}

/// Where the compressed section starts in a file, if it is the first that is no padding.
fn lzma_section(file: &[u8]) -> Option<usize> {
    const GUIDED: u8 = 0x02;
    let mut start = FILE_HEADER;
    loop {
        let header = file.get(start..start + 24)?;
        if header[3] == GUIDED && header[4..20] == LZMA_SECTION {
            return Some(start);
        }
        let length = u24_at(header, 0);
        if length < 4 {
            return None;
        }
        start = align(start + length, 4);
    }
}

fn align(value: usize, alignment: usize) -> usize {
    value.next_multiple_of(alignment)
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u24_at(bytes: &[u8], offset: usize) -> usize {
    usize::from(u16_at(bytes, offset)) | usize::from(bytes[offset + 2]) << 16
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from(u16_at(bytes, offset)) | u32::from(u16_at(bytes, offset + 2)) << 16
}

fn set_u24(bytes: &mut [u8], offset: usize, value: usize) {
    bytes[offset..offset + 3].copy_from_slice(&(value as u32).to_le_bytes()[..3]);
}
