//! `Boot####` and its relatives: what the firmware offers to start.
//!
//! The `uefi` crate has the variable services but neither the format of a load option nor the
//! rules for its variables. [`LoadOption`] reads the format and writes it, byte for byte the same,
//! and [`add`], [`order`] and [`set_next`] handle the variables.
//!
//! Load options of real machines are not always clean: descriptions are not always UCS-2, and
//! firmware appends device paths and data of its own. A reader has to tell them apart from
//! garbage, and a writer must leave alone what it does not understand.

use core::fmt;

use bitflags::bitflags;
use uefi::proto::device_path::DevicePath;
use uefi::runtime::{self, VariableVendor};
use uefi::{CStr16, Result, Status, cstr16};

use crate::pool::PoolVec;
use crate::variable::{self, PERSISTENT};

const VENDOR: VariableVendor = VariableVendor::GLOBAL_VARIABLE;
/// More than any variable store accepts for one variable.
const LARGEST_VARIABLE: usize = 64 * 1024;

bitflags! {
    /// Attributes of a load option.
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
    pub struct LoadOptionAttributes: u32 {
        /// The boot manager tries the option by itself.
        const ACTIVE = 0x0000_0001;
        /// Reconnect all controllers after the driver of a `Driver####` option was loaded.
        const FORCE_RECONNECT = 0x0000_0002;
        /// Do not show the option in a menu.
        const HIDDEN = 0x0000_0008;
        /// The option is an application and no boot loader.
        const CATEGORY_APP = 0x0000_0100;
        const _ = !0;
    }
}

/// The bytes are no load option.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum LoadOptionError {
    /// They end within the fixed header or the description.
    Truncated,
    /// The device path list is longer than the bytes that follow.
    FilePathListTooLong,
    /// The first device path is malformed.
    BadDevicePath,
}

impl fmt::Display for LoadOptionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Truncated => "the load option is truncated",
            Self::FilePathListTooLong => "the device path list exceeds the load option",
            Self::BadDevicePath => "the device path of the load option is malformed",
        })
    }
}

impl core::error::Error for LoadOptionError {}

/// An `EFI_LOAD_OPTION`, borrowed from the bytes of its variable.
///
/// ```
/// use uefi_extras::load_option::{LoadOption, LoadOptionAttributes};
///
/// let bytes = [
///     1, 0, 0, 0, // Attributes
///     4, 0, // FilePathListLength
///     b'H', 0, b'i', 0, 0, 0, // Description
///     0x7f, 0xff, 4, 0, // FilePathList
///     42, // OptionalData
/// ];
/// let option = LoadOption::parse(&bytes).unwrap();
/// assert_eq!(option.attributes, LoadOptionAttributes::ACTIVE);
/// assert!(option.description().eq("Hi".chars()));
/// assert_eq!(option.optional_data, [42]);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoadOption<'a> {
    /// Attributes.
    pub attributes: LoadOptionAttributes,
    /// The description as little-endian UTF-16 without its terminator.
    pub description_bytes: &'a [u8],
    /// One or more device paths. The first names what to start.
    pub file_path_list: &'a [u8],
    /// What the started image gets as its load options.
    pub optional_data: &'a [u8],
}

impl<'a> LoadOption<'a> {
    /// Reads the bytes of a variable.
    ///
    /// Only the first device path is checked. What firmware and boot loaders append after it has
    /// no defined format.
    ///
    /// # Errors
    ///
    /// [`LoadOptionError`].
    pub fn parse(bytes: &'a [u8]) -> core::result::Result<Self, LoadOptionError> {
        let (attributes, rest) = bytes
            .split_first_chunk()
            .ok_or(LoadOptionError::Truncated)?;
        let (length, rest) = rest.split_first_chunk().ok_or(LoadOptionError::Truncated)?;
        let end = rest
            .as_chunks::<2>()
            .0
            .iter()
            .position(|unit| *unit == [0, 0])
            .ok_or(LoadOptionError::Truncated)?
            * 2;
        let (description_bytes, rest) = rest.split_at(end);
        let (file_path_list, optional_data) = rest[2..]
            .split_at_checked(usize::from(u16::from_le_bytes(*length)))
            .ok_or(LoadOptionError::FilePathListTooLong)?;
        let option = Self {
            attributes: LoadOptionAttributes::from_bits_retain(u32::from_le_bytes(*attributes)),
            description_bytes,
            file_path_list,
            optional_data,
        };
        if !file_path_list.is_empty() && option.device_path().is_none() {
            return Err(LoadOptionError::BadDevicePath);
        }
        Ok(option)
    }

    /// Describes a new option.
    ///
    /// # Errors
    ///
    /// [`LoadOptionError::FilePathListTooLong`] when the device path is longer than 65535 bytes.
    pub fn new(
        attributes: LoadOptionAttributes,
        description: &'a CStr16,
        device_path: &'a DevicePath,
        optional_data: &'a [u8],
    ) -> core::result::Result<Self, LoadOptionError> {
        let file_path_list = device_path.as_bytes();
        if u16::try_from(file_path_list.len()).is_err() {
            return Err(LoadOptionError::FilePathListTooLong);
        }
        let description = description.as_bytes();
        Ok(Self {
            attributes,
            description_bytes: &description[..description.len() - 2],
            file_path_list,
            optional_data,
        })
    }

    /// The characters of the description. What is not valid UTF-16 becomes `U+FFFD`.
    pub fn description(&self) -> impl Iterator<Item = char> + Clone + 'a {
        let units = self
            .description_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit));
        char::decode_utf16(units).map(|character| character.unwrap_or(char::REPLACEMENT_CHARACTER))
    }

    /// The first device path, which names what to start.
    #[must_use]
    pub fn device_path(&self) -> Option<&'a DevicePath> {
        // The list may go on after the first path, whose end has to be found first.
        let list = self.file_path_list;
        let mut end = 0;
        loop {
            let header = list.get(end..)?.first_chunk::<4>()?;
            let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
            if length < header.len() {
                return None;
            }
            end += length;
            if header[..2] == [0x7f, 0xff] {
                return <&DevicePath>::try_from(list.get(..end)?).ok();
            }
        }
    }

    /// Number of bytes [`encode`](Self::encode) returns.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        8 + self.description_bytes.len() + self.file_path_list.len() + self.optional_data.len()
    }

    /// The bytes of the variable. For an option that was [parsed](Self::parse) they are the same
    /// bytes again.
    ///
    /// # Errors
    ///
    /// Whatever `AllocatePool` returns, or `INVALID_PARAMETER` when a field was changed to what the
    /// format cannot express: a list longer than 65535 bytes, or a description of an odd length or
    /// with a zero unit.
    pub fn encode(&self) -> Result<PoolVec<u8>> {
        let length =
            u16::try_from(self.file_path_list.len()).map_err(|_| Status::INVALID_PARAMETER)?;
        let (units, odd) = self.description_bytes.as_chunks::<2>();
        if units.contains(&[0, 0]) || !odd.is_empty() {
            return Err(Status::INVALID_PARAMETER.into());
        }
        let mut bytes = PoolVec::with_capacity(self.encoded_len())?;
        bytes.extend_from_slice(&self.attributes.bits().to_le_bytes())?;
        bytes.extend_from_slice(&length.to_le_bytes())?;
        bytes.extend_from_slice(self.description_bytes)?;
        bytes.extend_from_slice(&[0, 0])?;
        bytes.extend_from_slice(self.file_path_list)?;
        bytes.extend_from_slice(self.optional_data)?;
        Ok(bytes)
    }
}

/// Which list an option belongs to.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OptionKind {
    /// `Boot####`: operating systems and applications.
    Boot,
    /// `Driver####`: drivers loaded before the boot options.
    Driver,
    /// `SysPrep####`: applications that prepare the system before it boots.
    SysPrep,
}

impl OptionKind {
    /// The name of the variable of one option, as in `Boot001A`.
    #[must_use]
    pub fn variable_name(self, number: u16) -> OptionName {
        let prefix = match self {
            Self::Boot => cstr16!("Boot"),
            Self::Driver => cstr16!("Driver"),
            Self::SysPrep => cstr16!("SysPrep"),
        }
        .to_u16_slice();
        let mut units = [0; 12];
        units[..prefix.len()].copy_from_slice(prefix);
        for (digit, unit) in units[prefix.len()..][..4].iter_mut().enumerate() {
            let value = number >> (12 - digit * 4) & 0xf;
            *unit = if value < 10 { 0x30 } else { 0x41 - 10 } + value;
        }
        OptionName(units)
    }

    /// The name of the variable with the order of the options.
    #[must_use]
    pub const fn order_name(self) -> &'static CStr16 {
        match self {
            Self::Boot => cstr16!("BootOrder"),
            Self::Driver => cstr16!("DriverOrder"),
            Self::SysPrep => cstr16!("SysPrepOrder"),
        }
    }
}

/// The name of a load option variable.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct OptionName([u16; 12]);

impl core::ops::Deref for OptionName {
    type Target = CStr16;

    fn deref(&self) -> &CStr16 {
        CStr16::from_u16_until_nul(&self.0).expect("letters, digits and a terminator")
    }
}

/// Reads the bytes of an option, to be [parsed](LoadOption::parse).
///
/// # Errors
///
/// As [`variable::read`].
pub fn read(kind: OptionKind, number: u16) -> Result<PoolVec<u8>> {
    let (bytes, _) = variable::read(&kind.variable_name(number), &VENDOR, LARGEST_VARIABLE)?;
    Ok(bytes)
}

/// The numbers of the options in the order in which the firmware tries them. Empty when there is
/// no such variable.
///
/// # Errors
///
/// As [`variable::read`], or `DEVICE_ERROR` for an odd number of bytes.
pub fn order(kind: OptionKind) -> Result<PoolVec<u16>> {
    match variable::read(kind.order_name(), &VENDOR, LARGEST_VARIABLE * 2) {
        Err(error) if error.status() == Status::NOT_FOUND => Ok(PoolVec::new()),
        Err(error) => Err(error),
        Ok((bytes, _)) => {
            let (units, odd) = bytes.as_chunks::<2>();
            if !odd.is_empty() {
                return Err(Status::DEVICE_ERROR.into());
            }
            PoolVec::try_from_iter(units.iter().map(|unit| u16::from_le_bytes(*unit)))
        }
    }
}

/// Writes the order in which the firmware tries the options. An empty one deletes the variable,
/// for a variable cannot be empty.
///
/// # Errors
///
/// Whatever `AllocatePool` or `SetVariable` returns.
pub fn set_order(kind: OptionKind, order: &[u16]) -> Result {
    if order.is_empty() {
        return delete(kind.order_name());
    }
    let bytes = PoolVec::try_from_iter(order.iter().flat_map(|number| number.to_le_bytes()))?;
    runtime::set_variable(kind.order_name(), &VENDOR, PERSISTENT, &bytes)
}

/// Deletes a variable that may not exist.
fn delete(name: &CStr16) -> Result {
    match runtime::delete_variable(name, &VENDOR) {
        Err(error) if error.status() == Status::NOT_FOUND => Ok(()),
        result => result,
    }
}

/// Writes an option under a number that is not used yet, and returns the number. It is not in the
/// [`order`] then.
///
/// The number is neither in the order nor does a variable with it exist, for firmware also keeps
/// options that the order does not list.
///
/// # Errors
///
/// Whatever `AllocatePool`, `GetVariable` or `SetVariable` returns, or `OUT_OF_RESOURCES` when
/// every number is taken.
///
/// ```no_run
/// use uefi::cstr16;
/// use uefi_extras::load_option::{self, LoadOption, LoadOptionAttributes, OptionKind};
///
/// # fn example(path: &uefi::proto::device_path::DevicePath) -> uefi::Result {
/// let option = LoadOption::new(LoadOptionAttributes::ACTIVE, cstr16!("Tool"), path, &[])
///     .map_err(|_| uefi::Status::INVALID_PARAMETER)?;
/// let number = load_option::add(OptionKind::Boot, &option)?;
/// load_option::set_next(Some(number))?;
/// # Ok(())
/// # }
/// ```
pub fn add(kind: OptionKind, option: &LoadOption<'_>) -> Result<u16> {
    let order = order(kind)?;
    let bytes = option.encode()?;
    for number in 0..=u16::MAX {
        if order.contains(&number) {
            continue;
        }
        let name = kind.variable_name(number);
        if !runtime::variable_exists(&name, &VENDOR)? {
            runtime::set_variable(&name, &VENDOR, PERSISTENT, &bytes)?;
            return Ok(number);
        }
    }
    Err(Status::OUT_OF_RESOURCES.into())
}

/// Deletes an option and takes it out of the order.
///
/// # Errors
///
/// Whatever the variable services return, `NOT_FOUND` when there is no such option.
pub fn remove(kind: OptionKind, number: u16) -> Result {
    let mut order = order(kind)?;
    // The order goes first: an option that nothing refers to is harmless, the reverse is not.
    if order.contains(&number) {
        order.retain(|entry| *entry != number);
        set_order(kind, &order)?;
    }
    runtime::delete_variable(&kind.variable_name(number), &VENDOR)
}

fn number(name: &CStr16) -> Result<Option<u16>> {
    let mut value = [0; 2];
    match runtime::get_variable(name, &VENDOR, &mut value) {
        Ok((&mut [low, high], _)) => Ok(Some(u16::from_le_bytes([low, high]))),
        Err(error) if error.status() == Status::NOT_FOUND => Ok(None),
        Err(error) if error.status() != Status::BUFFER_TOO_SMALL => {
            Err(error.to_err_without_payload())
        }
        // Shorter or longer than a number.
        _ => Err(Status::DEVICE_ERROR.into()),
    }
}

/// The boot option the firmware tries first, once, on the next start (`BootNext`).
///
/// # Errors
///
/// Whatever `GetVariable` returns, or `DEVICE_ERROR` when the variable is not two bytes long.
pub fn next() -> Result<Option<u16>> {
    number(cstr16!("BootNext"))
}

/// Sets or deletes `BootNext`.
///
/// # Errors
///
/// Whatever `SetVariable` returns. That there is nothing to delete is no error.
pub fn set_next(number: Option<u16>) -> Result {
    let name = cstr16!("BootNext");
    match number {
        Some(number) => runtime::set_variable(name, &VENDOR, PERSISTENT, &number.to_le_bytes()),
        None => delete(name),
    }
}

/// The boot option the firmware started (`BootCurrent`).
///
/// # Errors
///
/// As [`next`].
pub fn current() -> Result<Option<u16>> {
    number(cstr16!("BootCurrent"))
}

#[cfg(test)]
mod tests {
    use std::string::{String, ToString};
    use std::vec::Vec;

    use super::*;
    use crate::mock;

    /// HD(1,GPT,...) and a file path, as the Windows installer writes them.
    fn path() -> Vec<u8> {
        let mut path = std::vec![4, 1, 42, 0];
        path.extend([1, 0, 0, 0]);
        path.extend(2048_u64.to_le_bytes());
        path.extend(1_000_000_u64.to_le_bytes());
        path.extend([0x5a; 16]);
        path.extend([2, 2]);
        let file: Vec<u8> = "\\EFI\\Boot\\bootx64.efi\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        path.extend([4, 4]);
        path.extend((file.len() as u16 + 4).to_le_bytes());
        path.extend(file);
        path.extend([0x7f, 0xff, 4, 0]);
        path
    }

    fn option(list: &[u8]) -> Vec<u8> {
        let mut bytes = std::vec![1, 0, 0, 0];
        bytes.extend((list.len() as u16).to_le_bytes());
        bytes.extend("Boot Manager\0".encode_utf16().flat_map(u16::to_le_bytes));
        bytes.extend(list);
        bytes.extend([1, 2, 3]);
        bytes
    }

    #[test]
    fn an_option_is_read_and_written_byte_for_byte() {
        let _firmware = mock::boot();
        let mut list = path();
        let first = list.len();
        // A second device path, as firmware appends for its own use.
        list.extend([4, 4, 8, 0, b'X', 0, 0, 0, 0x7f, 0xff, 4, 0]);
        let bytes = option(&list);
        let parsed = LoadOption::parse(&bytes).unwrap();
        assert_eq!(parsed.description().collect::<String>(), "Boot Manager");
        assert_eq!(parsed.optional_data, [1, 2, 3]);
        assert_eq!(parsed.device_path().unwrap().as_bytes(), &list[..first]);
        assert_eq!(parsed.encode().unwrap().as_slice(), bytes);

        let path = path();
        let path = <&DevicePath>::try_from(path.as_slice()).unwrap();
        let new = LoadOption::new(
            LoadOptionAttributes::ACTIVE,
            cstr16!("Boot Manager"),
            path,
            &[1, 2, 3],
        )
        .unwrap();
        assert_eq!(new.encode().unwrap().as_slice(), option(path.as_bytes()));
    }

    #[test]
    fn malformed_options_are_refused() {
        let whole = option(&path());
        for length in 0..6 {
            let error = LoadOption::parse(&whole[..length]).unwrap_err();
            assert_eq!(error, LoadOptionError::Truncated);
        }
        assert_eq!(
            LoadOption::parse(&whole[..12]),
            Err(LoadOptionError::Truncated)
        );
        let mut long = whole.clone();
        long[4..6].copy_from_slice(&[0xff, 0xff]);
        assert_eq!(
            LoadOption::parse(&long),
            Err(LoadOptionError::FilePathListTooLong)
        );
        for (offset, value) in [(2, 3), (2, 0)] {
            let mut bad = whole.clone();
            bad[6 + 26 + offset] = value;
            assert_eq!(LoadOption::parse(&bad), Err(LoadOptionError::BadDevicePath));
        }
        assert!(
            LoadOption::parse(&option(&[]))
                .unwrap()
                .device_path()
                .is_none()
        );
    }

    #[test]
    fn a_description_that_is_no_text_survives() {
        let _firmware = mock::boot();
        let bytes = [1, 0, 0, 0, 0, 0, 0x00, 0xd8, b'A', 0, 0, 0];
        let option = LoadOption::parse(&bytes).unwrap();
        assert_eq!(option.description().collect::<String>(), "\u{fffd}A");
        assert_eq!(option.encode().unwrap().as_slice(), bytes);
        for description in [&b"A\0\0\0"[..], b"A"] {
            let bad = LoadOption {
                description_bytes: description,
                ..option
            };
            let error = bad.encode().unwrap_err();
            assert_eq!(error.status(), Status::INVALID_PARAMETER);
        }
    }

    #[test]
    fn names_are_those_of_the_specification() {
        for (kind, number, name) in [
            (OptionKind::Boot, 0x001a, "Boot001A"),
            (OptionKind::Driver, 0xffff, "DriverFFFF"),
            (OptionKind::SysPrep, 0x9090, "SysPrep9090"),
        ] {
            assert_eq!(kind.variable_name(number).to_string(), name);
        }
    }

    #[test]
    fn a_new_option_avoids_every_number_in_use() {
        let firmware = mock::boot();
        assert!(order(OptionKind::Boot).unwrap().is_empty());
        // Boot0000 is listed but missing, Boot0001 exists but is not listed.
        firmware.set_variable("BootOrder", VENDOR, &[3, 0, 0, 0]);
        firmware.set_variable("Boot0001", VENDOR, &option(&path()));
        let bytes = option(&path());
        let new = LoadOption::parse(&bytes).unwrap();
        let number = add(OptionKind::Boot, &new).unwrap();
        assert_eq!(number, 2);
        assert_eq!(read(OptionKind::Boot, 2).unwrap().as_slice(), bytes);
        assert_eq!(order(OptionKind::Boot).unwrap().as_slice(), [3, 0]);

        for _ in 0..2 {
            set_order(OptionKind::Boot, &[]).unwrap();
            assert!(order(OptionKind::Boot).unwrap().is_empty());
        }
        set_order(OptionKind::Boot, &[3, 2, 0]).unwrap();
        remove(OptionKind::Boot, 2).unwrap();
        assert_eq!(order(OptionKind::Boot).unwrap().as_slice(), [3, 0]);
        let error = read(OptionKind::Boot, 2).unwrap_err();
        assert_eq!(error.status(), Status::NOT_FOUND);
        let error = remove(OptionKind::Boot, 2).unwrap_err();
        assert_eq!(error.status(), Status::NOT_FOUND);
    }

    #[test]
    fn the_next_option_is_set_and_cleared() {
        let firmware = mock::boot();
        assert_eq!(next().unwrap(), None);
        set_next(Some(0x1234)).unwrap();
        assert_eq!(next().unwrap(), Some(0x1234));
        set_next(None).unwrap();
        set_next(None).unwrap();
        assert_eq!(next().unwrap(), None);
        firmware.set_variable("BootCurrent", VENDOR, &[7, 0]);
        assert_eq!(current().unwrap(), Some(7));
        for wrong in [&[7][..], &[7, 0, 0]] {
            firmware.set_variable("BootCurrent", VENDOR, wrong);
            assert_eq!(current().unwrap_err().status(), Status::DEVICE_ERROR);
        }
    }
}
