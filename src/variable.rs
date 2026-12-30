//! Reading and listing variables without a global allocator.
//!
//! `uefi::runtime` has `get_variable_boxed` and `variable_keys`, which need the `alloc` feature,
//! and `get_variable`, which leaves the size to the caller. These functions use pool memory, bound
//! what the firmware can make them allocate, and stop when the firmware repeats itself. Pool memory
//! ends with boot services, and so do they, except [`secure_boot_state`].

use uefi::runtime::{self, VariableAttributes, VariableVendor};
use uefi::{CStr16, Guid, Result, Status, cstr16};

use crate::pool::PoolVec;

/// The longest name [`VariableNames`] accepts, in UTF-16 units with the terminator.
const LONGEST_NAME: usize = 16 * 1024;

/// Reads a variable of at most `limit` bytes.
///
/// # Errors
///
/// Whatever `GetVariable` returns, `NOT_FOUND` when there is none, or `BAD_BUFFER_SIZE` when it is
/// larger than `limit`.
///
/// ```no_run
/// use uefi::cstr16;
/// use uefi::runtime::VariableVendor;
/// use uefi_extras::variable;
///
/// # fn main() -> uefi::Result {
/// let vendor = VariableVendor::GLOBAL_VARIABLE;
/// let (key, attributes) = variable::read(cstr16!("PK"), &vendor, 64 * 1024)?;
/// # let _ = (key, attributes);
/// # Ok(())
/// # }
/// ```
pub fn read(
    name: &CStr16,
    vendor: &VariableVendor,
    limit: usize,
) -> Result<(PoolVec<u8>, VariableAttributes)> {
    let mut size = 0;
    loop {
        let mut data = PoolVec::filled(size, 0_u8)?;
        let (length, attributes) = match runtime::get_variable(name, vendor, &mut data) {
            Ok((bytes, attributes)) => (bytes.len(), attributes),
            Err(error) if error.status() == Status::BUFFER_TOO_SMALL => {
                // A callback may replace the variable between two calls, so it can grow again.
                match *error.data() {
                    Some(needed) if needed > limit => {
                        return Err(Status::BAD_BUFFER_SIZE.into());
                    }
                    Some(needed) if needed > size => size = needed,
                    _ => return Err(Status::DEVICE_ERROR.into()),
                }
                continue;
            }
            Err(error) => return Err(error.to_err_without_payload()),
        };
        if length > limit {
            return Err(Status::BAD_BUFFER_SIZE.into());
        }
        data.truncate(length);
        return Ok((data, attributes));
    }
}

/// Walks the names of all variables.
///
/// ```no_run
/// use uefi_extras::variable::VariableNames;
///
/// # fn main() -> uefi::Result {
/// let mut names = VariableNames::new()?;
/// while let Some((name, vendor)) = names.next()? {
///     uefi::println!("{name} {}", vendor.0);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct VariableNames {
    name: PoolVec<u16>,
    vendor: VariableVendor,
    finished: bool,
}

impl VariableNames {
    /// Starts before the first variable.
    ///
    /// # Errors
    ///
    /// Whatever `AllocatePool` returns.
    pub fn new() -> Result<Self> {
        Ok(Self {
            name: PoolVec::filled(256, 0)?,
            vendor: VariableVendor(Guid::ZERO),
            finished: false,
        })
    }

    /// The next variable, or `None` after the last. It is borrowed until the next call, so this is
    /// no `Iterator`.
    ///
    /// Do not delete or create variables during the walk. The specification leaves open what the
    /// firmware returns then.
    ///
    /// # Errors
    ///
    /// Whatever `GetNextVariableName` returns, `BAD_BUFFER_SIZE` for a name that is absurdly long,
    /// or `DEVICE_ERROR` for a name that is not UCS-2 and for a firmware that returns the same
    /// variable twice in a row. The walk is finished then.
    #[expect(clippy::should_implement_trait, reason = "the item borrows from self")]
    pub fn next(&mut self) -> Result<Option<(&CStr16, VariableVendor)>> {
        if self.finished {
            return Ok(None);
        }
        // Whatever returns early below ends the walk.
        self.finished = true;
        let previous = PoolVec::from_slice(self.name_units())?;
        let previous_vendor = self.vendor;
        loop {
            match runtime::get_next_variable_key(&mut self.name, &mut self.vendor) {
                Ok(()) => break,
                Err(error) if error.status() == Status::NOT_FOUND => return Ok(None),
                Err(error) if error.status() == Status::BUFFER_TOO_SMALL => {
                    let needed = (*error.data()).ok_or(Status::DEVICE_ERROR)?;
                    if needed > LONGEST_NAME {
                        return Err(Status::BAD_BUFFER_SIZE.into());
                    }
                    if needed <= self.name.len() {
                        return Err(Status::DEVICE_ERROR.into());
                    }
                    self.name.resize(needed, 0)?;
                    // The firmware continues from the previous variable, whose name and vendor it
                    // may have overwritten in part.
                    self.name.fill(0);
                    self.name[..previous.len()].copy_from_slice(&previous);
                    self.vendor = previous_vendor;
                }
                Err(error) => return Err(error.to_err_without_payload()),
            }
        }
        if !previous.is_empty()
            && self.vendor == previous_vendor
            && self.name_units() == previous.as_slice()
        {
            return Err(Status::DEVICE_ERROR.into());
        }
        let name = CStr16::from_u16_until_nul(&self.name).map_err(|_| Status::DEVICE_ERROR)?;
        self.finished = false;
        Ok(Some((name, self.vendor)))
    }

    /// The current name without its terminator.
    fn name_units(&self) -> &[u16] {
        let end = self.name.iter().position(|unit| *unit == 0);
        &self.name[..end.unwrap_or(self.name.len())]
    }
}

/// The Secure Boot variables that say what the firmware enforces.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct SecureBootState {
    /// Whether the firmware checks images before it starts them (`SecureBoot`).
    pub enabled: bool,
    /// Whether no platform key is enrolled, so that anyone may write the key variables
    /// (`SetupMode`).
    pub setup_mode: bool,
}

/// Reads whether Secure Boot is on. `None` when the firmware does not implement it.
///
/// # Errors
///
/// Whatever `GetVariable` returns, or `DEVICE_ERROR` when a variable is not one byte long.
pub fn secure_boot_state() -> Result<Option<SecureBootState>> {
    let flag = |name| {
        let mut value = [0];
        match runtime::get_variable(name, &VariableVendor::GLOBAL_VARIABLE, &mut value) {
            Ok((&mut [value], _)) => Ok(Some(value == 1)),
            Err(error) if error.status() == Status::NOT_FOUND => Ok(None),
            Err(error) if error.status() != Status::BUFFER_TOO_SMALL => {
                Err(error.to_err_without_payload())
            }
            _ => Err(Status::DEVICE_ERROR.into()),
        }
    };
    let Some(enabled) = flag(cstr16!("SecureBoot"))? else {
        return Ok(None);
    };
    Ok(Some(SecureBootState {
        enabled,
        setup_mode: flag(cstr16!("SetupMode"))?.unwrap_or(false),
    }))
}

/// The attributes of the variables the boot manager reads.
pub(crate) const PERSISTENT: VariableAttributes = VariableAttributes::NON_VOLATILE
    .union(VariableAttributes::BOOTSERVICE_ACCESS)
    .union(VariableAttributes::RUNTIME_ACCESS);

#[cfg(test)]
mod tests {
    use std::string::{String, ToString};
    use std::vec::Vec;

    use super::*;
    use crate::mock;

    const VENDOR: VariableVendor =
        VariableVendor(uefi::guid!("0f6e3a10-9c3a-4a53-8f55-0b1c2d3e4f50"));

    #[test]
    fn a_variable_is_read_whole_and_only_up_to_the_limit() {
        let firmware = mock::boot();
        firmware.set_variable("Data", VENDOR, &[7; 300]);
        firmware.set_variable("Empty", VENDOR, &[]);
        let (data, attributes) = read(cstr16!("Data"), &VENDOR, 300).unwrap();
        assert_eq!(data.as_slice(), [7; 300]);
        assert_eq!(attributes, VariableAttributes::BOOTSERVICE_ACCESS);
        let (empty, _) = read(cstr16!("Empty"), &VENDOR, 10).unwrap();
        assert!(empty.is_empty());
        let error = read(cstr16!("Data"), &VENDOR, 299).unwrap_err();
        assert_eq!(error.status(), Status::BAD_BUFFER_SIZE);
        let error = read(cstr16!("Missing"), &VENDOR, 300).unwrap_err();
        assert_eq!(error.status(), Status::NOT_FOUND);
        drop((data, empty));
        assert_eq!(firmware.live_allocations(), 0);
    }

    fn all_names() -> Vec<String> {
        let mut names = VariableNames::new().unwrap();
        let mut list = Vec::new();
        while let Some((name, vendor)) = names.next().unwrap() {
            assert_eq!(vendor, VENDOR);
            list.push(name.to_string());
        }
        assert!(names.next().unwrap().is_none());
        list
    }

    #[test]
    fn every_name_is_listed_also_a_long_one() {
        let firmware = mock::boot();
        assert!(all_names().is_empty());
        let long = "x".repeat(1000);
        for name in ["First", &long, "Last"] {
            firmware.set_variable(name, VENDOR, &[1]);
        }
        assert_eq!(all_names(), ["First", &long, "Last"]);
        assert_eq!(firmware.live_allocations(), 0);
    }

    #[test]
    fn a_firmware_that_repeats_a_variable_ends_the_walk() {
        let firmware = mock::boot();
        firmware.set_variable("Only", VENDOR, &[1]);
        firmware.repeat_variables();
        let mut names = VariableNames::new().unwrap();
        assert!(names.next().unwrap().is_some());
        assert_eq!(names.next().unwrap_err().status(), Status::DEVICE_ERROR);
        assert!(names.next().unwrap().is_none());
    }

    #[test]
    fn secure_boot_is_read_from_its_two_variables() {
        let firmware = mock::boot();
        assert_eq!(secure_boot_state().unwrap(), None);
        let global = VariableVendor::GLOBAL_VARIABLE;
        firmware.set_variable("SecureBoot", global, &[1]);
        firmware.set_variable("SetupMode", global, &[0]);
        assert_eq!(
            secure_boot_state().unwrap(),
            Some(SecureBootState {
                enabled: true,
                setup_mode: false
            })
        );
        firmware.set_variable("SetupMode", global, &[0, 0]);
        let error = secure_boot_state().unwrap_err();
        assert_eq!(error.status(), Status::DEVICE_ERROR);
    }
}
