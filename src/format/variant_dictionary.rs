#[cfg(feature = "save_kdbx4")]
use byteorder::WriteBytesExt;
use byteorder::{ByteOrder, LittleEndian};
#[cfg(feature = "save_kdbx4")]
use std::io::Write;
use std::{
    collections::HashMap,
    ops::{Deref, DerefMut},
};
use thiserror::Error;

use crate::format::get_range;
#[cfg(feature = "save_kdbx4")]
use crate::format::io::WriteLengthTaggedExt;

pub const VARIANT_DICTIONARY_VERSION: u16 = 0x100;
// The high byte is the major version; the low byte, the minor version, can be ignored.
const VARIANT_DICTIONARY_MAJOR_VERSION_MASK: u16 = 0xFF00;
pub const VARIANT_DICTIONARY_END: u8 = 0x0;

pub const U32_TYPE_ID: u8 = 0x04;
pub const U64_TYPE_ID: u8 = 0x05;
pub const BOOL_TYPE_ID: u8 = 0x08;
pub const I32_TYPE_ID: u8 = 0x0c;
pub const I64_TYPE_ID: u8 = 0x0d;
pub const STR_TYPE_ID: u8 = 0x18;
pub const BYTES_TYPE_ID: u8 = 0x42;

/// A dictionary of key-value pairs, with typed values
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct VariantDictionary(HashMap<String, VariantDictionaryValue>);

impl Deref for VariantDictionary {
    type Target = HashMap<String, VariantDictionaryValue>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for VariantDictionary {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl VariantDictionary {
    /// Create a new, empty VariantDictionary
    pub fn new() -> Self {
        Self(HashMap::new())
    }

    pub(crate) fn parse(buffer: &[u8]) -> Result<VariantDictionary, VariantDictionaryError> {
        let version = buffer.get(0..2).ok_or(VariantDictionaryError::UnexpectedEof)?;
        let version = LittleEndian::read_u16(version);

        if version & VARIANT_DICTIONARY_MAJOR_VERSION_MASK
            != VARIANT_DICTIONARY_VERSION & VARIANT_DICTIONARY_MAJOR_VERSION_MASK
        {
            return Err(VariantDictionaryError::InvalidVersion { version });
        }

        let mut pos = 2;
        let mut data = HashMap::new();

        while pos + 9 < buffer.len() {
            let value_type = *buffer.get(pos).ok_or(VariantDictionaryError::UnexpectedEof)?;
            pos += 1;

            let key_length = get_range(buffer, pos, 4).ok_or(VariantDictionaryError::UnexpectedEof)?;
            let key_length = LittleEndian::read_u32(key_length) as usize;
            pos += 4;

            let key = get_range(buffer, pos, key_length).ok_or(VariantDictionaryError::UnexpectedEof)?;
            let key = String::from_utf8_lossy(key).to_string();
            pos += key_length;

            let value_length = get_range(buffer, pos, 4).ok_or(VariantDictionaryError::UnexpectedEof)?;
            let value_length = LittleEndian::read_u32(value_length) as usize;
            pos += 4;

            let value_buffer =
                get_range(buffer, pos, value_length).ok_or(VariantDictionaryError::UnexpectedEof)?;
            pos += value_length;

            // the width of the fixed-size numbers: `byteorder` panics on a slice that is too short
            let fixed_width = |expected_value_length: usize| {
                if value_length == expected_value_length {
                    Ok(value_buffer)
                } else {
                    Err(VariantDictionaryError::InvalidValueLength {
                        value_type,
                        value_length,
                        expected_value_length,
                    })
                }
            };

            let value = match value_type {
                U32_TYPE_ID => VariantDictionaryValue::UInt32(LittleEndian::read_u32(fixed_width(4)?)),
                U64_TYPE_ID => VariantDictionaryValue::UInt64(LittleEndian::read_u64(fixed_width(8)?)),
                BOOL_TYPE_ID => VariantDictionaryValue::Bool(value_buffer != [0]),
                I32_TYPE_ID => VariantDictionaryValue::Int32(LittleEndian::read_i32(fixed_width(4)?)),
                I64_TYPE_ID => VariantDictionaryValue::Int64(LittleEndian::read_i64(fixed_width(8)?)),
                STR_TYPE_ID => {
                    VariantDictionaryValue::String(String::from_utf8_lossy(value_buffer).to_string())
                }
                BYTES_TYPE_ID => VariantDictionaryValue::ByteArray(value_buffer.to_vec()),
                _ => {
                    return Err(VariantDictionaryError::InvalidValueType { value_type });
                }
            };

            data.insert(key, value);
        }

        if pos == buffer.len()
            || *buffer.get(pos).ok_or(VariantDictionaryError::UnexpectedEof)? != VARIANT_DICTIONARY_END
        {
            // even though we can determine when to stop parsing a VariantDictionary by where we
            // are in the buffer, there should always be a value_type = 0 entry to denote that a
            // VariantDictionary is finished
            return Err(VariantDictionaryError::NotTerminated);
        }

        Ok(VariantDictionary(data))
    }

    #[cfg(feature = "save_kdbx4")]
    pub(crate) fn dump(&self, writer: &mut dyn Write) -> Result<(), std::io::Error> {
        writer.write_u16::<LittleEndian>(VARIANT_DICTIONARY_VERSION)?;

        for (field_name, field_value) in &self.0 {
            match field_value {
                VariantDictionaryValue::UInt32(value) => {
                    writer.write_u8(U32_TYPE_ID)?;
                    writer.write_with_len(field_name.as_bytes())?;
                    writer.write_u32::<LittleEndian>(4)?;
                    writer.write_u32::<LittleEndian>(*value)?;
                }
                VariantDictionaryValue::UInt64(value) => {
                    writer.write_u8(U64_TYPE_ID)?;
                    writer.write_with_len(field_name.as_bytes())?;
                    writer.write_u32::<LittleEndian>(8)?;
                    writer.write_u64::<LittleEndian>(*value)?;
                }
                VariantDictionaryValue::Bool(value) => {
                    writer.write_u8(BOOL_TYPE_ID)?;
                    writer.write_with_len(field_name.as_bytes())?;
                    writer.write_u32::<LittleEndian>(1)?;
                    writer.write_u8(if *value { 1 } else { 0 })?;
                }
                VariantDictionaryValue::Int32(value) => {
                    writer.write_u8(I32_TYPE_ID)?;
                    writer.write_with_len(field_name.as_bytes())?;
                    writer.write_u32::<LittleEndian>(4)?;
                    writer.write_i32::<LittleEndian>(*value)?;
                }
                VariantDictionaryValue::Int64(value) => {
                    writer.write_u8(I64_TYPE_ID)?;
                    writer.write_with_len(field_name.as_bytes())?;
                    writer.write_u32::<LittleEndian>(8)?;
                    writer.write_i64::<LittleEndian>(*value)?;
                }
                VariantDictionaryValue::String(value) => {
                    writer.write_u8(STR_TYPE_ID)?;
                    writer.write_with_len(field_name.as_bytes())?;
                    writer.write_with_len(value.as_bytes())?;
                }
                VariantDictionaryValue::ByteArray(value) => {
                    writer.write_u8(BYTES_TYPE_ID)?;
                    writer.write_with_len(field_name.as_bytes())?;
                    writer.write_with_len(value)?;
                }
            };
        }

        // signify end of variant dictionary
        writer.write_u8(VARIANT_DICTIONARY_END)?;
        Ok(())
    }

    /// Get a value from the VariantDictionary, returning an error if the key is missing or the
    /// value is of the wrong type
    pub fn get_typed<'a, T: 'a>(&'a self, key: &str) -> Result<&'a T, VariantDictionaryError>
    where
        &'a VariantDictionaryValue: Into<Option<&'a T>>,
    {
        let vdv = self
            .0
            .get(key)
            .ok_or_else(|| VariantDictionaryError::MissingKey { key: key.to_owned() })?;

        vdv.into()
            .ok_or_else(|| VariantDictionaryError::Mistyped { key: key.to_owned() })
    }

    /// Set a value in the VariantDictionary
    pub fn set<T>(&mut self, key: &str, value: T)
    where
        T: Into<VariantDictionaryValue>,
    {
        self.insert(key.to_string(), value.into());
    }
}

/// A value in a VariantDictionary, which can be one of several types
#[derive(Debug, PartialEq, Eq, Clone)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
#[non_exhaustive]
pub enum VariantDictionaryValue {
    /// An unsigned 32-bit integer value
    UInt32(u32),

    /// An unsigned 64-bit integer value
    UInt64(u64),

    /// A boolean value
    Bool(bool),

    /// A signed 32-bit integer value
    Int32(i32),

    /// A signed 64-bit integer value
    Int64(i64),

    /// A UTF-8 encoded string value
    String(String),

    /// A byte array value
    ByteArray(Vec<u8>),
}

impl From<u32> for VariantDictionaryValue {
    fn from(v: u32) -> Self {
        VariantDictionaryValue::UInt32(v)
    }
}

impl From<u64> for VariantDictionaryValue {
    fn from(v: u64) -> Self {
        VariantDictionaryValue::UInt64(v)
    }
}

impl From<i32> for VariantDictionaryValue {
    fn from(v: i32) -> Self {
        VariantDictionaryValue::Int32(v)
    }
}

impl From<i64> for VariantDictionaryValue {
    fn from(v: i64) -> Self {
        VariantDictionaryValue::Int64(v)
    }
}

impl From<bool> for VariantDictionaryValue {
    fn from(v: bool) -> Self {
        VariantDictionaryValue::Bool(v)
    }
}

impl From<String> for VariantDictionaryValue {
    fn from(v: String) -> Self {
        VariantDictionaryValue::String(v)
    }
}

impl From<Vec<u8>> for VariantDictionaryValue {
    fn from(v: Vec<u8>) -> Self {
        VariantDictionaryValue::ByteArray(v)
    }
}

impl<'a> From<&'a VariantDictionaryValue> for Option<&'a u32> {
    fn from(val: &'a VariantDictionaryValue) -> Self {
        match val {
            VariantDictionaryValue::UInt32(v) => Some(v),
            _ => None,
        }
    }
}

impl<'a> From<&'a VariantDictionaryValue> for Option<&'a u64> {
    fn from(val: &'a VariantDictionaryValue) -> Self {
        match val {
            VariantDictionaryValue::UInt64(v) => Some(v),
            _ => None,
        }
    }
}

impl<'a> From<&'a VariantDictionaryValue> for Option<&'a bool> {
    fn from(val: &'a VariantDictionaryValue) -> Self {
        match val {
            VariantDictionaryValue::Bool(v) => Some(v),
            _ => None,
        }
    }
}

impl<'a> From<&'a VariantDictionaryValue> for Option<&'a i32> {
    fn from(val: &'a VariantDictionaryValue) -> Self {
        match val {
            VariantDictionaryValue::Int32(v) => Some(v),
            _ => None,
        }
    }
}

impl<'a> From<&'a VariantDictionaryValue> for Option<&'a i64> {
    fn from(val: &'a VariantDictionaryValue) -> Self {
        match val {
            VariantDictionaryValue::Int64(v) => Some(v),
            _ => None,
        }
    }
}

impl<'a> From<&'a VariantDictionaryValue> for Option<&'a String> {
    fn from(val: &'a VariantDictionaryValue) -> Self {
        match val {
            VariantDictionaryValue::String(v) => Some(v),
            _ => None,
        }
    }
}

impl<'a> From<&'a VariantDictionaryValue> for Option<&'a Vec<u8>> {
    fn from(val: &'a VariantDictionaryValue) -> Self {
        match val {
            VariantDictionaryValue::ByteArray(v) => Some(v),
            _ => None,
        }
    }
}

/// Errors while parsing a VariantDictionary
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VariantDictionaryError {
    /// An invalid VariantDictionary version was encountered.
    #[error("Invalid variant dictionary version: {}", version)]
    InvalidVersion {
        /// The version number that was encountered
        version: u16,
    },

    /// An invalid value type was encountered while parsing a VariantDictionary.
    #[error("Invalid value type: {}", value_type)]
    InvalidValueType {
        /// The value type identifier that was encountered
        value_type: u8,
    },

    /// A required key was missing from the VariantDictionary.
    #[error("Missing key: {}", key)]
    MissingKey {
        /// The name of the missing key
        key: String,
    },

    /// A value was found for the specified key, but it was of an unexpected type.
    #[error("Mistyped value: {}", key)]
    Mistyped {
        /// The name of the key whose value was mistyped
        key: String,
    },

    /// The VariantDictionary did not end with a null byte (0x00) as expected.
    #[error("VariantDictionary did not end with null byte, when it should")]
    NotTerminated,

    /// An unexpected end of file was encountered while parsing the VariantDictionary
    #[error("Unexpected end of file while parsing VariantDictionary")]
    UnexpectedEof,

    /// A value has a length that is not valid for its type, e.g. a 32-bit integer of 3 bytes.
    #[error("Value of type {value_type} has length {value_length}, expected {expected_value_length}")]
    InvalidValueLength {
        /// The value type identifier of the value
        value_type: u8,

        /// The actual length of the value as read from the database
        value_length: usize,

        /// The length that a value of this type must have
        expected_value_length: usize,
    },
}

#[allow(clippy::unwrap_used)]
#[cfg(test)]
mod variant_dictionary_tests {
    use hex_literal::hex;

    use super::*;

    #[test]
    fn parsing_errors() -> Result<(), VariantDictionaryError> {
        let res = VariantDictionary::parse("not-a-variant-dictionary".as_bytes());
        assert!(matches!(res, Err(VariantDictionaryError::InvalidVersion { .. })));

        let res = VariantDictionary::parse(&hex!("0001"));
        assert!(matches!(res, Err(VariantDictionaryError::NotTerminated)));

        let res = VariantDictionary::parse(&hex!("000100"));
        assert!(res.is_ok());

        //                                        ver t key_len key   val_len value   termination
        //                                        |   | |       |     |       |       |
        let res = VariantDictionary::parse(&hex!("000104030000004142430400000015CD5B0700"))?;
        assert_eq!(res.get_typed::<u32>("ABC")?, &123456789);

        //                                        ver t key_len key val_len termination
        //                                        |   | |       |   |       |
        let res = VariantDictionary::parse(&hex!("0001AA0200000041420000000000"));
        dbg!(&res);
        assert!(matches!(
            res,
            Err(VariantDictionaryError::InvalidValueType { value_type: 0xAA })
        ));

        Ok(())
    }

    /// A one-entry variant dictionary: type, key and value
    fn single_entry(value_type: u8, key: &str, value: &[u8]) -> Vec<u8> {
        let mut vd = vec![0x00, 0x01, value_type];
        vd.extend_from_slice(&(key.len() as u32).to_le_bytes());
        vd.extend_from_slice(key.as_bytes());
        vd.extend_from_slice(&(value.len() as u32).to_le_bytes());
        vd.extend_from_slice(value);
        vd.push(0);
        vd
    }

    /// `byteorder` panics when it reads a number from a slice that is too short
    #[test]
    fn fixed_width_values_must_have_their_width() {
        for (value_type, width) in [
            (U32_TYPE_ID, 4usize),
            (U64_TYPE_ID, 8),
            (I32_TYPE_ID, 4),
            (I64_TYPE_ID, 8),
        ] {
            // the exact width is fine
            let ok = single_entry(value_type, "K", &vec![1; width]);
            assert!(VariantDictionary::parse(&ok).is_ok(), "type {:#x}", value_type);

            for len in [0, 1, width - 1, width + 1, 2 * width] {
                let vd = single_entry(value_type, "K", &vec![1; len]);
                let res = VariantDictionary::parse(&vd);
                match res {
                    Err(VariantDictionaryError::InvalidValueLength {
                        value_type: t,
                        value_length,
                        expected_value_length,
                        ..
                    }) => assert_eq!((t, value_length, expected_value_length), (value_type, len, width)),
                    other => panic!(
                        "type {:#x} with {} bytes: unexpected result {:?}",
                        value_type, len, other
                    ),
                }
            }
        }
    }

    #[test]
    fn lengths_beyond_the_buffer_are_errors() {
        // a key length of 4 GiB - 1, then a value length of 4 GiB - 1
        for (key_len, value_len) in [(u32::MAX, 0u32), (1, u32::MAX), (u32::MAX - 1, u32::MAX)] {
            let mut vd = vec![0x00, 0x01, U32_TYPE_ID];
            vd.extend_from_slice(&key_len.to_le_bytes());
            vd.extend_from_slice(b"K");
            vd.extend_from_slice(&value_len.to_le_bytes());
            vd.extend_from_slice(&[1, 2, 3, 4, 5, 6]);
            vd.push(0);
            assert!(
                matches!(
                    VariantDictionary::parse(&vd),
                    Err(VariantDictionaryError::UnexpectedEof)
                ),
                "key length {}, value length {}",
                key_len,
                value_len
            );
        }
    }

    #[test]
    fn every_prefix_of_a_dictionary_is_an_error_or_ok_without_panic() {
        let mut vd = vec![0x00, 0x01];
        for (t, k, v) in [
            (U32_TYPE_ID, "a", vec![1; 4]),
            (U64_TYPE_ID, "bb", vec![2; 8]),
            (BOOL_TYPE_ID, "c", vec![1]),
            (STR_TYPE_ID, "dd", b"text".to_vec()),
            (BYTES_TYPE_ID, "e", vec![5; 20]),
        ] {
            vd.push(t);
            vd.extend_from_slice(&(k.len() as u32).to_le_bytes());
            vd.extend_from_slice(k.as_bytes());
            vd.extend_from_slice(&(v.len() as u32).to_le_bytes());
            vd.extend_from_slice(&v);
        }
        vd.push(0);
        assert!(VariantDictionary::parse(&vd).is_ok());

        for len in 0..vd.len() {
            // only the result matters: a short dictionary has no end marker, so it is an error
            assert!(
                VariantDictionary::parse(&vd[..len]).is_err(),
                "prefix of {} bytes",
                len
            );
        }
    }

    #[test]
    fn minor_version_is_ignored() -> Result<(), VariantDictionaryError> {
        //                                        ver t key_len key   val_len value   termination
        //                                        |   | |       |     |       |       |
        let res = VariantDictionary::parse(&hex!("010104030000004142430400000015CD5B0700"))?;
        assert_eq!(res.get_typed::<u32>("ABC")?, &123456789);

        assert!(VariantDictionary::parse(&hex!("FF0100")).is_ok());

        let res = VariantDictionary::parse(&hex!("000200"));
        assert!(matches!(
            res,
            Err(VariantDictionaryError::InvalidVersion { version: 0x0200 })
        ));

        let res = VariantDictionary::parse(&hex!("010000"));
        assert!(matches!(
            res,
            Err(VariantDictionaryError::InvalidVersion { version: 0x0001 })
        ));

        Ok(())
    }

    #[test]
    #[cfg(feature = "save_kdbx4")]
    fn variant_dictionary() {
        let mut vd = VariantDictionary::new();

        vd.set("a-u32", 42u32);
        vd.set("a-u64", 1337u64);
        vd.set("a-i32", -2i32);
        vd.set("a-i64", -31337i64);
        vd.set("a-bool", true);
        vd.set("a-string", "Testing".to_string());
        vd.set("a-bytes", "testing".as_bytes().to_vec());

        assert!(vd.get_typed::<bool>("key-not-exist").is_err());

        assert!(vd.get_typed::<u32>("a-string").is_err());
        assert!(vd.get_typed::<u64>("a-string").is_err());
        assert!(vd.get_typed::<i32>("a-string").is_err());
        assert!(vd.get_typed::<i64>("a-string").is_err());
        assert!(vd.get_typed::<bool>("a-string").is_err());
        assert!(vd.get_typed::<String>("a-bytes").is_err());
        assert!(vd.get_typed::<Vec<u8>>("a-string").is_err());

        assert_eq!(vd.get_typed::<u32>("a-u32").unwrap(), &42u32);
        assert_eq!(vd.get_typed::<u64>("a-u64").unwrap(), &1337u64);
        assert_eq!(vd.get_typed::<i32>("a-i32").unwrap(), &-2i32);
        assert_eq!(vd.get_typed::<i64>("a-i64").unwrap(), &-31337i64);
        assert_eq!(vd.get_typed::<bool>("a-bool").unwrap(), &true);
        assert_eq!(vd.get_typed::<String>("a-string").unwrap(), "Testing");
        assert_eq!(vd.get_typed::<Vec<u8>>("a-bytes").unwrap(), "testing".as_bytes());

        let mut vd_data = Vec::new();
        vd.dump(&mut vd_data).unwrap();

        let vd_parsed = VariantDictionary::parse(&vd_data).unwrap();
        assert_eq!(vd_parsed, vd);
    }
}
