use crate::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    crypt::calculate_sha256,
    db::{fields, Database, DatabaseFormatError, DatabaseOpenError, GroupId, Value},
    format::{get_range, DatabaseVersion},
    key::{DatabaseKey, DatabaseKeyError},
    limits::OpenLimits,
};

use byteorder::{ByteOrder, LittleEndian};
use hybrid_array::Array as GenericArray;
use thiserror::Error;

use std::{
    collections::HashMap,
    convert::{TryFrom, TryInto},
};

#[derive(Debug)]
struct KDBHeader {
    // https://gist.github.com/lgg/e6ccc6e212d18dd2ecd8a8c116fb1e45
    pub flags: u32,
    pub subversion: u32,
    pub master_seed: Vec<u8>,   // 16 bytes
    pub encryption_iv: Vec<u8>, // 16 bytes
    pub num_groups: u32,
    pub num_entries: u32,
    pub contents_hash: Vec<u8>,  // 32 bytes
    pub transform_seed: Vec<u8>, // 32 bytes
    pub transform_rounds: u32,
}

const HEADER_SIZE: usize = 4 + 4 + 4 + 4 + 16 + 16 + 4 + 4 + 32 + 32 + 4; // first 4 bytes are the KeePass magic

impl TryFrom<&[u8]> for KDBHeader {
    type Error = DatabaseOpenError;

    #[allow(clippy::indexing_slicing)] // data length is checked
    fn try_from(data: &[u8]) -> Result<Self, Self::Error> {
        if data.len() < HEADER_SIZE {
            return Err(DatabaseOpenError::UnexpectedEof);
        }

        Ok(KDBHeader {
            flags: LittleEndian::read_u32(&data[8..]),
            subversion: LittleEndian::read_u32(&data[12..]),
            master_seed: data[16..32].to_vec(),
            encryption_iv: data[32..48].to_vec(),
            num_groups: LittleEndian::read_u32(&data[48..]),
            num_entries: LittleEndian::read_u32(&data[52..]),
            contents_hash: data[56..88].to_vec(),
            transform_seed: data[88..120].to_vec(),
            transform_rounds: LittleEndian::read_u32(&data[120..]),
        })
    }
}

fn from_utf8(data: &[u8]) -> String {
    String::from_utf8_lossy(data).trim_end_matches('\0').to_owned()
}

fn expected_group_field_size(ftype: u16) -> Option<u32> {
    match ftype {
        0x0001 => Some(4), // GroupId
        0x0002 => None,    // GroupName (variable length)
        0x0003 => Some(5), // CreationTime
        0x0004 => Some(5), // LastModTime
        0x0005 => Some(5), // LastAccessTime
        0x0006 => Some(5), // ExpireTime
        0x0007 => Some(4), // ImageId
        0x0008 => Some(2), // Level
        0x0009 => Some(4), // Flags
        0xffff => Some(0), // End of group
        _ => None,         // Unknown field type
    }
}

fn parse_groups(
    db: &mut Database,
    header_num_groups: u32,
    data: &mut &[u8],
    max_group_depth: usize,
) -> Result<HashMap<u32, GroupId>, DatabaseOpenError> {
    let mut gid_map: HashMap<u32, GroupId> = HashMap::new();
    gid_map.insert(0, db.root);

    // current branch of the group tree being parsed
    let mut branch: Vec<GroupId> = Vec::new();
    branch.push(db.root);

    // state variables for the current group being parsed
    let mut parsing_name: Option<String> = None;
    let mut parsing_level: Option<u16> = None;
    let mut parsing_gid: Option<u32> = None;

    // the total number of parsed groups
    let mut num_groups = 0;
    while num_groups < header_num_groups as usize {
        // Read group TLV
        let field_type = data
            .get(0..2)
            .map(LittleEndian::read_u16)
            .ok_or(DatabaseOpenError::UnexpectedEof)?;

        let field_size = data
            .get(2..6)
            .map(LittleEndian::read_u32)
            .ok_or(DatabaseOpenError::UnexpectedEof)?;

        let field_value = get_range(data, 6, field_size as usize).ok_or(DatabaseOpenError::UnexpectedEof)?;

        if let Some(expected_field_size) = expected_group_field_size(field_type) {
            if expected_field_size != field_size {
                return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
                    KdbOpenError::InvalidFieldLength {
                        field_type,
                        field_size,
                        expected_field_size,
                    },
                )));
            }
        }

        match field_type {
            0x0000 => {} // KeePass ignores this field type

            // GroupId
            0x0001 => parsing_gid = Some(LittleEndian::read_u32(field_value)),

            // GroupName
            0x0002 => parsing_name = Some(from_utf8(field_value)),

            // Creation/LastMod/LastAccess/Expire times
            0x0003..=0x0006 => {}

            // ImageId
            0x0007 => {}

            // Level
            0x0008 => parsing_level = Some(LittleEndian::read_u16(field_value)),

            // Flags
            0x0009 => {}

            // End of group
            0xffff => {
                let group_id = parsing_gid.ok_or(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
                    KdbOpenError::InvalidGroupId(None),
                )))?;

                let level = parsing_level.ok_or(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
                    KdbOpenError::InvalidGroupLevel {
                        current: None,
                        expected: branch.len() as u16,
                    },
                )))? as usize;

                let name = parsing_name.clone().unwrap_or_else(|| String::from(""));

                // a group of level 0 is in the root group, so its depth is 2 (the root is level 1)
                if level.saturating_add(2) > max_group_depth {
                    return Err(DatabaseOpenError::GroupNestingTooDeep {
                        limit: max_group_depth,
                    });
                }

                let parent_id: GroupId = if level <= branch.len() {
                    branch.truncate(level);
                    *branch.last().unwrap_or(&db.root().id())
                } else {
                    // Level is beyond the current depth, missing intermediate levels?
                    return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
                        KdbOpenError::InvalidGroupLevel {
                            current: Some(level as u16),
                            expected: branch.len() as u16,
                        },
                    )));
                };

                #[allow(clippy::expect_used)] // parent_id is guaranteed to exist
                let mut parent = db.group_mut(parent_id).expect("parent group must exist");

                let mut group = parent.add_group();
                group.name = name;

                parsing_gid = None;
                parsing_name = None;
                parsing_level = None;

                gid_map.insert(group_id, group.id());

                branch.push(group.id());

                num_groups += 1;
            }
            _ => {
                return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
                    KdbOpenError::InvalidGroupFieldType(field_type),
                )));
            }
        }

        *data = data
            .get(6 + field_size as usize..)
            .ok_or(DatabaseOpenError::UnexpectedEof)?;
    }

    if parsing_gid.is_some() {
        return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
            KdbOpenError::IncompleteGroup,
        )));
    }

    Ok(gid_map)
}

fn expected_entry_field_size(ftype: u16) -> Option<u32> {
    match ftype {
        0x0000 => None,     // KeePass ignores this field type
        0x0001 => Some(16), // uuid
        0x0002 => Some(4),  // GroupId
        0x0003 => Some(4),  // ImageId
        0x0004 => None,     // Title (variable length)
        0x0005 => None,     // URL (variable length)
        0x0006 => None,     // UserName (variable length)
        0x0007 => None,     // Password (variable length)
        0x0008 => None,     // Additional (variable length)
        0x0009 => Some(5),  // CreationTime
        0x000a => Some(5),  // LastModTime
        0x000b => Some(5),  // LastAccessTime
        0x000c => Some(5),  // ExpireTime
        0x000d => None,     // BinaryDesc (variable length)
        0x000e => None,     // BinaryData (variable length)
        0xffff => Some(0),  // End of entry
        _ => None,          // Unknown field type
    }
}

fn parse_entries(
    db: &mut Database,
    gid_map: HashMap<u32, GroupId>,
    header_num_entries: u32,
    data: &mut &[u8],
) -> Result<(), DatabaseOpenError> {
    let mut parsing_gid: Option<u32> = None;
    let mut parsing_fields: indexmap::IndexMap<String, Value<String>> = indexmap::IndexMap::new();

    let mut parsing_binary_desc: Option<String> = None;
    let mut parsing_binary_data: Option<Vec<u8>> = None;

    let mut entry_attachments: HashMap<String, Vec<u8>> = HashMap::new();

    let mut num_entries = 0;
    while num_entries < header_num_entries {
        let field_type = data.get(0..2).ok_or(DatabaseOpenError::UnexpectedEof)?;
        let field_type = LittleEndian::read_u16(field_type);

        let field_size = data.get(2..6).ok_or(DatabaseOpenError::UnexpectedEof)?;
        let field_size = LittleEndian::read_u32(field_size);

        let field_value = get_range(data, 6, field_size as usize).ok_or(DatabaseOpenError::UnexpectedEof)?;

        if let Some(expected_field_size) = expected_entry_field_size(field_type) {
            if expected_field_size != field_size {
                return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
                    KdbOpenError::InvalidFieldLength {
                        field_type,
                        field_size,
                        expected_field_size,
                    },
                )));
            }
        }

        match field_type {
            // ignored by KeePass
            0x0000 => {} // KeePass ignores this field type

            // UUID
            0x0001 => {}

            // GroupId
            0x0002 => parsing_gid = Some(LittleEndian::read_u32(field_value)),

            // ImageId
            0x0003 => {}

            // Title
            0x0004 => {
                parsing_fields.insert(
                    String::from(fields::TITLE),
                    Value::unprotected(from_utf8(field_value)),
                );
            }

            // URL
            0x0005 => {
                parsing_fields.insert(
                    String::from(fields::URL),
                    Value::unprotected(from_utf8(field_value)),
                );
            }

            // UserName
            0x0006 => {
                parsing_fields.insert(
                    String::from(fields::USERNAME),
                    Value::unprotected(from_utf8(field_value)),
                );
            }

            // Password
            0x0007 => {
                parsing_fields.insert(
                    String::from(fields::PASSWORD),
                    Value::protected(from_utf8(field_value)),
                );
            }

            // Additional
            0x0008 => {
                parsing_fields.insert(
                    String::from(fields::NOTES),
                    Value::unprotected(from_utf8(field_value)),
                );
            }

            // Creation/LastMod/LastAccess/Expire times
            0x0009..=0x000c => {}

            // BinaryDesc
            0x000d => {
                if let Some(ref data) = parsing_binary_data {
                    entry_attachments.insert(from_utf8(field_value), data.clone());
                    parsing_binary_desc = None;
                } else {
                    parsing_binary_desc = Some(from_utf8(field_value));
                }
            }

            // BinaryData
            0x000e => {
                if let Some(ref desc) = parsing_binary_desc {
                    entry_attachments.insert(desc.clone(), field_value.to_vec());
                    parsing_binary_data = None;
                } else {
                    parsing_binary_data = Some(field_value.to_vec());
                }
            }

            0xffff => {
                let gid = parsing_gid.ok_or(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
                    KdbOpenError::InvalidGroupId(None),
                )))?;
                let group_id =
                    *gid_map
                        .get(&gid)
                        .ok_or(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
                            KdbOpenError::InvalidGroupId(Some(gid)),
                        )))?;

                #[allow(clippy::expect_used)] // group_id was checked before
                let mut group = db.group_mut(group_id).expect("group must exist");

                let mut entry = group.add_entry();
                entry.fields = parsing_fields.clone();

                for (desc, data) in entry_attachments.drain() {
                    entry.add_attachment(desc, Value::protected(data));
                }

                parsing_fields.clear();

                parsing_gid = None;
                num_entries += 1;
            }

            _ => {
                return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
                    KdbOpenError::InvalidEntryFieldType(field_type),
                )));
            }
        }

        *data = data
            .get(6 + field_size as usize..)
            .ok_or(DatabaseOpenError::UnexpectedEof)?;
    }

    if parsing_gid.is_some() {
        return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
            KdbOpenError::IncompleteEntry,
        )));
    }

    Ok(())
}

/// The key derivation of a KDB file: always AES, with the rounds from the header
fn kdf_config(header: &KDBHeader) -> KdfConfig {
    KdfConfig::Aes {
        rounds: u64::from(header.transform_rounds),
    }
}

/// The key derivation parameters in the header of a KDB file, without verifying anything
pub(crate) fn kdb_kdf_config(data: &[u8]) -> Result<KdfConfig, DatabaseOpenError> {
    Ok(kdf_config(&KDBHeader::try_from(data)?))
}

/// Derive the master key from the composite key, transform seed, transform rounds and master seed
fn derive_master_key(
    header: &KDBHeader,
    kdf_config: &KdfConfig,
    db_key: &DatabaseKey,
) -> Result<Vec<u8>, DatabaseOpenError> {
    let key_elements = db_key.get_key_elements()?;
    let key_elements: Vec<&[u8]> = key_elements.iter().map(|v| &v[..]).collect();
    // A single key element that is 32 bytes long is used as it is (a single pass of SHA256, already
    // done for a password). Anything else, such as a key file that is an XML file holding a key of
    // another length, goes through the second pass of SHA256 like several key elements do.
    let single_key: Option<[u8; 32]> = match key_elements.as_slice() {
        [key_element] => (*key_element).try_into().ok(),
        _ => None,
    };
    let composite_key = match single_key {
        Some(key_element) => GenericArray::from(key_element),
        None => calculate_sha256(&key_elements),
    };

    let transformed_key = kdf_config
        .get_kdf_seeded(&header.transform_seed)
        .transform_key(&composite_key)?;

    let master_key = calculate_sha256(&[&header.master_seed, &transformed_key]).to_vec();

    Ok(master_key)
}

pub(crate) fn parse_kdb(
    data: &[u8],
    db_key: &DatabaseKey,
    limits: &OpenLimits,
) -> Result<Database, DatabaseOpenError> {
    let header = KDBHeader::try_from(data)?;

    // Nothing in a KDB file is checked before the key derivation: look at what it costs first.
    let kdf_config = kdf_config(&header);
    limits.kdf.check_for_open(&kdf_config)?;

    let version = DatabaseVersion::KDB(header.subversion as u16);

    // Rest of file after header is payload
    let payload_encrypted = data.get(HEADER_SIZE..).ok_or(DatabaseOpenError::UnexpectedEof)?;

    let master_key = derive_master_key(&header, &kdf_config, db_key)?;

    let outer_cipher_config = if header.flags & 2 != 0 {
        OuterCipherConfig::AES256
    } else if header.flags & 8 != 0 {
        OuterCipherConfig::Twofish
    } else {
        return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdb(
            KdbOpenError::InvalidFixedCipherID(header.flags),
        )));
    };

    // Decrypt payload
    #[allow(clippy::expect_used)] // master key is fixed-length, should never fail
    let mut cipher = outer_cipher_config
        .get_cipher(&master_key, header.encryption_iv.as_ref())
        .expect("Database key correctly derived");
    let mut payload_padded = cipher.decrypt_raw(payload_encrypted)?;

    // KDB has no way to check the key other than the hash over the payload (below), which
    // can only be computed once the padding is removed. A wrong key almost always produces
    // invalid padding, and a damaged file is indistinguishable from a wrong key here, so
    // invalid padding is reported as a wrong key, like a hash mismatch.
    if cipher.unpad(&mut payload_padded).is_err() {
        return Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey));
    }
    let payload = payload_padded.as_slice();

    // Check if we decrypted correctly
    let hash = calculate_sha256(&[payload]);
    if header.contents_hash != hash.as_slice() {
        return Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey));
    }

    let config = DatabaseConfig {
        version,
        outer_cipher_config,
        compression_config: CompressionConfig::None,
        inner_cipher_config: InnerCipherConfig::Plain,
        kdf_config,
        public_custom_data: Default::default(),
    };

    let mut db = Database::with_data(config, GroupId::new());
    db.root_mut().name = String::from("Root");

    let mut pos = payload;

    let gid_map = parse_groups(&mut db, header.num_groups, &mut pos, limits.max_group_depth)?;
    parse_entries(&mut db, gid_map, header.num_entries, &mut pos)?;

    Ok(db)
}

/// Errors that can occur when opening a KeePass 1 database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum KdbOpenError {
    /// A field has an invalid length (either too short or too long) compared to the expected
    /// length for its type
    #[error("Field of type {field_type} has invalid length {field_size}, expected {expected_field_size}")]
    InvalidFieldLength {
        /// The type of the field that has an invalid length
        field_type: u16,

        /// The actual length of the field as read from the database
        field_size: u32,

        /// The expected length of the field based on its type, if it is a known fixed-length type
        expected_field_size: u32,
    },

    /// A group has an invalid level that does not match the expected level based on the current
    /// depth of the group tree being parsed
    #[error("Invalid group level: got {current:?}, expected {expected}")]
    InvalidGroupLevel {
        /// The actual level of the group as read from the database, or `None` if the level field
        /// was missing
        current: Option<u16>,

        /// The expected level of the group based on the current depth of the group tree being
        /// parsed
        expected: u16,
    },

    /// Encountered the end of a group definition without finding a valid group ID field, or found
    /// a group ID that does not match any previously defined group
    #[error("Invalid group ID: {0:?}")]
    InvalidGroupId(Option<u32>),

    /// Encountered a field type in a group definition that is not recognized as a valid group
    /// field type
    #[error("Invalid group field type: {0}")]
    InvalidGroupFieldType(u16),

    /// Encountered the end of the file before the current group definition was properly terminated
    /// with an end-of-group field
    #[error("Group was not terminated before end of file")]
    IncompleteGroup,

    /// Encountered an entry definition that is missing a valid group ID field
    #[error("Entry is missing group ID")]
    EntryMissingGroupId,

    /// Encountered an invalid entry field type
    #[error("Invalid entry field type: {0}")]
    InvalidEntryFieldType(u16),

    /// Encountered the end of the file before the current entry definition was properly terminated
    #[error("Entry was not terminated before end of file")]
    IncompleteEntry,

    /// The database is encrypted with a cipher that is not recognized or supported
    #[error("Invalid fixed cipher ID: {0}")]
    InvalidFixedCipherID(u32),
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::{crypt::CryptographyError, db::GroupRef};

    use cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};

    const FIXTURE: &str = "tests/resources/test_db_kdb_with_password.kdb";
    const PASSWORD: &str = "foobar";

    // layout of the header, see `KDBHeader`
    const FLAGS_OFFSET: usize = 8;
    const CONTENTS_HASH_OFFSET: usize = 56;

    fn fixture() -> Vec<u8> {
        std::fs::read(FIXTURE).unwrap()
    }

    fn key() -> DatabaseKey {
        DatabaseKey::new().with_password(PASSWORD)
    }

    fn is_incorrect_key<T>(res: &Result<T, DatabaseOpenError>) -> bool {
        matches!(res, Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey)))
    }

    /// Everything observable about the database content, in a form that can be compared
    fn dump(group: GroupRef<'_>, path: &str, out: &mut Vec<String>) {
        let path = format!("{}/{}", path, group.name);
        out.push(format!("group {}", path));
        for entry in group.entries() {
            out.push(format!(
                "entry {} {:?} {:?} {:?}",
                path,
                entry.get_title(),
                entry.get_username(),
                entry.get_password()
            ));
        }
        for sub in group.groups() {
            dump(sub, &path, out);
        }
    }

    fn dump_db(db: &Database) -> Vec<String> {
        let mut out = Vec::new();
        dump(db.root(), "", &mut out);
        out
    }

    /// Decrypt the fixture's payload, returning the header and the plaintext without padding
    fn decrypted_fixture() -> (Vec<u8>, Vec<u8>) {
        let data = fixture();
        let header = KDBHeader::try_from(&data[..]).unwrap();
        let master_key = derive_master_key(&header, &kdf_config(&header), &key()).unwrap();
        let mut cipher = OuterCipherConfig::AES256
            .get_cipher(&master_key, &header.encryption_iv)
            .unwrap();
        let payload = cipher.decrypt(&data[HEADER_SIZE..]).unwrap();
        (data[..HEADER_SIZE].to_vec(), payload)
    }

    fn master_key_of(header: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let parsed = KDBHeader::try_from(header).unwrap();
        let master_key = derive_master_key(&parsed, &kdf_config(&parsed), &key()).unwrap();
        (master_key, parsed.encryption_iv)
    }

    /// Build a KDB file from a header (flags and contents hash are replaced) and a plaintext
    /// payload that is encrypted with `cipher`, padded with PKCS#7 if `pad` is set.
    fn build(
        header: &[u8],
        cipher: &OuterCipherConfig,
        payload: &[u8],
        contents_hash: &[u8],
        pad: bool,
    ) -> Vec<u8> {
        use cipher::block_padding::NoPadding;

        let mut file = header.to_vec();
        let cipher_flag: u32 = match cipher {
            OuterCipherConfig::AES256 => 2,
            OuterCipherConfig::Twofish => 8,
            OuterCipherConfig::ChaCha20 => unreachable!("not a KDB cipher"),
        };
        // keep the other flags (e.g. SHA-2) as they are
        let flags = (LittleEndian::read_u32(&file[FLAGS_OFFSET..]) & !(2 | 8)) | cipher_flag;
        file[FLAGS_OFFSET..FLAGS_OFFSET + 4].copy_from_slice(&flags.to_le_bytes());
        file[CONTENTS_HASH_OFFSET..CONTENTS_HASH_OFFSET + 32].copy_from_slice(contents_hash);

        let (master_key, iv) = master_key_of(&file);
        let encrypted = match (cipher, pad) {
            (OuterCipherConfig::AES256, true) => {
                cbc::Encryptor::<aes::Aes256>::new_from_slices(&master_key, &iv)
                    .unwrap()
                    .encrypt_padded_vec::<Pkcs7>(payload)
            }
            (OuterCipherConfig::AES256, false) => {
                cbc::Encryptor::<aes::Aes256>::new_from_slices(&master_key, &iv)
                    .unwrap()
                    .encrypt_padded_vec::<NoPadding>(payload)
            }
            (OuterCipherConfig::Twofish, true) => {
                cbc::Encryptor::<twofish::Twofish>::new_from_slices(&master_key, &iv)
                    .unwrap()
                    .encrypt_padded_vec::<Pkcs7>(payload)
            }
            (OuterCipherConfig::Twofish, false) => {
                cbc::Encryptor::<twofish::Twofish>::new_from_slices(&master_key, &iv)
                    .unwrap()
                    .encrypt_padded_vec::<NoPadding>(payload)
            }
            _ => unreachable!("not a KDB cipher"),
        };
        file.extend_from_slice(&encrypted);
        file
    }

    #[test]
    fn fixture_opens_with_the_right_password() {
        let db = parse_kdb(&fixture(), &key(), &OpenLimits::default()).unwrap();
        assert_eq!(db.config.version, DatabaseVersion::KDB(2));
        assert_eq!(db.config.outer_cipher_config, OuterCipherConfig::AES256);
        assert_eq!(db.root().name, "Root");
        assert_eq!(db.root().groups().count(), 3);
        let dumped = dump_db(&db);
        assert_eq!(dumped.iter().filter(|l| l.starts_with("group")).count(), 12);
        assert_eq!(dumped.iter().filter(|l| l.starts_with("entry")).count(), 5);
    }

    #[test]
    fn wrong_passwords_are_incorrect_key() {
        let data = fixture();
        for i in 0..64 {
            let wrong = DatabaseKey::new().with_password(&format!("wrong password {}", i));
            let res = parse_kdb(&data, &wrong, &OpenLimits::default());
            assert!(is_incorrect_key(&res), "wrong password {}: {:?}", i, res);
        }
    }

    /// The same content encrypted with Twofish instead of AES must open to the same database
    #[test]
    fn twofish_kdb_opens_like_the_aes_one() {
        let (header, payload) = decrypted_fixture();
        let hash = calculate_sha256(&[&payload]);
        let twofish = build(&header, &OuterCipherConfig::Twofish, &payload, &hash, true);

        // the cipher really changed, the contents did not
        assert_ne!(&twofish[HEADER_SIZE..], &fixture()[HEADER_SIZE..]);
        let db = parse_kdb(&twofish, &key(), &OpenLimits::default()).unwrap();
        assert_eq!(db.config.outer_cipher_config, OuterCipherConfig::Twofish);
        assert!(dump_db(&db) == dump_db(&parse_kdb(&fixture(), &key(), &OpenLimits::default()).unwrap()));

        // and re-encrypting with AES reproduces the fixture's payload byte for byte
        let aes = build(&header, &OuterCipherConfig::AES256, &payload, &hash, true);
        assert!(aes == fixture(), "re-encrypted AES file differs from the fixture");

        for i in 0..64 {
            let wrong = DatabaseKey::new().with_password(&format!("wrong password {}", i));
            let res = parse_kdb(&twofish, &wrong, &OpenLimits::default());
            assert!(is_incorrect_key(&res), "twofish, wrong password {}: {:?}", i, res);
        }
    }

    #[test]
    fn truncated_payloads_do_not_panic() {
        let data = fixture();
        let n = data.len();
        let mut lengths: Vec<usize> = (0..HEADER_SIZE + 70).collect();
        lengths.extend((HEADER_SIZE + 70..n).step_by(37));
        lengths.extend(n - 70..n);
        for len in lengths {
            let res = parse_kdb(&data[..len], &key(), &OpenLimits::default());
            if len == n {
                continue;
            }
            match res {
                Ok(_) => panic!("truncated to {} of {} bytes opened", len, n),
                // an incomplete header
                Err(DatabaseOpenError::UnexpectedEof) => assert!(len < HEADER_SIZE, "{}", len),
                // not a whole number of blocks: independent of the key
                Err(DatabaseOpenError::Cryptography(CryptographyError::InvalidCiphertextLength)) => {
                    assert_ne!((len - HEADER_SIZE) % 16, 0, "{}", len)
                }
                // whole blocks: the padding (or the hash) does not match
                Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey)) => {
                    assert_eq!((len - HEADER_SIZE) % 16, 0, "{}", len)
                }
                Err(e) => panic!("truncated to {} of {} bytes: unexpected error {:?}", len, n, e),
            }
        }
    }

    #[test]
    fn crafted_payloads_do_not_panic() {
        let (header, payload) = decrypted_fixture();
        let hash = calculate_sha256(&[&payload]);

        for cipher in [OuterCipherConfig::AES256, OuterCipherConfig::Twofish] {
            // Padding bytes that claim more than the file holds or more than a block: invalid
            // padding is reported as a wrong key, and nothing underflows
            for last in [0u8, 1, 17, 0x80, 0xFF] {
                for len in [16usize, 32, 48] {
                    let mut raw = vec![0xAB; len];
                    raw[len - 1] = last;
                    let file = build(&header, &cipher, &raw, &hash, false);
                    let res = parse_kdb(&file, &key(), &OpenLimits::default());
                    // invalid padding, or valid padding followed by a hash mismatch
                    assert!(
                        is_incorrect_key(&res),
                        "{:?} last byte {} len {}: {:?}",
                        cipher,
                        last,
                        len,
                        res
                    );
                }
            }

            // empty payload, with and without padding
            for pad in [true, false] {
                let file = build(&header, &cipher, &[], &hash, pad);
                let res = parse_kdb(&file, &key(), &OpenLimits::default());
                assert!(
                    is_incorrect_key(&res),
                    "{:?} empty payload, pad {}: {:?}",
                    cipher,
                    pad,
                    res
                );
            }

            // Valid padding and a valid hash, but the content is garbage: must be an error
            for garbage in [
                vec![0xFFu8; 100],
                vec![0u8; 100],
                (0..=255u8).collect::<Vec<u8>>(),
                payload[..payload.len() / 2].to_vec(),
                payload[1..].to_vec(),
            ] {
                let garbage_hash = calculate_sha256(&[&garbage]);
                let file = build(&header, &cipher, &garbage, &garbage_hash, true);
                let res = parse_kdb(&file, &key(), &OpenLimits::default());
                assert!(
                    res.is_err() && !is_incorrect_key(&res),
                    "{:?} garbage payload: {:?}",
                    cipher,
                    res
                );
            }
        }
    }

    #[test]
    fn corrupt_hash_with_valid_padding_is_incorrect_key() {
        let (header, payload) = decrypted_fixture();
        let file = build(&header, &OuterCipherConfig::AES256, &payload, &[0u8; 32], true);
        assert!(is_incorrect_key(&parse_kdb(
            &file,
            &key(),
            &OpenLimits::default()
        )));
    }

    /// Parse a plaintext payload the way `parse_kdb` does once the payload is decrypted
    fn parse_payload(num_groups: u32, num_entries: u32, payload: &[u8]) -> Result<Database, DatabaseOpenError> {
        let config = DatabaseConfig {
            version: DatabaseVersion::KDB(2),
            outer_cipher_config: OuterCipherConfig::AES256,
            compression_config: CompressionConfig::None,
            inner_cipher_config: InnerCipherConfig::Plain,
            kdf_config: KdfConfig::Aes { rounds: 1 },
            public_custom_data: Default::default(),
        };
        let mut db = Database::with_data(config, GroupId::new());
        let mut pos = payload;
        let gid_map = parse_groups(
            &mut db,
            num_groups,
            &mut pos,
            OpenLimits::default().max_group_depth,
        )?;
        parse_entries(&mut db, gid_map, num_entries, &mut pos)?;
        Ok(db)
    }

    /// The offsets of the 32-bit size of every field of a payload
    fn size_offsets(payload: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos + 6 <= payload.len() {
            out.push(pos + 2);
            pos += 6 + LittleEndian::read_u32(&payload[pos + 2..]) as usize;
        }
        out
    }

    /// The groups and entries of the fixture, damaged in thousands of ways after decryption: a
    /// damaged file never gets here (its hash would not match), but a damaged file whose hash was
    /// recomputed does. Nothing may panic.
    #[test]
    fn damaged_decrypted_payloads_do_not_panic() {
        let (header, payload) = decrypted_fixture();
        let header = KDBHeader::try_from(&header[..]).unwrap();
        let (groups, entries) = (header.num_groups, header.num_entries);
        assert!(parse_payload(groups, entries, &payload).is_ok());

        let sizes = size_offsets(&payload);
        assert!(sizes.len() > 50, "{}", sizes.len());

        // xorshift64*, fixed seed
        let mut state = 0x4b44_4250_u64;
        let mut next = move |n: usize| -> usize {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16) as usize % n
        };

        let mut errors = 0;
        for i in 0..20_000 {
            let mut data = payload.clone();
            let (mut num_groups, mut num_entries) = (groups, entries);
            let what = match next(8) {
                0 | 1 => {
                    let off = next(data.len());
                    data[off] ^= 1 << next(8);
                    format!("flip bit at {}", off)
                }
                2 => {
                    let off = next(data.len());
                    data[off] = next(256) as u8;
                    format!("byte {} replaced", off)
                }
                3 => {
                    let len = next(data.len() + 1);
                    data.truncate(len);
                    format!("truncate to {}", len)
                }
                4 => {
                    let off = next(data.len() + 1);
                    let bytes: Vec<u8> = (0..1 + next(6)).map(|_| next(256) as u8).collect();
                    data.splice(off..off, bytes.iter().copied());
                    format!("insert {:?} at {}", bytes, off)
                }
                5 | 6 => {
                    let off = sizes[next(sizes.len())];
                    let value = [
                        0u32,
                        1,
                        2,
                        4,
                        5,
                        u32::MAX,
                        u32::MAX - 1,
                        u32::MAX - 5,
                        0x8000_0000,
                    ][next(9)];
                    data[off..off + 4].copy_from_slice(&value.to_le_bytes());
                    format!("size at {} = {}", off, value)
                }
                _ => {
                    // the counts in the header
                    let values = [
                        0u32,
                        1,
                        u32::MAX,
                        groups + 1,
                        entries + 1,
                        groups.saturating_sub(1),
                    ];
                    if next(2) == 0 {
                        num_groups = values[next(values.len())];
                    } else {
                        num_entries = values[next(values.len())];
                    }
                    format!("counts {} groups, {} entries", num_groups, num_entries)
                }
            };

            let res = std::panic::catch_unwind(|| parse_payload(num_groups, num_entries, &data).map(|_| ()));
            match res {
                Ok(Ok(())) => {}
                Ok(Err(_)) => errors += 1,
                Err(_) => panic!("mutation {} ({}) panicked", i, what),
            }
        }
        // most damage is detected, or the test would not test much
        assert!(errors > 5_000, "{}", errors);
    }

    /// A key file that is an XML file with a key that is not 32 bytes long is not a panic
    #[test]
    fn single_key_element_that_is_not_32_bytes_is_a_key() {
        for xml in [
            "<KeyFile><Key><Data>AAAA</Data></Key></KeyFile>",
            "<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data>00112233445566778899AABBCCDDEEFF</Data></Key></KeyFile>",
        ] {
            let key = DatabaseKey::new().with_keyfile(&mut xml.as_bytes()).unwrap();
            // a wrong key, but a key
            let res = parse_kdb(&fixture(), &key, &OpenLimits::default());
            assert!(is_incorrect_key(&res), "{:?}", res);
        }
    }
    /// The payload of `count` nested groups: group `i` has level `i`
    fn nested_groups_payload(count: u16) -> Vec<u8> {
        let mut payload = Vec::new();
        let mut field = |field_type: u16, value: &[u8]| {
            payload.extend_from_slice(&field_type.to_le_bytes());
            payload.extend_from_slice(&(value.len() as u32).to_le_bytes());
            payload.extend_from_slice(value);
        };
        for level in 0..count {
            field(0x0001, &(u32::from(level) + 1).to_le_bytes());
            field(0x0002, b"group\0");
            field(0x0008, &level.to_le_bytes());
            field(0xffff, &[]);
        }
        payload
    }

    /// The `level` of a group is how deeply it is nested; too deep is an error
    #[test]
    fn group_levels_are_limited() {
        let new_db = || {
            let config = DatabaseConfig {
                version: DatabaseVersion::KDB(2),
                outer_cipher_config: OuterCipherConfig::AES256,
                compression_config: CompressionConfig::None,
                inner_cipher_config: InnerCipherConfig::Plain,
                kdf_config: KdfConfig::Aes { rounds: 1 },
                public_custom_data: Default::default(),
            };
            Database::with_data(config, GroupId::new())
        };

        // levels 0 ... 3 are groups at depth 2 ... 5: the root group is depth 1
        let payload = nested_groups_payload(4);
        for (limit, ok) in [
            (5, true),
            (6, true),
            (usize::MAX, true),
            (4, false),
            (2, false),
            (0, false),
        ] {
            let mut db = new_db();
            let res = parse_groups(&mut db, 4, &mut &payload[..], limit);
            if ok {
                assert!(res.is_ok(), "limit {}: {:?}", limit, res.err());
                assert_eq!(db.max_group_depth(), 5);
            } else {
                assert!(
                    matches!(res, Err(DatabaseOpenError::GroupNestingTooDeep { limit: l }) if l == limit),
                    "limit {}: {:?}",
                    limit,
                    res.map(|_| ())
                );
            }
        }

        // the largest level that a file can have is not a panic and not an overflow
        let mut payload = Vec::new();
        for (field_type, value) in [
            (0x0001u16, 1u32.to_le_bytes().to_vec()),
            (0x0008, u16::MAX.to_le_bytes().to_vec()),
            (0xffff, vec![]),
        ] {
            payload.extend_from_slice(&field_type.to_le_bytes());
            payload.extend_from_slice(&(value.len() as u32).to_le_bytes());
            payload.extend_from_slice(&value);
        }
        let res = parse_groups(&mut new_db(), 1, &mut &payload[..], 128);
        assert!(matches!(
            res,
            Err(DatabaseOpenError::GroupNestingTooDeep { limit: 128 })
        ));
    }

    /// A KDB file asking for more key derivation than the limits allow is refused before it is run
    #[test]
    fn expensive_key_derivation_is_refused() {
        use crate::limits::{KdfLimit, KdfLimits};

        let mut data = fixture();
        data[120..124].copy_from_slice(&u32::MAX.to_le_bytes());

        for key in [key(), DatabaseKey::new().with_password("wrong")] {
            let started = std::time::Instant::now();
            let res = parse_kdb(&data, &key, &OpenLimits::default());
            assert!(
                matches!(
                    res,
                    Err(DatabaseOpenError::KdfTooExpensive {
                        config: KdfConfig::Aes { rounds },
                        limit: KdfLimit::AesRounds { max: 500_000_000 },
                    }) if rounds == u64::from(u32::MAX)
                ),
                "{:?}",
                res.map(|_| ())
            );
            assert!(started.elapsed() < std::time::Duration::from_secs(1));
        }

        assert!(matches!(
            kdb_kdf_config(&data),
            Ok(KdfConfig::Aes { rounds }) if rounds == u64::from(u32::MAX)
        ));

        // the fixture itself is cheap, and a tighter limit refuses it
        let tight = OpenLimits::default().with_kdf(KdfLimits::default().with_max_aes_rounds(5999));
        assert!(matches!(
            parse_kdb(&fixture(), &key(), &tight),
            Err(DatabaseOpenError::KdfTooExpensive { .. })
        ));
        assert!(parse_kdb(&fixture(), &key(), &OpenLimits::default()).is_ok());
    }
}
