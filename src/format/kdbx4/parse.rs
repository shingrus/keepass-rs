//! Parse the kdbx4 format

use std::convert::{TryFrom, TryInto};

use byteorder::{ByteOrder, LittleEndian};
use thiserror::Error;

use crate::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    crypt::{self, ciphers::Cipher},
    db::{Database, DatabaseFormatError, DatabaseOpenError, Value},
    format::{
        get_range, hmac_block_stream,
        kdbx4::{
            KDBX4OuterHeader, HEADER_COMMENT, HEADER_COMPRESSION_ID, HEADER_ENCRYPTION_IV, HEADER_END,
            HEADER_KDF_PARAMS, HEADER_MASTER_SEED, HEADER_OUTER_ENCRYPTION_ID, HEADER_PUBLIC_CUSTOM_DATA,
            INNER_HEADER_BINARY_ATTACHMENTS, INNER_HEADER_END, INNER_HEADER_RANDOM_STREAM_ID,
            INNER_HEADER_RANDOM_STREAM_KEY,
        },
        variant_dictionary::VariantDictionary,
        DatabaseVersion,
    },
    key::{DatabaseKey, DatabaseKeyError},
    limits::OpenLimits,
};

use super::KDBX4InnerHeader;

/// Open, decrypt and parse a KeePass database from a source and key elements
pub(crate) fn parse_kdbx4(
    data: &[u8],
    db_key: &DatabaseKey,
    limits: &OpenLimits,
) -> Result<Database, DatabaseOpenError> {
    let (config, header_attachments, mut inner_decryptor, xml) = decrypt_kdbx4(data, db_key, limits)?;

    let mut db = crate::format::xml_db::parse_xml(&xml, &header_attachments, &mut *inner_decryptor, limits)
        .map_err(|e| e.into_open_error(|e| DatabaseFormatError::Kdbx4(Kdbx4OpenError::Xml(e))))?;

    db.config = config;

    Ok(db)
}

/// Open and decrypt a KeePass KDBX4 database from a source and key elements
#[allow(clippy::type_complexity)]
pub(crate) fn decrypt_kdbx4(
    data: &[u8],
    db_key: &DatabaseKey,
    limits: &OpenLimits,
) -> Result<(DatabaseConfig, Vec<Value<Vec<u8>>>, Box<dyn Cipher>, Vec<u8>), DatabaseOpenError> {
    let version = DatabaseVersion::parse(data)?;

    // parse header
    let (outer_header, inner_header_start) = parse_outer_header(data)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::OuterHeader(e))))?;

    // split file into segments:
    //      header_data         - The outer header data
    //      header_sha256       - A Sha256 hash of header_data (for verification of header integrity)
    //      header_hmac         - A HMAC of the header_data (for verification of the key_elements)
    //      hmac_block_stream   - A HMAC-verified block stream of encrypted and compressed blocks
    #[allow(clippy::indexing_slicing)] // inner_header_start is provided by parse_outer_header
    let header_data = &data[0..inner_header_start];

    let header_sha256 = get_range(data, inner_header_start, 32).ok_or(DatabaseOpenError::UnexpectedEof)?;

    let header_hmac = get_range(data, inner_header_start + 32, 32).ok_or(DatabaseOpenError::UnexpectedEof)?;

    let hmac_block_stream = data
        .get((inner_header_start + 64)..)
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    // verify header
    if header_sha256 != crypt::calculate_sha256(&[header_data]).as_slice() {
        return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(
            Kdbx4OpenError::HeaderHashMismatch,
        )));
    }

    // The header hash is not keyed: anyone can make a file with a header that passes it. Check
    // what the key derivation would cost before anything is derived or allocated for it.
    limits.kdf.check_for_open(&outer_header.kdf_config)?;

    #[cfg(feature = "challenge_response")]
    let db_key = db_key.clone().perform_challenge(&outer_header.kdf_seed)?;

    // derive master key from composite key, transform_seed, transform_rounds and master_seed
    let key_elements = db_key.get_key_elements()?;
    let key_elements: Vec<&[u8]> = key_elements.iter().map(|v| &v[..]).collect();
    let composite_key = crypt::calculate_sha256(&key_elements);
    let transformed_key = outer_header
        .kdf_config
        .get_kdf_seeded(&outer_header.kdf_seed)
        .transform_key(&composite_key)?;
    let master_key = crypt::calculate_sha256(&[outer_header.master_seed.as_ref(), &transformed_key]);

    // verify credentials
    let hmac_key = crypt::calculate_sha512(&[
        &outer_header.master_seed,
        &transformed_key,
        &hmac_block_stream::HMAC_KEY_END,
    ]);
    let header_hmac_key = hmac_block_stream::get_hmac_block_key(u64::MAX, &hmac_key);

    #[allow(clippy::expect_used)] // HMAC block key is always correctly sized, so this can't fail
    if header_hmac
        != crypt::calculate_hmac(&[header_data], &header_hmac_key)
            .expect("HMAC block key always correctly sized")
            .as_slice()
    {
        return Err(DatabaseKeyError::IncorrectKey.into());
    }

    // read encrypted payload from hmac-verified block stream
    let payload_encrypted = hmac_block_stream::read_hmac_block_stream(hmac_block_stream, &hmac_key)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::BlockStream(e))))?;

    // Decrypt and decompress encrypted payload
    let payload_compressed = outer_header
        .outer_cipher_config
        .get_cipher(&master_key, &outer_header.outer_iv)?
        .decrypt(&payload_encrypted)?;

    let payload = outer_header
        .compression_config
        .get_compression()
        .decompress(&payload_compressed, limits.max_decompressed_size)?;

    // KDBX4 has inner header, too - parse it
    let (header_attachments, inner_header, body_start) = parse_inner_header(&payload)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::InnerHeader(e))))?;

    // after inner header is one XML document
    if body_start > payload.len() {
        return Err(DatabaseOpenError::UnexpectedEof);
    }

    // initialize the inner decryptor
    let inner_decryptor = inner_header
        .inner_random_stream
        .get_cipher(&inner_header.inner_random_stream_key)?;

    let config = DatabaseConfig {
        version,
        outer_cipher_config: outer_header.outer_cipher_config,
        compression_config: outer_header.compression_config,
        inner_cipher_config: inner_header.inner_random_stream,
        kdf_config: outer_header.kdf_config,
        public_custom_data: outer_header.public_custom_data,
    };

    // the XML is the rest of the payload: drop the inner header instead of copying the document
    let mut xml = payload;
    xml.drain(..body_start);

    Ok((config, header_attachments, inner_decryptor, xml))
}

/// The key derivation parameters in the outer header of a KDBX4 file, without verifying anything
pub(crate) fn kdbx4_kdf_config(data: &[u8]) -> Result<KdfConfig, DatabaseOpenError> {
    let (outer_header, _) = parse_outer_header(data)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::OuterHeader(e))))?;

    Ok(outer_header.kdf_config)
}

fn parse_outer_header(data: &[u8]) -> Result<(KDBX4OuterHeader, usize), Kdbx4OuterHeaderError> {
    // skip over the version header
    let mut pos = DatabaseVersion::get_version_header_size();

    let mut outer_cipher: Option<OuterCipherConfig> = None;
    let mut compression_config: Option<CompressionConfig> = None;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut outer_iv: Option<Vec<u8>> = None;
    let mut kdf_config: Option<KdfConfig> = None;
    let mut kdf_seed: Option<Vec<u8>> = None;
    let mut public_custom_data: Option<VariantDictionary> = None;

    // parse header
    loop {
        // parse header blocks.
        //
        // every block is a triplet of (3 + entry_length) bytes with this structure:
        //
        // (
        //   entry_type: u8,                        // a numeric entry type identifier
        //   entry_length: u32,                     // length of the entry buffer
        //   entry_buffer: [u8; entry_length]       // the entry buffer
        // )

        let entry_type = data.get(pos).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let entry_length = get_range(data, pos + 1, 4).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        let entry_length: usize = LittleEndian::read_u32(entry_length) as usize;

        let entry_buffer =
            get_range(data, pos + 5, entry_length).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        pos += 5 + entry_length;

        match *entry_type {
            HEADER_END => {
                break;
            }

            HEADER_COMMENT => {}

            HEADER_OUTER_ENCRYPTION_ID => {
                outer_cipher = Some(OuterCipherConfig::try_from(entry_buffer)?);
            }

            HEADER_COMPRESSION_ID => {
                if entry_buffer.len() != 4 {
                    return Err(Kdbx4OuterHeaderError::InvalidFieldLength {
                        field_type: *entry_type,
                        field_size: entry_buffer.len(),
                        expected_field_size: 4,
                    });
                }
                compression_config = Some(CompressionConfig::try_from(LittleEndian::read_u32(entry_buffer))?);
            }

            HEADER_MASTER_SEED => master_seed = Some(entry_buffer.to_vec()),

            HEADER_ENCRYPTION_IV => outer_iv = Some(entry_buffer.to_vec()),

            HEADER_KDF_PARAMS => {
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseKdfConfig)?;

                let (kconf, kseed) = vd.try_into()?;
                kdf_config = Some(kconf);
                kdf_seed = Some(kseed)
            }

            HEADER_PUBLIC_CUSTOM_DATA => {
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseCustomData)?;

                public_custom_data = Some(vd)
            }

            _ => return Err(Kdbx4OuterHeaderError::InvalidEntry(*entry_type)),
        };
    }

    // at this point, the header needs to be fully defined - unwrap options and return errors if
    // something is missing

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4OuterHeaderError> {
        v.ok_or(Kdbx4OuterHeaderError::Incomplete(err))
    }

    let outer_cipher_config = get_or_err(outer_cipher, "Outer Cipher ID")?;
    let compression_config = get_or_err(compression_config, "Compression ID")?;
    let master_seed = get_or_err(master_seed, "Master seed")?;
    let outer_iv = get_or_err(outer_iv, "Outer IV")?;
    let kdf_config = get_or_err(kdf_config, "Key Derivation Function Parameters")?;
    let kdf_seed = get_or_err(kdf_seed, "Key Derivation Function Seed")?;

    Ok((
        KDBX4OuterHeader {
            outer_cipher_config,
            compression_config,
            master_seed,
            outer_iv,
            kdf_config,
            kdf_seed,
            public_custom_data,
        },
        pos,
    ))
}

/// Errors that can occur while parsing the KDBX4 outer header
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4OuterHeaderError {
    /// The file ended unexpectedly while parsing the outer header
    #[error("Unexpected end of file while parsing outer header")]
    UnexpectedEof,

    /// Errors related to the outer cipher configuration
    #[error(transparent)]
    OuterCipherConfig(#[from] crate::config::OuterCipherConfigError),

    /// Errors related to the compression configuration
    #[error(transparent)]
    CompressionConfig(#[from] crate::config::CompressionConfigError),

    /// Errors related to parsing the key derivation function configuration
    #[error("error parsing KDF config: {0}")]
    ParseKdfConfig(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    /// Errors related to parsing the public custom data
    #[error("error parsing public custom data: {0}")]
    ParseCustomData(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    /// Errors related to the key derivation function configuration
    #[error(transparent)]
    KdfConfig(#[from] crate::config::KdfConfigError),

    /// The outer header contains an entry with an unrecognized or invalid entry type identifier
    #[error("Invalid outer header entry: {0}")]
    InvalidEntry(u8),

    /// The outer header is missing a required field
    #[error("Outer header incomplete - missing {0}")]
    Incomplete(&'static str),

    /// A header field has a length that is not valid for its type
    #[error("Outer header field of type {field_type} has invalid length {field_size}, expected {expected_field_size}")]
    InvalidFieldLength {
        /// The type of the field that has an invalid length
        field_type: u8,

        /// The actual length of the field as read from the database
        field_size: usize,

        /// The expected length of the field
        expected_field_size: usize,
    },
}

#[allow(clippy::type_complexity)]
fn parse_inner_header(
    data: &[u8],
) -> Result<(Vec<Value<Vec<u8>>>, KDBX4InnerHeader, usize), Kdbx4InnerHeaderError> {
    let mut pos = 0;

    let mut inner_random_stream = None;
    let mut inner_random_stream_key = None;
    let mut header_attachments = Vec::new();

    loop {
        let entry_type = *data.get(pos).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        let entry_length = get_range(data, pos + 1, 4).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        let entry_length: usize = LittleEndian::read_u32(entry_length) as usize;

        let entry_buffer =
            get_range(data, pos + 5, entry_length).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        pos += 5 + entry_length;

        match entry_type {
            INNER_HEADER_END => break,

            INNER_HEADER_RANDOM_STREAM_ID => {
                if entry_buffer.len() != 4 {
                    return Err(Kdbx4InnerHeaderError::InvalidFieldLength {
                        field_type: entry_type,
                        field_size: entry_buffer.len(),
                        expected_field_size: 4,
                    });
                }
                inner_random_stream = Some(InnerCipherConfig::try_from(LittleEndian::read_u32(entry_buffer))?);
            }

            INNER_HEADER_RANDOM_STREAM_KEY => inner_random_stream_key = Some(entry_buffer.to_vec()),

            #[allow(clippy::indexing_slicing)] // we check entry buffer length at the beginning of the block
            INNER_HEADER_BINARY_ATTACHMENTS => {
                if entry_buffer.is_empty() {
                    return Err(Kdbx4InnerHeaderError::UnexpectedEof);
                }

                let flags = entry_buffer[0];
                let data = entry_buffer[1..].to_vec();

                let protected = flags & 0x01 != 0;

                let data = if protected {
                    Value::protected(data)
                } else {
                    Value::unprotected(data)
                };

                header_attachments.push(data);
            }

            _ => {
                return Err(Kdbx4InnerHeaderError::InvalidEntry(entry_type));
            }
        }
    }

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4InnerHeaderError> {
        v.ok_or(Kdbx4InnerHeaderError::Incomplete(err))
    }

    let inner_random_stream = get_or_err(inner_random_stream, "Inner random stream")?;
    let inner_random_stream_key = get_or_err(inner_random_stream_key, "Inner random stream key")?;

    let inner_header = KDBX4InnerHeader {
        inner_random_stream,
        inner_random_stream_key,
    };

    Ok((header_attachments, inner_header, pos))
}

/// Errors that can occur while parsing the KDBX4 inner header
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4InnerHeaderError {
    /// Errors related to the inner cipher configuration
    #[error(transparent)]
    InnerCipherConfig(#[from] crate::config::InnerCipherConfigError),

    /// Encountered an invalid header entry
    #[error("Invalid inner header entry: {0}")]
    InvalidEntry(u8),

    /// The inner header is missing a required field
    #[error("Inner header incomplete - missing {0}")]
    Incomplete(&'static str),

    /// The file ended unexpectedly while parsing the inner header
    #[error("Unexpected end of file while parsing inner header")]
    UnexpectedEof,

    /// A header field has a length that is not valid for its type
    #[error("Inner header field of type {field_type} has invalid length {field_size}, expected {expected_field_size}")]
    InvalidFieldLength {
        /// The type of the field that has an invalid length
        field_type: u8,

        /// The actual length of the field as read from the database
        field_size: usize,

        /// The expected length of the field
        expected_field_size: usize,
    },
}

/// Errors that can occur while parsing a KDBX4 database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4OpenError {
    /// Errors related to XML parsing of the inner database
    #[error(transparent)]
    Xml(#[from] crate::format::xml_db::ParseXmlError),

    /// Errors related to parsing the outer header of the KDBX4 file
    #[error(transparent)]
    OuterHeader(#[from] Kdbx4OuterHeaderError),

    /// Errors related to parsing the inner header of the KDBX4 file
    #[error(transparent)]
    InnerHeader(#[from] Kdbx4InnerHeaderError),

    /// The SHA256 hash of the outer header did not match the expected value, indicating that the
    /// header may be corrupted or tampered with.
    #[error("Header hash mismatch - the header may be corrupted")]
    HeaderHashMismatch,

    /// Errors related to the HMAC-verified block stream of the KDBX4 file
    #[error(transparent)]
    BlockStream(#[from] hmac_block_stream::BlockStreamError),
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    use hex_literal::hex;

    const AES_CIPHER_ID: [u8; 16] = hex!("31c1f2e6bf714350be5805216afc5aff");
    const KDF_AES_KDBX4_ID: [u8; 16] = hex!("7c02bb8279a74ac0927d114a00648238");

    /// A variant dictionary entry: type, key, value
    fn vd_entry(value_type: u8, key: &str, value: &[u8]) -> Vec<u8> {
        let mut out = vec![value_type];
        out.extend_from_slice(&(key.len() as u32).to_le_bytes());
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
        out
    }

    /// The KDF parameters of an AES-KDF
    fn aes_kdf_parameters() -> Vec<u8> {
        let mut vd = vec![0x00, 0x01];
        vd.extend(vd_entry(0x42, "$UUID", &KDF_AES_KDBX4_ID));
        vd.extend(vd_entry(0x05, "R", &10u64.to_le_bytes()));
        vd.extend(vd_entry(0x42, "S", &[7; 32]));
        vd.push(0);
        vd
    }

    fn tlv(file: &mut Vec<u8>, id: u8, data: &[u8]) {
        file.push(id);
        file.extend_from_slice(&(data.len() as u32).to_le_bytes());
        file.extend_from_slice(data);
    }

    /// The version header and outer header of a KDBX 4.0 file. Every field is valid, except those
    /// whose type is in `overrides`, which hold the given bytes instead (a type that is not one of
    /// the five required fields is added).
    fn outer_header_with(overrides: &[(u8, &[u8])]) -> Vec<u8> {
        let defaults: [(u8, Vec<u8>); 5] = [
            (HEADER_OUTER_ENCRYPTION_ID, AES_CIPHER_ID.to_vec()),
            (HEADER_COMPRESSION_ID, 1u32.to_le_bytes().to_vec()),
            (HEADER_MASTER_SEED, vec![1; 32]),
            (HEADER_ENCRYPTION_IV, vec![2; 16]),
            (HEADER_KDF_PARAMS, aes_kdf_parameters()),
        ];

        let mut file = vec![
            0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x00, 0x00, 0x04, 0x00,
        ];
        for (id, data) in &defaults {
            let data = overrides
                .iter()
                .find(|(o, _)| o == id)
                .map_or(&data[..], |(_, d)| d);
            tlv(&mut file, *id, data);
        }
        // fields that are not among the defaults are added
        for (id, data) in overrides {
            if !defaults.iter().any(|(d, _)| d == id) {
                tlv(&mut file, *id, data);
            }
        }
        tlv(&mut file, HEADER_END, &[0x0d, 0x0a, 0x0d, 0x0a]);
        file
    }

    /// An inner header with a stream id (`stream_id` bytes), a key and an attachment
    fn inner_header_with(stream_id: &[u8], attachment: &[u8]) -> Vec<u8> {
        let mut file = Vec::new();
        tlv(&mut file, INNER_HEADER_RANDOM_STREAM_ID, stream_id);
        tlv(&mut file, INNER_HEADER_RANDOM_STREAM_KEY, &[9; 64]);
        tlv(&mut file, INNER_HEADER_BINARY_ATTACHMENTS, attachment);
        tlv(&mut file, INNER_HEADER_END, &[]);
        file
    }

    #[test]
    fn valid_outer_header_parses() {
        let file = outer_header_with(&[]);
        let (header, end) = parse_outer_header(&file).unwrap();
        assert_eq!(header.outer_cipher_config, OuterCipherConfig::AES256);
        assert_eq!(header.compression_config, CompressionConfig::GZip);
        assert_eq!(header.kdf_config, KdfConfig::Aes { rounds: 10 });
        assert_eq!(end, file.len());
    }

    /// `byteorder` panics when it reads a number from a slice that is too short
    #[test]
    fn compression_flags_must_have_4_bytes() {
        for len in [0usize, 1, 3, 5, 8] {
            let value = vec![0u8; len];
            let res = parse_outer_header(&outer_header_with(&[(HEADER_COMPRESSION_ID, &value)]));
            match res {
                Err(Kdbx4OuterHeaderError::InvalidFieldLength {
                    field_type,
                    field_size,
                    expected_field_size,
                }) => assert_eq!(
                    (field_type, field_size, expected_field_size),
                    (HEADER_COMPRESSION_ID, len, 4)
                ),
                other => panic!(
                    "compression flags of {} bytes: unexpected result {:?}",
                    len,
                    other.map(|_| ())
                ),
            }
        }
    }

    #[test]
    fn truncated_outer_headers_are_errors() {
        let file = outer_header_with(&[]);
        for len in 0..file.len() {
            let res = parse_outer_header(&file[..len]);
            assert!(
                matches!(res, Err(Kdbx4OuterHeaderError::UnexpectedEof)),
                "prefix of {} bytes: unexpected result {:?}",
                len,
                res.map(|_| ())
            );
        }
    }

    #[test]
    fn outer_header_field_longer_than_the_file_is_an_error() {
        for size in [file_len_plus_one(), u32::MAX - 1, u32::MAX] {
            let mut file = outer_header_with(&[]);
            // the length of the first field
            file[13..17].copy_from_slice(&size.to_le_bytes());
            assert!(
                matches!(
                    parse_outer_header(&file),
                    Err(Kdbx4OuterHeaderError::UnexpectedEof)
                ),
                "size {}",
                size
            );
        }
    }

    fn file_len_plus_one() -> u32 {
        outer_header_with(&[]).len() as u32 + 1
    }

    /// Malformed variant dictionaries in the KDF parameters and the public custom data are
    /// errors of the outer header
    #[test]
    fn malformed_kdf_parameters_are_errors() {
        // 'R' (a u64) with a value of 1 byte
        let mut vd = vec![0x00, 0x01];
        vd.extend(vd_entry(0x42, "$UUID", &KDF_AES_KDBX4_ID));
        vd.extend(vd_entry(0x05, "R", &[1]));
        vd.extend(vd_entry(0x42, "S", &[7; 32]));
        vd.push(0);
        let res = parse_outer_header(&outer_header_with(&[(HEADER_KDF_PARAMS, &vd)]));
        assert!(
            matches!(res, Err(Kdbx4OuterHeaderError::ParseKdfConfig(_))),
            "{:?}",
            res.map(|_| ())
        );

        let res = parse_outer_header(&outer_header_with(&[(
            HEADER_PUBLIC_CUSTOM_DATA,
            &[0, 1, 0x04, 1],
        )]));
        assert!(
            matches!(res, Err(Kdbx4OuterHeaderError::ParseCustomData(_))),
            "{:?}",
            res.map(|_| ())
        );
    }

    #[test]
    fn valid_inner_header_parses() {
        let file = inner_header_with(&3u32.to_le_bytes(), &[1, 2, 3]);
        let (attachments, header, end) = parse_inner_header(&file).unwrap();
        assert_eq!(attachments.len(), 1);
        assert_eq!(header.inner_random_stream, InnerCipherConfig::ChaCha20);
        assert_eq!(header.inner_random_stream_key, vec![9; 64]);
        assert_eq!(end, file.len());
    }

    /// `byteorder` panics when it reads a number from a slice that is too short
    #[test]
    fn inner_random_stream_id_must_have_4_bytes() {
        for len in [0usize, 1, 3, 5, 8] {
            let value = vec![3u8; len];
            let res = parse_inner_header(&inner_header_with(&value, &[0, 1]));
            match res {
                Err(Kdbx4InnerHeaderError::InvalidFieldLength {
                    field_type,
                    field_size,
                    expected_field_size,
                }) => assert_eq!(
                    (field_type, field_size, expected_field_size),
                    (INNER_HEADER_RANDOM_STREAM_ID, len, 4)
                ),
                other => panic!(
                    "stream id of {} bytes: unexpected result {:?}",
                    len,
                    other.map(|_| ())
                ),
            }
        }
    }

    #[test]
    fn empty_inner_header_attachment_is_an_error() {
        let res = parse_inner_header(&inner_header_with(&3u32.to_le_bytes(), &[]));
        assert!(matches!(res, Err(Kdbx4InnerHeaderError::UnexpectedEof)));
    }

    #[test]
    fn truncated_inner_headers_are_errors() {
        let file = inner_header_with(&3u32.to_le_bytes(), &[1, 2, 3]);
        for len in 0..file.len() {
            let res = parse_inner_header(&file[..len]);
            assert!(
                matches!(res, Err(Kdbx4InnerHeaderError::UnexpectedEof)),
                "prefix of {} bytes: unexpected result {:?}",
                len,
                res.map(|_| ())
            );
        }
    }

    #[test]
    fn inner_header_field_longer_than_the_data_is_an_error() {
        for size in [100u32, u32::MAX - 1, u32::MAX] {
            let mut file = inner_header_with(&3u32.to_le_bytes(), &[1, 2, 3]);
            // the length of the first field
            file[1..5].copy_from_slice(&size.to_le_bytes());
            assert!(
                matches!(
                    parse_inner_header(&file),
                    Err(Kdbx4InnerHeaderError::UnexpectedEof)
                ),
                "size {}",
                size
            );
        }
    }

    #[test]
    fn inner_header_with_missing_or_unknown_fields_is_an_error() {
        let mut file = Vec::new();
        tlv(&mut file, INNER_HEADER_END, &[]);
        assert!(matches!(
            parse_inner_header(&file),
            Err(Kdbx4InnerHeaderError::Incomplete(_))
        ));

        let mut file = Vec::new();
        tlv(&mut file, 0x77, &[1]);
        assert!(matches!(
            parse_inner_header(&file),
            Err(Kdbx4InnerHeaderError::InvalidEntry(0x77))
        ));
    }
}
