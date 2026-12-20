use crate::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    crypt::{calculate_sha256, ciphers::Cipher},
    db::{Database, DatabaseFormatError, DatabaseOpenError},
    format::{get_range, DatabaseVersion},
    key::{DatabaseKey, DatabaseKeyError},
    limits::OpenLimits,
};

use byteorder::{ByteOrder, LittleEndian};
use thiserror::Error;

use std::convert::TryFrom;

#[derive(Debug)]
struct KDBX3Header {
    // https://gist.github.com/msmuenchen/9318327
    outer_cipher: OuterCipherConfig,
    compression: CompressionConfig,
    master_seed: Vec<u8>,

    transform_seed: Vec<u8>,
    kdf_config: KdfConfig,

    outer_iv: Vec<u8>,
    protected_stream_key: Vec<u8>,
    stream_start: Vec<u8>,
    inner_cipher: InnerCipherConfig,
    body_start: usize,
}

/// The length of the stream start bytes in the outer header
const STREAM_START_LEN: usize = 32;

/// The entry of an outer header field that holds a number of the given width, or an error if the
/// entry has another length.
fn fixed_width_field(
    entry_type: u8,
    entry_buffer: &[u8],
    expected_field_size: usize,
) -> Result<&[u8], Kdbx3OuterHeaderError> {
    if entry_buffer.len() != expected_field_size {
        return Err(Kdbx3OuterHeaderError::InvalidFieldLength {
            field_type: entry_type,
            field_size: entry_buffer.len(),
            expected_field_size,
        });
    }
    Ok(entry_buffer)
}

fn parse_outer_header(data: &[u8]) -> Result<KDBX3Header, Kdbx3OuterHeaderError> {
    let mut outer_cipher: Option<OuterCipherConfig> = None;
    let mut compression: Option<CompressionConfig> = None;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut transform_seed: Option<Vec<u8>> = None;
    let mut transform_rounds: Option<u64> = None;
    let mut outer_iv: Option<Vec<u8>> = None;
    let mut protected_stream_key: Option<Vec<u8>> = None;
    let mut stream_start: Option<Vec<u8>> = None;
    let mut inner_cipher: Option<InnerCipherConfig> = None;

    // skip over the version header
    let mut pos = DatabaseVersion::get_version_header_size();

    // parse header
    loop {
        // parse header blocks.
        //
        // every block is a triplet of (3 + entry_length) bytes with this structure:
        //
        // (
        //   entry_type: u8,                        // a numeric entry type identifier
        //   entry_length: u16,                     // length of the entry buffer
        //   entry_buffer: [u8; entry_length]       // the entry buffer
        // )

        let entry_type = *data.get(pos).ok_or(Kdbx3OuterHeaderError::UnexpectedEof)?;

        let entry_length = get_range(data, pos + 1, 2).ok_or(Kdbx3OuterHeaderError::UnexpectedEof)?;
        let entry_length: usize = LittleEndian::read_u16(entry_length) as usize;

        let entry_buffer =
            get_range(data, pos + 3, entry_length).ok_or(Kdbx3OuterHeaderError::UnexpectedEof)?;

        pos += 3 + entry_length;

        match entry_type {
            // END - finished parsing header
            0 => {
                break;
            }

            // COMMENT
            1 => {}

            // CIPHERID - a UUID specifying which cipher suite
            //            should be used to encrypt the payload
            2 => {
                outer_cipher = Some(OuterCipherConfig::try_from(entry_buffer)?);
            }

            // COMPRESSIONFLAGS - first byte determines compression of payload
            3 => {
                let flags = fixed_width_field(entry_type, entry_buffer, 4)?;
                compression = Some(CompressionConfig::try_from(LittleEndian::read_u32(flags))?);
            }

            // MASTERSEED - Master seed for deriving the master key
            4 => master_seed = Some(entry_buffer.to_vec()),

            // TRANSFORMSEED - Seed used in deriving the transformed key
            5 => transform_seed = Some(entry_buffer.to_vec()),

            // TRANSFORMROUNDS - Number of rounds used in derivation of transformed key
            6 => {
                let rounds = fixed_width_field(entry_type, entry_buffer, 8)?;
                transform_rounds = Some(LittleEndian::read_u64(rounds));
            }

            // ENCRYPTIONIV - Initialization Vector for decrypting the payload
            7 => outer_iv = Some(entry_buffer.to_vec()),

            // PROTECTEDSTREAMKEY - Key for decrypting the inner protected values
            8 => protected_stream_key = Some(entry_buffer.to_vec()),

            // STREAMSTARTBYTES - First bytes of decrypted payload (to check correct decryption)
            9 => {
                // The key check compares this many bytes of plaintext. A shorter value would make
                // the check weaker (or, if empty, vacuous).
                if entry_buffer.len() != STREAM_START_LEN {
                    return Err(Kdbx3OuterHeaderError::InvalidFieldLength {
                        field_type: entry_type,
                        field_size: entry_length,
                        expected_field_size: STREAM_START_LEN,
                    });
                }
                stream_start = Some(entry_buffer.to_vec());
            }

            // INNERRANDOMSTREAMID - specifies which cipher suite
            //                       to use for decrypting the inner protected values
            10 => {
                let id = fixed_width_field(entry_type, entry_buffer, 4)?;
                inner_cipher = Some(InnerCipherConfig::try_from(LittleEndian::read_u32(id))?);
            }

            _ => {
                return Err(Kdbx3OuterHeaderError::InvalidOuterHeaderEntry(entry_type));
            }
        };
    }

    // at this point, the header needs to be fully defined - unwrap options and return errors if
    // something is missing

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx3OuterHeaderError> {
        v.ok_or(Kdbx3OuterHeaderError::IncompleteOuterHeader(err))
    }

    let outer_cipher = get_or_err(outer_cipher, "Outer Cipher ID")?;
    let compression = get_or_err(compression, "Compression ID")?;
    let master_seed = get_or_err(master_seed, "Master seed")?;
    let transform_seed = get_or_err(transform_seed, "Transform seed")?;
    let transform_rounds = get_or_err(transform_rounds, "Number of transformation rounds")?;
    let outer_iv = get_or_err(outer_iv, "Outer cipher IV")?;
    let protected_stream_key = get_or_err(protected_stream_key, "Protected stream key")?;
    let stream_start = get_or_err(stream_start, "Stream start bytes")?;
    let inner_cipher = get_or_err(inner_cipher, "Inner cipher ID")?;

    // KDF type is always AES for KDBX3
    let kdf_config = KdfConfig::Aes {
        rounds: transform_rounds,
    };

    Ok(KDBX3Header {
        outer_cipher,
        compression,
        master_seed,
        transform_seed,
        kdf_config,
        outer_iv,
        protected_stream_key,
        stream_start,
        inner_cipher,
        body_start: pos,
    })
}

/// The key derivation parameters in the outer header of a KDBX3 file, without verifying anything
pub(crate) fn kdbx3_kdf_config(data: &[u8]) -> Result<KdfConfig, DatabaseOpenError> {
    let header = parse_outer_header(data)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx3(Kdbx3OpenError::OuterHeader(e))))?;

    Ok(header.kdf_config)
}

/// Errors related to parsing the outer header of a KDBX3 database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx3OuterHeaderError {
    /// Errors related to parsing the inner cipher configuration
    #[error(transparent)]
    InnerCipher(#[from] crate::config::InnerCipherConfigError),

    /// Errors related to parsing the outer cipher configuration
    #[error(transparent)]
    OuterCipher(#[from] crate::config::OuterCipherConfigError),

    /// Errors related to parsing the compression configuration
    #[error(transparent)]
    Compression(#[from] crate::config::CompressionConfigError),

    /// An outer header entry has an invalid type identifier
    #[error("Encountered invalid outer header entry with type {0}")]
    InvalidOuterHeaderEntry(u8),

    /// The outer header is missing a required entry
    #[error("Outer header is missing {0}")]
    IncompleteOuterHeader(&'static str),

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

    /// Encountered an unexpected end of file while reading the outer header
    #[error("Unexpected end of file while reading outer header")]
    UnexpectedEof,
}

/// Open, decrypt and parse a KeePass database from a source and a password
pub(crate) fn parse_kdbx3(
    data: &[u8],
    db_key: &DatabaseKey,
    limits: &OpenLimits,
) -> Result<Database, DatabaseOpenError> {
    let (config, mut inner_decryptor, xml) = decrypt_kdbx3(data, db_key, limits)?;

    // Parse XML data blocks
    let mut db = crate::format::xml_db::parse_xml(&xml, &[], &mut *inner_decryptor, limits)
        .map_err(|e| e.into_open_error(|e| DatabaseFormatError::Kdbx3(Kdbx3OpenError::Xml(e))))?;

    db.config = config;

    Ok(db)
}

fn corrupt_payload(reason: &'static str) -> DatabaseOpenError {
    DatabaseOpenError::Format(DatabaseFormatError::Kdbx3(Kdbx3OpenError::CorruptPayload(reason)))
}

/// Decrypt the encrypted KDBX3 payload and check the key using the header's stream start bytes.
///
/// 1. All complete cipher blocks are decrypted without removing padding.
/// 2. The leading plaintext is compared with `stream_start`; a mismatch means the key is wrong
///    ([`DatabaseKeyError::IncorrectKey`]).
/// 3. Only once the key is proven right is the file's integrity examined: a ciphertext that is
///    too short to hold the stream start bytes is [`DatabaseOpenError::UnexpectedEof`], while one
///    that is not a whole number of blocks or has invalid padding is
///    [`Kdbx3OpenError::CorruptPayload`].
fn decrypt_payload(
    cipher: &mut dyn Cipher,
    payload_encrypted: &[u8],
    stream_start: &[u8],
) -> Result<Vec<u8>, DatabaseOpenError> {
    let block_size = cipher.block_size().max(1);

    // Only whole blocks can be decrypted. Any trailing partial block is a sign of a damaged file,
    // which is reported only after the key has been checked.
    let whole_blocks_len = payload_encrypted.len() - payload_encrypted.len() % block_size;
    let (whole_blocks, tail) = payload_encrypted.split_at(whole_blocks_len);

    let mut payload = cipher.decrypt_raw(whole_blocks)?;

    // Check if we decrypted correctly
    let payload_start = payload
        .get(..stream_start.len())
        .ok_or(DatabaseOpenError::UnexpectedEof)?;
    if payload_start != stream_start {
        return Err(DatabaseKeyError::IncorrectKey.into());
    }

    // The key is correct: anything wrong from here on is a damaged file.
    if !tail.is_empty() {
        return Err(corrupt_payload("length is not a whole number of cipher blocks"));
    }
    cipher
        .unpad(&mut payload)
        .map_err(|_| corrupt_payload("invalid padding"))?;

    Ok(payload)
}

/// Open and decrypt a KeePass KDBX3 database from a source and a password
#[allow(clippy::type_complexity)]
pub(crate) fn decrypt_kdbx3(
    data: &[u8],
    db_key: &DatabaseKey,
    limits: &OpenLimits,
) -> Result<(DatabaseConfig, Box<dyn Cipher>, Vec<u8>), DatabaseOpenError> {
    let version = DatabaseVersion::parse(data)?;
    let header = parse_outer_header(data)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx3(Kdbx3OpenError::OuterHeader(e))))?;

    // Nothing in a KDBX 3 file is checked before the key derivation: look at what it costs first.
    limits.kdf.check_for_open(&header.kdf_config)?;

    let inner_decryptor = header.inner_cipher.get_cipher(&header.protected_stream_key)?;

    let config = DatabaseConfig {
        version,
        outer_cipher_config: header.outer_cipher,
        compression_config: header.compression,
        inner_cipher_config: header.inner_cipher,
        kdf_config: header.kdf_config,
        public_custom_data: Default::default(),
    };

    let mut pos = header.body_start;

    // Turn enums into appropriate trait objects
    let compression = config.compression_config.get_compression();

    // Rest of file after header is payload
    let payload_encrypted = data.get(pos..).ok_or(DatabaseOpenError::UnexpectedEof)?;

    // derive master key from composite key, transform_seed, transform_rounds and master_seed
    let key_elements = db_key.get_key_elements()?;
    let key_elements: Vec<&[u8]> = key_elements.iter().map(|v| &v[..]).collect();
    let composite_key = calculate_sha256(&key_elements);

    // transform the key
    let transformed_key = config
        .kdf_config
        .get_kdf_seeded(&header.transform_seed)
        .transform_key(&composite_key)?;

    let master_key = calculate_sha256(&[header.master_seed.as_ref(), &transformed_key]);

    // Decrypt the payload and check the key. The key is checked against the stream start bytes
    // *before* the padding is removed: the first plaintext blocks of a CBC stream do not depend
    // on the end of the file, so a damaged or truncated file must not be mistaken for a wrong key
    // (and a wrong key must not be mistaken for a damaged file).
    let payload = decrypt_payload(
        &mut *config
            .outer_cipher_config
            .get_cipher(&master_key, header.outer_iv.as_ref())?,
        payload_encrypted,
        &header.stream_start,
    )?;

    let mut buf = Vec::new();

    pos = 32;
    let mut block_index = 0;
    loop {
        // Parse blocks in payload.
        //
        // Each block is a tuple of size (40 + block_size) with structure:
        //
        // (
        //   block_id: u32,                                 // a numeric block ID (starts at 0)
        //   block_hash: [u8, 32],                          // SHA256 of block_buffer_compressed
        //   block_size: u32,                               // block_size size in bytes
        //   block_buffer_compressed: [u8, block_size]      // Block data, possibly compressed
        // )

        // let block_id = LittleEndian::read_u32(&payload[pos..(pos + 4)]);
        let block_hash = get_range(&payload, pos + 4, 32).ok_or(DatabaseOpenError::UnexpectedEof)?;

        let block_size = get_range(&payload, pos + 36, 4).ok_or(DatabaseOpenError::UnexpectedEof)?;
        let block_size = LittleEndian::read_u32(block_size) as usize;

        // A block with size 0 means we have hit EOF
        if block_size == 0 {
            break;
        }

        let block_buffer_compressed =
            get_range(&payload, pos + 40, block_size).ok_or(DatabaseOpenError::UnexpectedEof)?;

        // Test block hash
        let block_hash_check = calculate_sha256(&[block_buffer_compressed]);
        if block_hash != block_hash_check.as_slice() {
            return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx3(
                Kdbx3OpenError::BlockHashMismatch(block_index),
            )));
        }

        // Decompress block_buffer_compressed
        buf.extend_from_slice(block_buffer_compressed);

        pos += 40 + block_size;
        block_index += 1;
    }

    let xml = compression.decompress(&buf, limits.max_decompressed_size)?;

    Ok((config, inner_decryptor, xml))
}

/// Errors related to opening a KDBX3 database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx3OpenError {
    /// Errors related to parsing the outer header of the KDBX3 database
    #[error(transparent)]
    OuterHeader(#[from] Kdbx3OuterHeaderError),

    /// A data block has a hash that does not match the expected hash, indicating possible corruption
    #[error("block hash mismatch at block index {0}")]
    BlockHashMismatch(usize),

    /// The encrypted payload is damaged although the key is correct, e.g. because the file was
    /// truncated or altered. The reason is a short description of what is wrong.
    #[error("the encrypted payload is damaged: {0}")]
    CorruptPayload(&'static str),

    /// Errors related to parsing the inner XML database of the KDBX3 file
    #[error(transparent)]
    Xml(#[from] crate::format::xml_db::ParseXmlError),
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::crypt::ciphers::Cipher;

    use cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};
    use hex_literal::hex;

    const PASSWORD: &str = "kdbx3 test password";
    const STREAM_START: [u8; 32] = [0x5A; 32];
    const MASTER_SEED: [u8; 32] = [1; 32];
    const TRANSFORM_SEED: [u8; 32] = [2; 32];
    const OUTER_IV: [u8; 16] = [3; 16];
    const ROUNDS: u64 = 3;

    fn key() -> DatabaseKey {
        DatabaseKey::new().with_password(PASSWORD)
    }

    fn master_key(db_key: &DatabaseKey) -> Vec<u8> {
        let elements = db_key.get_key_elements().unwrap();
        let elements: Vec<&[u8]> = elements.iter().map(|v| &v[..]).collect();
        let composite = calculate_sha256(&elements);
        let transformed = KdfConfig::Aes { rounds: ROUNDS }
            .get_kdf_seeded(&TRANSFORM_SEED)
            .transform_key(&composite)
            .unwrap();
        calculate_sha256(&[&MASTER_SEED[..], &transformed]).to_vec()
    }

    /// Build a KDBX3 file (no compression, no inner cipher) with the given outer cipher whose
    /// payload holds `content`
    fn build(outer: &OuterCipherConfig, content: &[u8]) -> Vec<u8> {
        build_with_stream_start_field(outer, content, &STREAM_START)
    }

    /// Like [`build`], but the stream start bytes field of the header holds `stream_start_field`
    /// (the payload still starts with the proper `STREAM_START`)
    fn build_with_stream_start_field(
        outer: &OuterCipherConfig,
        content: &[u8],
        stream_start_field: &[u8],
    ) -> Vec<u8> {
        let (cipher_id, iv): ([u8; 16], &[u8]) = match outer {
            OuterCipherConfig::AES256 => (hex!("31c1f2e6bf714350be5805216afc5aff"), &OUTER_IV),
            OuterCipherConfig::Twofish => (hex!("ad68f29f576f4bb9a36ad47af965346c"), &OUTER_IV),
            OuterCipherConfig::ChaCha20 => (hex!("d6038a2b8b6f4cb5a524339a31dbb59a"), &OUTER_IV[..12]),
        };

        let mut file = Vec::new();
        // KDBX signature and version 3.1
        file.extend_from_slice(&[
            0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x03, 0x00,
        ]);
        let mut field = |id: u8, data: &[u8]| {
            file.push(id);
            file.extend_from_slice(&(data.len() as u16).to_le_bytes());
            file.extend_from_slice(data);
        };
        field(2, &cipher_id);
        field(3, &0u32.to_le_bytes()); // no compression
        field(4, &MASTER_SEED);
        field(5, &TRANSFORM_SEED);
        field(6, &ROUNDS.to_le_bytes());
        field(7, iv);
        field(8, &[4; 32]);
        field(9, stream_start_field);
        field(10, &0u32.to_le_bytes()); // no inner cipher
        field(0, &[0x0d, 0x0a, 0x0d, 0x0a]);

        // plaintext payload: stream start bytes, one data block, the terminating block
        let mut plain = STREAM_START.to_vec();
        plain.extend_from_slice(&0u32.to_le_bytes());
        plain.extend_from_slice(&calculate_sha256(&[content]));
        plain.extend_from_slice(&(content.len() as u32).to_le_bytes());
        plain.extend_from_slice(content);
        plain.extend_from_slice(&1u32.to_le_bytes());
        plain.extend_from_slice(&[0; 32]);
        plain.extend_from_slice(&0u32.to_le_bytes());

        let master = master_key(&key());
        let encrypted = match outer {
            OuterCipherConfig::AES256 => cbc::Encryptor::<aes::Aes256>::new_from_slices(&master, iv)
                .unwrap()
                .encrypt_padded_vec::<Pkcs7>(&plain),
            OuterCipherConfig::Twofish => cbc::Encryptor::<twofish::Twofish>::new_from_slices(&master, iv)
                .unwrap()
                .encrypt_padded_vec::<Pkcs7>(&plain),
            OuterCipherConfig::ChaCha20 => {
                let mut c = crate::crypt::ciphers::ChaCha20Cipher::new_key_iv(&master, iv).unwrap();
                c.decrypt(&plain).unwrap() // stream cipher: decrypt == encrypt
            }
        };
        file.extend_from_slice(&encrypted);
        file
    }

    fn outer_ciphers() -> [OuterCipherConfig; 3] {
        [
            OuterCipherConfig::AES256,
            OuterCipherConfig::Twofish,
            OuterCipherConfig::ChaCha20,
        ]
    }

    fn is_key_error(e: &DatabaseOpenError) -> bool {
        matches!(e, DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey))
    }

    #[test]
    fn all_outer_ciphers_round_trip() {
        let content = b"<KeePassFile>some xml content of arbitrary length</KeePassFile>";
        for outer in outer_ciphers() {
            let file = build(&outer, content);
            let (config, _, xml) = decrypt_kdbx3(&file, &key(), &OpenLimits::default()).unwrap();
            assert_eq!(config.outer_cipher_config, outer);
            assert_eq!(xml, content, "{:?}", outer);
        }
    }

    #[test]
    fn all_outer_ciphers_report_wrong_key() {
        for outer in outer_ciphers() {
            let file = build(&outer, b"content");
            for i in 0..50 {
                let wrong = DatabaseKey::new().with_password(&format!("wrong {}", i));
                match decrypt_kdbx3(&file, &wrong, &OpenLimits::default()).map(|_| ()) {
                    Err(e) if is_key_error(&e) => {}
                    other => panic!(
                        "{:?} password {}: expected IncorrectKey, got {:?}",
                        outer, i, other
                    ),
                }
            }
        }
    }

    #[test]
    fn all_outer_ciphers_report_damage_with_correct_key() {
        for outer in outer_ciphers() {
            let file = build(
                &outer,
                b"some content to be damaged, long enough for a few blocks",
            );
            let n = file.len();
            let body = parse_outer_header(&file).unwrap().body_start;

            let mut damaged: Vec<(String, Vec<u8>)> = Vec::new();
            for cut in [1usize, 5, 16, 17, 40] {
                damaged.push((format!("truncated by {}", cut), file[..n - cut].to_vec()));
            }
            damaged.push(("truncated to half".into(), file[..body + (n - body) / 2].to_vec()));
            damaged.push(("truncated to stream start".into(), file[..body + 32].to_vec()));
            damaged.push(("truncated into stream start".into(), file[..body + 20].to_vec()));
            damaged.push(("empty payload".into(), file[..body].to_vec()));
            // The terminating block's hash is not checked by the format, so for the stream
            // cipher only flips in the length field or the data are detectable. In CBC a flip
            // garbles a whole block, so the last blocks are covered as well.
            let mut positions = vec![n - 1, body + 32 + 45];
            if outer != OuterCipherConfig::ChaCha20 {
                positions.extend([n - 16, n - 17, body + (n - body) / 2]);
            }
            for pos in positions {
                let mut f = file.clone();
                f[pos] ^= 0x40;
                damaged.push((format!("byte {} flipped", pos), f));
            }

            for (what, data) in damaged {
                match decrypt_kdbx3(&data, &key(), &OpenLimits::default()) {
                    Ok(_) => panic!("{:?} {}: damaged file opened", outer, what),
                    Err(e) if is_key_error(&e) => panic!("{:?} {}: reported as wrong key", outer, what),
                    Err(_) => {}
                }
            }
        }
    }

    /// Damaged padding with a proven key is a damaged file, not a wrong key
    #[test]
    fn cbc_padding_errors_are_not_key_errors() {
        for outer in [OuterCipherConfig::AES256, OuterCipherConfig::Twofish] {
            let mut file = build(&outer, b"content");
            // The plaintext is the 32 stream start bytes, a 4 + 32 + 4 byte block header, 7 bytes
            // of content and a 40 byte terminating block, followed by padding: 119 bytes, so 9
            // bytes of padding in the last block. Flipping the lowest bit of the last byte of the
            // second to last ciphertext block flips the lowest bit of the last padding byte
            // (CBC), which makes the padding invalid regardless of the cipher.
            let n = file.len();
            file[n - 17] ^= 0x01;
            let res = decrypt_kdbx3(&file, &key(), &OpenLimits::default()).map(|_| ());
            assert!(
                matches!(
                    res,
                    Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx3(
                        Kdbx3OpenError::CorruptPayload("invalid padding")
                    )))
                ),
                "{:?}: unexpected result {:?}",
                outer,
                res
            );
        }
    }

    #[test]
    fn stream_start_must_be_32_bytes() {
        for outer in outer_ciphers() {
            for bad in [&[][..], &[0x5A][..], &STREAM_START[..31], &[0x5A; 33][..]] {
                let file = build_with_stream_start_field(&outer, b"content", bad);
                let res = decrypt_kdbx3(&file, &key(), &OpenLimits::default()).map(|_| ());
                match res {
                    Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx3(
                        Kdbx3OpenError::OuterHeader(Kdbx3OuterHeaderError::InvalidFieldLength {
                            field_type: 9,
                            field_size,
                            expected_field_size: 32,
                        }),
                    ))) => assert_eq!(field_size, bad.len()),
                    other => panic!(
                        "{:?} stream start of {} bytes: unexpected result {:?}",
                        outer,
                        bad.len(),
                        other
                    ),
                }
                // also with a wrong key: the header is rejected before any key check
                let wrong = DatabaseKey::new().with_password("wrong");
                assert!(
                    matches!(
                        decrypt_kdbx3(&file, &wrong, &OpenLimits::default()).map(|_| ()),
                        Err(DatabaseOpenError::Format(_))
                    ),
                    "{:?} {}",
                    outer,
                    bad.len()
                );
            }
        }
    }

    /// The version header and outer header of a KDBX 3.1 file. Every field is valid, except those
    /// whose type is in `overrides`, which hold the given bytes instead.
    fn header_with(overrides: &[(u8, &[u8])]) -> Vec<u8> {
        let cipher_id = hex!("31c1f2e6bf714350be5805216afc5aff");
        let defaults: [(u8, Vec<u8>); 9] = [
            (2, cipher_id.to_vec()),
            (3, 1u32.to_le_bytes().to_vec()),
            (4, MASTER_SEED.to_vec()),
            (5, TRANSFORM_SEED.to_vec()),
            (6, ROUNDS.to_le_bytes().to_vec()),
            (7, OUTER_IV.to_vec()),
            (8, vec![4; 32]),
            (9, STREAM_START.to_vec()),
            (10, 2u32.to_le_bytes().to_vec()),
        ];

        let mut file = vec![
            0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x03, 0x00,
        ];
        for (id, data) in &defaults {
            let data = overrides
                .iter()
                .find(|(o, _)| o == id)
                .map_or(&data[..], |(_, d)| d);
            file.push(*id);
            file.extend_from_slice(&(data.len() as u16).to_le_bytes());
            file.extend_from_slice(data);
        }
        file.extend_from_slice(&[0, 4, 0, 0x0d, 0x0a, 0x0d, 0x0a]);
        file
    }

    #[test]
    fn header_with_valid_fields_parses() {
        let header = parse_outer_header(&header_with(&[])).unwrap();
        assert_eq!(header.outer_cipher, OuterCipherConfig::AES256);
        assert_eq!(header.compression, CompressionConfig::GZip);
        assert_eq!(header.kdf_config, KdfConfig::Aes { rounds: ROUNDS });
        assert_eq!(header.inner_cipher, InnerCipherConfig::Salsa20);
        assert_eq!(header.body_start, header_with(&[]).len());
    }

    /// `byteorder` panics when it reads a number from a slice that is too short
    #[test]
    fn fixed_width_fields_must_have_their_width() {
        // (field type, width): compression flags, transform rounds, inner random stream id
        for (field_type, width) in [(3u8, 4usize), (6, 8), (10, 4)] {
            for len in [0, 1, width - 1, width + 1, 2 * width] {
                let value = vec![0u8; len];
                let res = parse_outer_header(&header_with(&[(field_type, &value)]));
                match res {
                    Err(Kdbx3OuterHeaderError::InvalidFieldLength {
                        field_type: t,
                        field_size,
                        expected_field_size,
                    }) => {
                        assert_eq!((t, field_size, expected_field_size), (field_type, len, width));
                    }
                    other => panic!(
                        "field {} with {} bytes: unexpected result {:?}",
                        field_type, len, other
                    ),
                }
            }
        }
    }

    #[test]
    fn truncated_outer_headers_are_errors() {
        let header = header_with(&[]);
        // every prefix that lacks the end of the header
        for len in 0..header.len() {
            let res = parse_outer_header(&header[..len]);
            assert!(
                matches!(res, Err(Kdbx3OuterHeaderError::UnexpectedEof)),
                "prefix of {} bytes: unexpected result {:?}",
                len,
                res
            );
        }
    }

    #[test]
    fn field_longer_than_the_file_is_an_error() {
        let mut header = header_with(&[]);
        // the length of the first field (the cipher id) set to the largest value
        header[13..15].copy_from_slice(&0xffffu16.to_le_bytes());
        assert!(matches!(
            parse_outer_header(&header),
            Err(Kdbx3OuterHeaderError::UnexpectedEof)
        ));
    }

    /// A block that claims to be 4 GiB long in a payload of a few bytes
    #[test]
    fn huge_block_size_is_an_error_without_allocation() {
        for outer in outer_ciphers() {
            // The payload is encrypted, so keep only the header of a built file and encrypt a
            // payload whose first block has the largest possible size by hand.
            let mut file = build(&outer, b"content");
            let header_len = parse_outer_header(&file).unwrap().body_start;
            let mut plain = STREAM_START.to_vec();
            plain.extend_from_slice(&0u32.to_le_bytes());
            plain.extend_from_slice(&[0; 32]);
            plain.extend_from_slice(&u32::MAX.to_le_bytes());
            plain.extend_from_slice(b"short");

            let master = master_key(&key());
            let iv: &[u8] = match outer {
                OuterCipherConfig::ChaCha20 => &OUTER_IV[..12],
                _ => &OUTER_IV,
            };
            let encrypted = match outer {
                OuterCipherConfig::AES256 => cbc::Encryptor::<aes::Aes256>::new_from_slices(&master, iv)
                    .unwrap()
                    .encrypt_padded_vec::<Pkcs7>(&plain),
                OuterCipherConfig::Twofish => cbc::Encryptor::<twofish::Twofish>::new_from_slices(&master, iv)
                    .unwrap()
                    .encrypt_padded_vec::<Pkcs7>(&plain),
                OuterCipherConfig::ChaCha20 => {
                    let mut c = crate::crypt::ciphers::ChaCha20Cipher::new_key_iv(&master, iv).unwrap();
                    c.decrypt(&plain).unwrap()
                }
            };
            file.truncate(header_len);
            file.extend_from_slice(&encrypted);

            let res = decrypt_kdbx3(&file, &key(), &OpenLimits::default()).map(|_| ());
            assert!(
                matches!(res, Err(DatabaseOpenError::UnexpectedEof)),
                "{:?}: unexpected result {:?}",
                outer,
                res
            );
        }
    }
}
