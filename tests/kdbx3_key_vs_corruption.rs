//! A wrong key and a damaged file must be told apart when opening a KDBX 3 database.
#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used)]

use std::fs;

use keepass::error::{
    DatabaseFormatError, DatabaseKeyError, DatabaseOpenError, DatabaseVersionParseError, Kdbx3OpenError,
    Kdbx3OuterHeaderError,
};
use keepass::{Database, DatabaseKey};

const RESOURCES: &str = "tests/resources/";

/// Size of the KDBX 3 outer header (and thus the offset where the payload starts) for the
/// fixtures used here.
const BODY_START: usize = 222;

fn read(name: &str) -> Vec<u8> {
    fs::read(format!("{}{}", RESOURCES, name)).expect("fixture readable")
}

fn password_key(password: &str) -> DatabaseKey {
    DatabaseKey::new().with_password(password)
}

fn keyfile_key(name: &str) -> DatabaseKey {
    let mut file = fs::File::open(format!("{}{}", RESOURCES, name)).expect("key file readable");
    DatabaseKey::new()
        .with_keyfile(&mut file)
        .expect("key file parses")
}

fn assert_incorrect_key(res: Result<Database, DatabaseOpenError>, what: &str) {
    match res {
        Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey)) => {}
        Err(e) => panic!("{}: expected IncorrectKey, got error {:?}", what, e),
        Ok(_) => panic!("{}: expected IncorrectKey, but the database opened", what),
    }
}

/// The ways a damaged KDBX 3 file (with the correct key) is reported
#[derive(Debug, Clone, Copy, PartialEq)]
enum Damage {
    /// too short to hold the version header
    VersionHeaderEof,
    /// too short to hold the outer header
    OuterHeaderEof,
    /// the payload is too short to hold the stream start bytes
    PayloadEof,
    /// the payload is not a whole number of cipher blocks
    NotWholeBlocks,
    /// the key is proven right, but the padding is invalid
    InvalidPadding,
}

fn classify<T>(res: &Result<T, DatabaseOpenError>) -> Option<Damage> {
    match res {
        Err(DatabaseOpenError::VersionParse(DatabaseVersionParseError::UnexpectedEof)) => {
            Some(Damage::VersionHeaderEof)
        }
        Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx3(Kdbx3OpenError::OuterHeader(
            Kdbx3OuterHeaderError::UnexpectedEof,
        )))) => Some(Damage::OuterHeaderEof),
        Err(DatabaseOpenError::UnexpectedEof) => Some(Damage::PayloadEof),
        Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx3(Kdbx3OpenError::CorruptPayload(
            "length is not a whole number of cipher blocks",
        )))) => Some(Damage::NotWholeBlocks),
        Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx3(Kdbx3OpenError::CorruptPayload(
            "invalid padding",
        )))) => Some(Damage::InvalidPadding),
        _ => None,
    }
}

/// The file is damaged in a way that is known exactly
fn assert_damage(res: Result<Database, DatabaseOpenError>, expected: Damage, what: &str) {
    let res = res.map(|_| ());
    assert_eq!(classify(&res), Some(expected), "{}: got {:?}", what, res);
}

/// The file is damaged in a way that depends on the cipher output (e.g. a flipped bit in the
/// middle of the payload garbles a block and fails somewhere in the inner format): any error
/// except a key error (and a panic) is acceptable.
fn assert_not_a_key_error(res: Result<Database, DatabaseOpenError>, what: &str) {
    match res {
        Err(DatabaseOpenError::Key(e)) => panic!("{}: damaged file reported as a key error: {:?}", what, e),
        Err(_) => {}
        Ok(_) => panic!("{}: damaged file opened successfully", what),
    }
}

/// What opening a file truncated to `len` bytes must report, for a fixture whose payload starts
/// at `BODY_START` and which holds the correct key
fn expected_truncation(len: usize) -> Damage {
    // the version header is 12 bytes
    if len < 12 {
        return Damage::VersionHeaderEof;
    }
    if len < BODY_START {
        return Damage::OuterHeaderEof;
    }
    let payload = len - BODY_START;
    // the 32 stream start bytes are checked before anything else
    if payload < 32 {
        Damage::PayloadEof
    } else if !payload.is_multiple_of(16) {
        Damage::NotWholeBlocks
    } else {
        // the last block is cut off: what is now the last block is data, not padding
        Damage::InvalidPadding
    }
}

type NamedKey = (&'static str, fn() -> DatabaseKey);
type FixtureAndKey = (&'static str, DatabaseKey);

#[test]
fn intact_fixtures_still_open() {
    Database::parse(&read("test_db_with_password.kdbx"), password_key("demopass")).unwrap();
    Database::parse(&read("test_db_with_keyfile.kdbx"), keyfile_key("test_key.key")).unwrap();
    Database::parse(
        &read("test_db_with_keyfile_xml.kdbx"),
        keyfile_key("test_key_xml.key"),
    )
    .unwrap();
    Database::parse(
        &read("test_db_kdbx3_with_attachments.kdbx"),
        password_key("demopass"),
    )
    .unwrap();
    Database::parse(
        &read("test_db_kdbx3_with_chacha20_protected_fields.kdbx"),
        password_key("password"),
    )
    .unwrap();
}

#[test]
fn wrong_password_on_every_kdbx3_fixture_is_incorrect_key() {
    // (fixture, a key that is wrong for it)
    let cases: Vec<FixtureAndKey> = vec![
        ("test_db_with_password.kdbx", password_key("not-the-password")),
        (
            "test_db_kdbx3_with_attachments.kdbx",
            password_key("not-the-password"),
        ),
        (
            "test_db_kdbx3_with_chacha20_protected_fields.kdbx",
            password_key("not-the-password"),
        ),
        (
            "test_db_kdb3_with_file_larger_1mb.kdbx",
            password_key("not-the-password"),
        ),
        // key file fixtures: wrong password, wrong key file, right key file plus a password
        ("test_db_with_keyfile.kdbx", password_key("not-the-password")),
        ("test_db_with_keyfile.kdbx", keyfile_key("test_key_xml.key")),
        (
            "test_db_with_keyfile.kdbx",
            keyfile_key("test_key.key").with_password("extra"),
        ),
        ("test_db_with_keyfile_xml.kdbx", password_key("not-the-password")),
        ("test_db_with_keyfile_xml.kdbx", keyfile_key("test_key.key")),
    ];

    for (fixture, key) in cases {
        assert_incorrect_key(Database::parse(&read(fixture), key), fixture);
    }
}

#[test]
fn many_wrong_passwords_are_always_incorrect_key() {
    // 100 KDF rounds only, so this stays fast
    let data = read("test_db_with_keyfile.kdbx");
    for i in 0..400 {
        let pw = format!("wrong-password-{}", i);
        assert_incorrect_key(Database::parse(&data, password_key(&pw)), &pw);
    }
}

#[test]
fn wrong_password_get_xml_is_incorrect_key() {
    let data = read("test_db_with_keyfile.kdbx");
    let res = Database::get_xml(&mut &data[..], password_key("not-the-password"));
    assert!(
        matches!(res, Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey))),
        "{:?}",
        res
    );
}

#[test]
fn truncated_file_with_correct_key_is_corruption() {
    let fixtures: Vec<NamedKey> = vec![
        ("test_db_with_keyfile.kdbx", || keyfile_key("test_key.key")),
        ("test_db_with_keyfile_xml.kdbx", || {
            keyfile_key("test_key_xml.key")
        }),
    ];

    for (fixture, key) in fixtures {
        let data = read(fixture);
        let n = data.len();

        let mut lengths = vec![n - 1, n - 16, n - 17, n - 100, n / 2];
        // just past the header, around the stream start bytes and a few block boundaries
        for extra in [0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 64, 300] {
            lengths.push(BODY_START + extra);
        }
        // and inside the header
        lengths.extend([0, 5, 12, 50, BODY_START - 1]);

        for len in lengths {
            let what = format!("{} truncated to {} of {} bytes", fixture, len, n);
            let expected = expected_truncation(len);
            assert_damage(Database::parse(&data[..len], key()), expected, &what);

            let res = Database::get_xml(&mut &data[..len], key()).map(|_| ());
            assert_eq!(classify(&res), Some(expected), "get_xml: {} -> {:?}", what, res);
        }
    }
}

#[test]
fn flipped_byte_with_correct_key_is_corruption() {
    let data = read("test_db_with_keyfile.kdbx");
    let n = data.len();

    // Inside the last block (which garbles all of it, including the padding) and the last byte
    // of the block before it (which flips the same bit of the last padding byte): the padding is
    // invalid.
    let mut padding_positions: Vec<usize> = (n - 16..n).collect();
    padding_positions.push(n - 17);
    // Elsewhere in the payload the damage surfaces later, in the inner format. The first 32
    // plaintext bytes are the stream start check, flipping them is a key error (verified
    // separately below).
    let other_positions = [BODY_START + (n - BODY_START) / 2, BODY_START + 40];

    for mask in [0x01u8, 0x80, 0xFF] {
        for &pos in &padding_positions {
            let mut damaged = data.clone();
            damaged[pos] ^= mask;
            let what = format!("byte {} of {} xor {:#x}", pos, n, mask);
            assert_damage(
                Database::parse(&damaged, keyfile_key("test_key.key")),
                Damage::InvalidPadding,
                &what,
            );
        }
        for pos in other_positions {
            let mut damaged = data.clone();
            damaged[pos] ^= mask;
            let what = format!("byte {} of {} xor {:#x}", pos, n, mask);
            assert_not_a_key_error(Database::parse(&damaged, keyfile_key("test_key.key")), &what);
        }
    }
}

#[test]
fn flipped_byte_in_stream_start_block_is_incorrect_key() {
    // The check bytes themselves are what proves the key, so damage there is indistinguishable
    // from a wrong key and must be reported as one.
    let mut damaged = read("test_db_with_keyfile.kdbx");
    damaged[BODY_START] ^= 0x01;
    assert_incorrect_key(
        Database::parse(&damaged, keyfile_key("test_key.key")),
        "flipped first ciphertext byte",
    );
}

#[test]
fn unaligned_trailing_bytes_with_correct_key_are_corruption() {
    let mut data = read("test_db_with_keyfile.kdbx");
    data.extend_from_slice(&[0xAB; 5]);
    assert_damage(
        Database::parse(&data, keyfile_key("test_key.key")),
        Damage::NotWholeBlocks,
        "5 trailing bytes",
    );
}

#[test]
fn wrong_key_and_damaged_tail_is_still_incorrect_key() {
    // A wrong key is reported even when the end of the file is damaged: the check does not look at it
    let mut data = read("test_db_with_keyfile.kdbx");
    let n = data.len();
    data[n - 1] ^= 0xFF;
    assert_incorrect_key(
        Database::parse(&data, password_key("nope")),
        "wrong key, damaged tail",
    );
    data.truncate(n - 3);
    assert_incorrect_key(
        Database::parse(&data, password_key("nope")),
        "wrong key, truncated",
    );
}
