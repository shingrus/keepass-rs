//! Limits on what a file can ask for: key derivation cost, decompressed size and nesting of groups
//!
//! The files here are made from the fixtures by rewriting the header (the KDBX 4 header hash is
//! recomputed, so that the file gets as far as the key derivation), and the key derivations that
//! they ask for are far too expensive to run. A test that opens one of them passes because the
//! library refuses it *before* it derives anything: every such opening is timed.
//!
//! The ones that are run (a key derivation that is only above the limits, but cheap) are opened
//! with limits that let them through.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::convert::{TryFrom, TryInto};
use std::time::{Duration, Instant};

use keepass::{
    config::{CompressionConfig, KdfConfig},
    db::{Database, DatabaseOpenError, DatabaseSaveError},
    error::DatabaseKeyError,
    limits::{KdfLimit, KdfLimits, OpenLimits},
    DatabaseKey,
};
use sha2::{Digest, Sha256};

const RESOURCES: &str = "tests/resources/";

/// How long an opening that is refused may take. It has to read a few KiB and compare numbers.
const REFUSED_WITHIN: Duration = Duration::from_secs(2);

const KDBX4_AES: &str = "test_db_few_rounds.kdbx"; // 10 rounds
const KDBX4_ARGON2: &str = "test_db_kdbx4_with_password_argon2.kdbx"; // 1 MiB, 1 iteration, 2 lanes
const KDBX4_ARGON2ID: &str = "test_db_kdbx4_with_password_argon2id.kdbx";
const KDBX3: &str = "test_db_with_password.kdbx"; // 6000 rounds
const KDB: &str = "test_db_kdb_with_password.kdb"; // 6000 rounds

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}{}", RESOURCES, name)).unwrap()
}

fn right_key(name: &str) -> DatabaseKey {
    DatabaseKey::new().with_password(if name == KDB { "foobar" } else { "demopass" })
}

fn wrong_key() -> DatabaseKey {
    DatabaseKey::new().with_password("not the password")
}

// ---------------------------------------------------------------------------------------------
// Making the files
// ---------------------------------------------------------------------------------------------

type VariantDictionary = Vec<(u8, Vec<u8>, Vec<u8>)>;

/// The entries of a variant dictionary: `(type, key, value)`
fn read_variant_dictionary(vd: &[u8]) -> VariantDictionary {
    let mut out = Vec::new();
    let mut pos = 2; // the version
    while vd[pos] != 0 {
        let value_type = vd[pos];
        let key_len = u32::from_le_bytes(vd[pos + 1..pos + 5].try_into().unwrap()) as usize;
        let key = vd[pos + 5..pos + 5 + key_len].to_vec();
        let pos2 = pos + 5 + key_len;
        let value_len = u32::from_le_bytes(vd[pos2..pos2 + 4].try_into().unwrap()) as usize;
        let value = vd[pos2 + 4..pos2 + 4 + value_len].to_vec();
        out.push((value_type, key, value));
        pos = pos2 + 4 + value_len;
    }
    out
}

fn write_variant_dictionary(entries: &VariantDictionary) -> Vec<u8> {
    let mut out = vec![0, 1]; // version 1.0
    for (value_type, key, value) in entries {
        out.push(*value_type);
        out.extend_from_slice(&(key.len() as u32).to_le_bytes());
        out.extend_from_slice(key);
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
    }
    out.push(0);
    out
}

/// A KDBX 4 file with the KDF parameters changed, and the hash of the header made right
fn kdbx4_with_kdf(name: &str, changes: &[(&str, u64)]) -> Vec<u8> {
    let data = read(name);
    let mut header = data[..12].to_vec();
    let mut pos = 12;
    loop {
        let field_type = data[pos];
        let len = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        let value = &data[pos + 5..pos + 5 + len];
        pos += 5 + len;

        let value = if field_type == 11 {
            let mut entries = read_variant_dictionary(value);
            for (key, new) in changes {
                let entry = entries
                    .iter_mut()
                    .find(|(_, k, _)| k == key.as_bytes())
                    .unwrap_or_else(|| panic!("{} has no parameter {}", name, key));
                entry.2 = match entry.2.len() {
                    8 => new.to_le_bytes().to_vec(),
                    4 => u32::try_from(*new).unwrap().to_le_bytes().to_vec(),
                    n => panic!("parameter {} has {} bytes", key, n),
                };
            }
            write_variant_dictionary(&entries)
        } else {
            value.to_vec()
        };

        header.push(field_type);
        header.extend_from_slice(&(value.len() as u32).to_le_bytes());
        header.extend_from_slice(&value);
        if field_type == 0 {
            break;
        }
    }

    // the hash of the header, then what follows it (its HMAC is stale, and not looked at before
    // the key derivation)
    let hash = Sha256::digest(&header);
    header.extend_from_slice(&hash);
    header.extend_from_slice(&data[pos + 32..]);
    header
}

/// A KDBX 3 file with other transform rounds
fn kdbx3_with_rounds(name: &str, rounds: u64) -> Vec<u8> {
    let mut data = read(name);
    let mut pos = 12;
    loop {
        let field_type = data[pos];
        let len = u16::from_le_bytes(data[pos + 1..pos + 3].try_into().unwrap()) as usize;
        if field_type == 6 {
            assert_eq!(len, 8);
            data[pos + 3..pos + 11].copy_from_slice(&rounds.to_le_bytes());
            return data;
        }
        assert_ne!(field_type, 0, "no transform rounds");
        pos += 3 + len;
    }
}

/// A KDB file with other transform rounds
fn kdb_with_rounds(name: &str, rounds: u32) -> Vec<u8> {
    let mut data = read(name);
    data[120..124].copy_from_slice(&rounds.to_le_bytes());
    data
}

// ---------------------------------------------------------------------------------------------
// Opening
// ---------------------------------------------------------------------------------------------

/// Open `data` with the library's defaults, in all ways that there are, with the right key and
/// the wrong one, and require each to be refused for `matches` (with the config that is in the
/// file) in no time.
fn assert_refused(
    what: &str,
    data: &[u8],
    name: &str,
    expected: &KdfConfig,
    matches: impl Fn(&KdfLimit) -> bool,
) {
    let check = |way: &str, res: Result<(), DatabaseOpenError>, started: Instant| {
        assert!(
            started.elapsed() < REFUSED_WITHIN,
            "{} ({}): took {:?}",
            what,
            way,
            started.elapsed()
        );
        match res {
            Err(DatabaseOpenError::KdfTooExpensive { config, limit }) => {
                assert_eq!(&config, expected, "{} ({})", what, way);
                assert!(matches(&limit), "{} ({}): {:?}", what, way, limit);
            }
            other => panic!("{} ({}): {:?}", what, way, other),
        }
    };

    for key in [right_key(name), wrong_key()] {
        let started = Instant::now();
        check("parse", Database::parse(data, key.clone()).map(|_| ()), started);

        let started = Instant::now();
        check(
            "open",
            Database::open(&mut &data[..], key.clone()).map(|_| ()),
            started,
        );

        // a KDB file has no XML
        if name != KDB {
            let started = Instant::now();
            check(
                "get_xml",
                Database::get_xml(&mut &data[..], key.clone()).map(|_| ()),
                started,
            );
        }

        let started = Instant::now();
        let limits = OpenLimits::default();
        check(
            "parse_with_limits",
            Database::parse_with_limits(data, key.clone(), &limits).map(|_| ()),
            started,
        );

        let started = Instant::now();
        check(
            "open_with_limits",
            Database::open_with_limits(&mut &data[..], key.clone(), &limits).map(|_| ()),
            started,
        );

        if name != KDB {
            let started = Instant::now();
            check(
                "get_xml_with_limits",
                Database::get_xml_with_limits(&mut &data[..], key, &limits).map(|_| ()),
                started,
            );
        }
    }

    // the parameters can be read without a key and without deriving anything
    let started = Instant::now();
    assert_eq!(&Database::get_kdf_config(data).unwrap(), expected, "{}", what);
    assert!(started.elapsed() < REFUSED_WITHIN);
}

fn argon2(iterations: u64, memory: u64, parallelism: u32) -> KdfConfig {
    // the fixture is Argon2d, version 1.3
    match Database::get_kdf_config(&read(KDBX4_ARGON2)).unwrap() {
        KdfConfig::Argon2 { version, .. } => KdfConfig::Argon2 {
            iterations,
            memory,
            parallelism,
            version,
        },
        other => panic!("{:?}", other),
    }
}

fn argon2id(iterations: u64, memory: u64, parallelism: u32) -> KdfConfig {
    match Database::get_kdf_config(&read(KDBX4_ARGON2ID)).unwrap() {
        KdfConfig::Argon2id { version, .. } => KdfConfig::Argon2id {
            iterations,
            memory,
            parallelism,
            version,
        },
        other => panic!("{:?}", other),
    }
}

const MIB: u64 = 1024 * 1024;

#[test]
fn the_fixtures_are_what_the_other_tests_assume() {
    assert_eq!(
        Database::get_kdf_config(&read(KDBX4_ARGON2)).unwrap(),
        argon2(1, MIB, 2)
    );
    assert_eq!(
        Database::get_kdf_config(&read(KDBX4_ARGON2ID)).unwrap(),
        argon2id(1, MIB, 2)
    );
    assert_eq!(
        Database::get_kdf_config(&read(KDBX4_AES)).unwrap(),
        KdfConfig::Aes { rounds: 10 }
    );
    assert_eq!(
        Database::get_kdf_config(&read(KDBX3)).unwrap(),
        KdfConfig::Aes { rounds: 6000 }
    );
    assert_eq!(
        Database::get_kdf_config(&read(KDB)).unwrap(),
        KdfConfig::Aes { rounds: 6000 }
    );
}

#[test]
fn kdbx4_argon2_asking_for_too_much_is_refused_before_it_is_run() {
    // memory: 2 GiB, 1 TiB
    for memory in [2 * 1024 * MIB, 1024 * 1024 * MIB] {
        let data = kdbx4_with_kdf(KDBX4_ARGON2, &[("M", memory)]);
        assert_refused(
            "memory",
            &data,
            KDBX4_ARGON2,
            &argon2(1, memory, 2),
            |l| matches!(l, KdfLimit::Argon2Memory { max } if *max == 1024 * MIB),
        );
    }

    // lanes: one over the limit, many
    for lanes in [65, 1_000_000, u32::MAX] {
        let data = kdbx4_with_kdf(KDBX4_ARGON2, &[("P", u64::from(lanes))]);
        assert_refused("lanes", &data, KDBX4_ARGON2, &argon2(1, MIB, lanes), |l| {
            matches!(l, KdfLimit::Argon2Parallelism { max: 64 })
        });
    }

    // iterations: a lot of passes over a little memory
    for iterations in [1u64 << 20, 1 << 31, u64::from(u32::MAX)] {
        let data = kdbx4_with_kdf(KDBX4_ARGON2, &[("I", iterations)]);
        assert_refused(
            "iterations",
            &data,
            KDBX4_ARGON2,
            &argon2(iterations, MIB, 2),
            |l| matches!(l, KdfLimit::Argon2Work { max } if *max == 64 * 1024 * 1024),
        );
    }

    // not more memory than the limit, not more iterations than the limit, but too much work
    let data = kdbx4_with_kdf(KDBX4_ARGON2, &[("M", 512 * MIB), ("I", 1000)]);
    assert_refused("work", &data, KDBX4_ARGON2, &argon2(1000, 512 * MIB, 2), |l| {
        matches!(l, KdfLimit::Argon2Work { .. })
    });

    // the same for Argon2id
    let data = kdbx4_with_kdf(KDBX4_ARGON2ID, &[("M", 1 << 40), ("I", 1 << 40), ("P", 1 << 31)]);
    assert_refused(
        "argon2id",
        &data,
        KDBX4_ARGON2ID,
        &argon2id(1 << 40, 1 << 40, 1 << 31),
        |l| matches!(l, KdfLimit::Argon2Memory { .. }),
    );
}

#[test]
fn kdbx4_aes_asking_for_too_much_is_refused_before_it_is_run() {
    for rounds in [500_000_001, 1 << 40, u64::MAX] {
        let data = kdbx4_with_kdf(KDBX4_AES, &[("R", rounds)]);
        assert_refused("rounds", &data, KDBX4_AES, &KdfConfig::Aes { rounds }, |l| {
            matches!(l, KdfLimit::AesRounds { max: 500_000_000 })
        });
    }
}

#[test]
fn kdbx3_asking_for_too_much_is_refused_before_it_is_run() {
    for rounds in [500_000_001, 1 << 40, u64::MAX] {
        let data = kdbx3_with_rounds(KDBX3, rounds);
        assert_refused("rounds", &data, KDBX3, &KdfConfig::Aes { rounds }, |l| {
            matches!(l, KdfLimit::AesRounds { max: 500_000_000 })
        });
    }
}

#[test]
fn kdb_asking_for_too_much_is_refused_before_it_is_run() {
    for rounds in [500_000_001, u32::MAX] {
        let data = kdb_with_rounds(KDB, rounds);
        assert_refused(
            "rounds",
            &data,
            KDB,
            &KdfConfig::Aes {
                rounds: u64::from(rounds),
            },
            |l| matches!(l, KdfLimit::AesRounds { max: 500_000_000 }),
        );
    }
}

/// Values that Argon2 cannot be given are refused whatever the limits are: they would be cut to
/// 32 bits and the key would be derived with something else
#[test]
fn argon2_values_that_do_not_fit_are_refused_even_when_unlimited() {
    let unlimited = OpenLimits::unlimited();

    for (what, changes, expected) in [
        ("iterations", [("I", 1u64 << 32)], argon2(1 << 32, MIB, 2)),
        ("memory", [("M", 1u64 << 42)], argon2(1, 1 << 42, 2)),
    ] {
        let data = kdbx4_with_kdf(KDBX4_ARGON2, &changes);
        for key in [right_key(KDBX4_ARGON2), wrong_key()] {
            let started = Instant::now();
            let res = Database::parse_with_limits(&data, key, &unlimited);
            assert!(started.elapsed() < REFUSED_WITHIN, "{}", what);
            match res {
                Err(DatabaseOpenError::KdfTooExpensive { config, limit }) => {
                    assert_eq!(config, expected, "{}", what);
                    assert!(
                        matches!(
                            (what, &limit),
                            ("iterations", KdfLimit::Argon2UnsupportedIterations { .. })
                                | ("memory", KdfLimit::Argon2UnsupportedMemory { .. })
                        ),
                        "{}: {:?}",
                        what,
                        limit
                    );
                }
                other => panic!("{}: {:?}", what, other.map(|_| ())),
            }
        }
    }
}

/// What is over the limits, but cheap, is opened (it is a wrong key: the parameters are not
/// the ones that the file was made with) when the limits are raised, and by those only
#[test]
fn files_over_the_limits_are_derived_when_the_limits_allow() {
    let is_wrong_key = |res: Result<Database, DatabaseOpenError>| {
        matches!(res, Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey)))
    };

    // 100 lanes of 1 MiB: more lanes than the limit, and more than there are cores
    let data = kdbx4_with_kdf(KDBX4_ARGON2, &[("P", 100)]);
    assert!(matches!(
        Database::parse(&data, right_key(KDBX4_ARGON2)),
        Err(DatabaseOpenError::KdfTooExpensive {
            limit: KdfLimit::Argon2Parallelism { max: 64 },
            ..
        })
    ));
    let raised = OpenLimits::default().with_kdf(KdfLimits::default().with_max_argon2_parallelism(100));
    assert!(is_wrong_key(Database::parse_with_limits(
        &data,
        right_key(KDBX4_ARGON2),
        &raised
    )));
    assert!(is_wrong_key(Database::parse_with_limits(
        &data,
        right_key(KDBX4_ARGON2),
        &OpenLimits::unlimited()
    )));
    // and still not by a limit that is lower than that
    let lower = OpenLimits::default().with_kdf(KdfLimits::default().with_max_argon2_parallelism(99));
    assert!(matches!(
        Database::parse_with_limits(&data, right_key(KDBX4_ARGON2), &lower),
        Err(DatabaseOpenError::KdfTooExpensive { .. })
    ));

    // exactly the limit is not over it
    let data = kdbx4_with_kdf(KDBX4_ARGON2, &[("P", 64)]);
    assert!(is_wrong_key(Database::parse(&data, right_key(KDBX4_ARGON2))));

    // fewer rounds than the file was made with: also not the key, and no refusal
    for (name, data) in [
        (KDBX4_AES, kdbx4_with_kdf(KDBX4_AES, &[("R", 1)])),
        (KDBX3, kdbx3_with_rounds(KDBX3, 1)),
        (KDB, kdb_with_rounds(KDB, 1)),
    ] {
        assert!(is_wrong_key(Database::parse(&data, right_key(name))), "{}", name);
    }

    // a limit tighter than the file refuses a file that opens by default, in each format
    let tight = OpenLimits::default().with_kdf(KdfLimits::default().with_max_aes_rounds(5));
    for name in [KDBX4_AES, KDBX3, KDB] {
        let data = read(name);
        assert!(Database::parse(&data, right_key(name)).is_ok(), "{}", name);
        assert!(
            matches!(
                Database::parse_with_limits(&data, right_key(name), &tight),
                Err(DatabaseOpenError::KdfTooExpensive {
                    limit: KdfLimit::AesRounds { max: 5 },
                    ..
                })
            ),
            "{}",
            name
        );
    }
    let tight = OpenLimits::default().with_kdf(KdfLimits::default().with_max_argon2_memory(MIB - 1));
    assert!(matches!(
        Database::parse_with_limits(&read(KDBX4_ARGON2), right_key(KDBX4_ARGON2), &tight),
        Err(DatabaseOpenError::KdfTooExpensive {
            limit: KdfLimit::Argon2Memory { .. },
            ..
        })
    ));
    // the fixtures are inside the limits to the byte
    let exact = OpenLimits::default().with_kdf(
        KdfLimits::default()
            .with_max_argon2_memory(MIB)
            .with_max_argon2_parallelism(2)
            .with_max_argon2_work(1024),
    );
    assert!(Database::parse_with_limits(&read(KDBX4_ARGON2), right_key(KDBX4_ARGON2), &exact).is_ok());
}

// ---------------------------------------------------------------------------------------------
// Reading the parameters
// ---------------------------------------------------------------------------------------------

#[test]
fn kdf_config_of_a_crafted_file_is_what_the_file_says() {
    assert_eq!(
        Database::get_kdf_config(&kdbx4_with_kdf(KDBX4_AES, &[("R", 12345)])).unwrap(),
        KdfConfig::Aes { rounds: 12345 }
    );
    assert_eq!(
        Database::get_kdf_config(&kdbx3_with_rounds(KDBX3, 777)).unwrap(),
        KdfConfig::Aes { rounds: 777 }
    );
    assert_eq!(
        Database::get_kdf_config(&kdb_with_rounds(KDB, 888)).unwrap(),
        KdfConfig::Aes { rounds: 888 }
    );
}

/// No part of a header, and no amount of damage to it, makes `get_kdf_config` panic
#[test]
fn kdf_config_of_damaged_files_is_not_a_panic() {
    let mut state = 0x6b64_6600_u64;
    let mut next = move |n: usize| -> usize {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16) as usize % n
    };

    for name in [KDBX4_AES, KDBX4_ARGON2, KDBX4_ARGON2ID, KDBX3, KDB] {
        let data = read(name);
        assert!(Database::get_kdf_config(&data).is_ok());

        // every prefix of the beginning, which is an error but for the ones that have all there is
        for len in 0..data.len().min(400) {
            let _ = Database::get_kdf_config(&data[..len]);
        }

        for _ in 0..3000 {
            let mut mutated = data[..data.len().min(500)].to_vec();
            for _ in 0..1 + next(3) {
                let at = next(mutated.len());
                match next(3) {
                    0 => mutated[at] ^= 1 << next(8),
                    1 => mutated[at] = [0, 0xff, 1, 0x7f][next(4)],
                    _ => mutated.truncate(at),
                }
                if mutated.is_empty() {
                    break;
                }
            }
            let _ = Database::get_kdf_config(&mutated);
        }
    }

    // not a database
    for data in [
        &b""[..],
        b"\x03\xd9\xa2\x9a",
        b"not a database at all",
        &[0u8; 100],
    ] {
        assert!(Database::get_kdf_config(data).is_err());
    }
}

// ---------------------------------------------------------------------------------------------
// Saving
// ---------------------------------------------------------------------------------------------

fn fixture_db(name: &str) -> Database {
    Database::open(&mut &read(name)[..], right_key(name)).unwrap()
}

/// What opening refuses is not refused when saving; and it is what the application opens again
#[test]
fn saving_is_not_blocked_by_the_limits_for_opening() {
    let mut db = fixture_db(KDBX4_ARGON2);
    db.upgrade().unwrap();
    let entries = db.num_entries();
    // above the default limit of 64 lanes, and cheap
    match &mut db.config.kdf_config {
        KdfConfig::Argon2 { parallelism, .. } => *parallelism = 100,
        other => panic!("{:?}", other),
    }

    let mut saved = Vec::new();
    db.save(&mut saved, right_key(KDBX4_ARGON2)).unwrap();

    // the default limits refuse to open it, with the parameters that it was saved with
    match Database::parse(&saved, right_key(KDBX4_ARGON2)) {
        Err(DatabaseOpenError::KdfTooExpensive { config, limit }) => {
            assert!(matches!(config, KdfConfig::Argon2 { parallelism: 100, .. }));
            assert!(matches!(limit, KdfLimit::Argon2Parallelism { max: 64 }));
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    // the application can find out before it saves
    assert!(KdfLimits::default().check(&db.config.kdf_config).is_err());

    // and the limits of the application open it
    let reopened = Database::parse_with_limits(
        &saved,
        right_key(KDBX4_ARGON2),
        &OpenLimits::default().with_kdf(KdfLimits::default().with_max_argon2_parallelism(100)),
    )
    .unwrap();
    assert_eq!(reopened.num_entries(), entries);
    assert_eq!(reopened.config.kdf_config, db.config.kdf_config);
}

/// Argon2 cannot run with these; they are refused, and nothing is written
#[test]
fn saving_refuses_key_derivations_that_cannot_run() {
    for change in [
        |c: &mut KdfConfig| {
            if let KdfConfig::Argon2 { iterations, .. } = c {
                *iterations = 1 << 32
            }
        },
        |c: &mut KdfConfig| {
            if let KdfConfig::Argon2 { memory, .. } = c {
                *memory = 1 << 42
            }
        },
    ] {
        let mut db = fixture_db(KDBX4_ARGON2);
        db.upgrade().unwrap();
        change(&mut db.config.kdf_config);
        let mut saved = Vec::new();
        let started = Instant::now();
        let res = db.save(&mut saved, right_key(KDBX4_ARGON2));
        assert!(started.elapsed() < REFUSED_WITHIN);
        assert!(
            matches!(res, Err(DatabaseSaveError::UnsupportedKdfConfig { .. })),
            "{:?}",
            res
        );
        assert!(saved.is_empty());
    }
}

// ---------------------------------------------------------------------------------------------
// The end of the block stream
// ---------------------------------------------------------------------------------------------

fn small_saved_database() -> (Vec<u8>, DatabaseKey) {
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 10 };
    db.config.compression_config = CompressionConfig::GZip;
    for i in 0..3 {
        let mut root = db.root_mut();
        let mut group = root.add_group();
        group.name = format!("group {}", i);
        let mut entry = group.add_entry();
        entry.set_unprotected("Title", format!("entry {}", i));
        entry.set_protected("Password", format!("password {}", i));
    }
    let key = DatabaseKey::new().with_password("x");
    let mut out = Vec::new();
    db.save(&mut out, key.clone()).unwrap();
    (out, key)
}

#[test]
fn a_kdbx4_file_must_end_with_the_empty_block() {
    let (saved, key) = small_saved_database();

    // our writer writes it: the HMAC of the block and its size, zero
    assert_eq!(&saved[saved.len() - 4..], &[0, 0, 0, 0]);
    assert!(Database::parse(&saved, key.clone()).is_ok());

    // without it
    let without = &saved[..saved.len() - 36];
    assert!(Database::parse(without, key.clone()).is_err());

    // every proper prefix is an error, and not a panic
    for len in 0..saved.len() {
        let res = Database::parse(&saved[..len], key.clone());
        assert!(res.is_err(), "the first {} of {} bytes opened", len, saved.len());
    }
}

// ---------------------------------------------------------------------------------------------
// Decompression
// ---------------------------------------------------------------------------------------------

#[test]
fn kdbx4_decompression_is_limited() {
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 10 };
    db.config.compression_config = CompressionConfig::GZip;
    // 3 MB that are compressed to a few KB
    db.root_mut()
        .add_entry()
        .set_unprotected("Notes", "a".repeat(3_000_000));
    let key = DatabaseKey::new().with_password("x");
    let mut saved = Vec::new();
    db.save(&mut saved, key.clone()).unwrap();
    assert!(saved.len() < 100_000, "{}", saved.len());

    // the default limit is way above it
    assert!(Database::parse(&saved, key.clone()).is_ok());

    let limit = 1_000_000;
    let limits = OpenLimits::default().with_max_decompressed_size(limit);
    let started = Instant::now();
    assert!(matches!(
        Database::parse_with_limits(&saved, key.clone(), &limits),
        Err(DatabaseOpenError::DecompressedTooLarge { limit: l }) if l == limit
    ));
    assert!(matches!(
        Database::open_with_limits(&mut &saved[..], key.clone(), &limits),
        Err(DatabaseOpenError::DecompressedTooLarge { .. })
    ));
    assert!(matches!(
        Database::get_xml_with_limits(&mut &saved[..], key.clone(), &limits),
        Err(DatabaseOpenError::DecompressedTooLarge { .. })
    ));
    assert!(started.elapsed() < Duration::from_secs(10));

    // a wrong key is a wrong key, not a file that is too large
    assert!(matches!(
        Database::parse_with_limits(&saved, wrong_key(), &limits),
        Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey))
    ));

    // the limit applies to everything that is decompressed: the XML and the inner header before
    // it (a few dozen bytes). It is exact: the size that was decompressed is enough, one less is not
    let xml = Database::get_xml(&mut &saved[..], key.clone()).unwrap();
    let size = (xml.len() as u64..xml.len() as u64 + 1000)
        .find(|size| {
            let limits = OpenLimits::default().with_max_decompressed_size(*size);
            Database::parse_with_limits(&saved, key.clone(), &limits).is_ok()
        })
        .expect("the inner header is under 1000 bytes");
    assert!(size > xml.len() as u64);
    let exact = OpenLimits::default().with_max_decompressed_size(size);
    assert!(Database::parse_with_limits(&saved, key.clone(), &exact).is_ok());
    let one_less = OpenLimits::default().with_max_decompressed_size(size - 1);
    assert!(matches!(
        Database::parse_with_limits(&saved, key, &one_less),
        Err(DatabaseOpenError::DecompressedTooLarge { .. })
    ));
}

#[test]
fn kdbx3_decompression_is_limited() {
    let data = read(KDBX3);
    let xml = Database::get_xml(&mut &data[..], right_key(KDBX3)).unwrap();
    assert!(xml.len() > 1000);

    let exact = OpenLimits::default().with_max_decompressed_size(xml.len() as u64);
    assert!(Database::parse_with_limits(&data, right_key(KDBX3), &exact).is_ok());

    let one_less = OpenLimits::default().with_max_decompressed_size(xml.len() as u64 - 1);
    assert!(matches!(
        Database::parse_with_limits(&data, right_key(KDBX3), &one_less),
        Err(DatabaseOpenError::DecompressedTooLarge { .. })
    ));
    assert!(matches!(
        Database::get_xml_with_limits(
            &mut &data[..],
            right_key(KDBX3),
            &OpenLimits::default().with_max_decompressed_size(100)
        ),
        Err(DatabaseOpenError::DecompressedTooLarge { limit: 100 })
    ));

    // a wrong key is a wrong key
    assert!(matches!(
        Database::parse_with_limits(&data, wrong_key(), &one_less),
        Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey))
    ));
}

// ---------------------------------------------------------------------------------------------
// Nesting of groups
// ---------------------------------------------------------------------------------------------

/// The size of the stack of a secondary thread on iOS
const SMALL_STACK: usize = 512 * 1024;

/// A database with `depth` groups, the root and then one in the other
fn nested(depth: usize) -> Database {
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 1 };
    db.config.compression_config = CompressionConfig::None;
    let mut id = db.root().id();
    for level in 1..depth {
        let mut group = db.group_mut(id).unwrap();
        let mut child = group.add_group();
        child.name = format!("level {}", level);
        child
            .add_entry()
            .set_unprotected("Title", format!("entry {}", level));
        id = child.id();
    }
    assert_eq!(db.max_group_depth(), depth);
    db
}

fn on_small_stack<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    std::thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn groups_nested_up_to_the_limit_are_opened_and_saved_on_a_small_stack() {
    let limit = OpenLimits::default().max_group_depth;
    assert!(limit >= 64, "{}", limit);

    let key = DatabaseKey::new().with_password("x");
    let db = nested(limit);

    let saved = on_small_stack({
        let key = key.clone();
        move || {
            let mut out = Vec::new();
            db.save(&mut out, key).unwrap();
            out
        }
    });

    on_small_stack(move || {
        let reopened = Database::parse(&saved, key.clone()).unwrap();
        assert_eq!(reopened.max_group_depth(), limit);
        assert_eq!(reopened.num_groups(), limit);
        assert_eq!(reopened.num_entries(), limit - 1);

        // and saved again
        let mut again = Vec::new();
        reopened.save(&mut again, key.clone()).unwrap();
        assert_eq!(Database::parse(&again, key).unwrap().max_group_depth(), limit);
    });
}

#[test]
fn groups_nested_over_the_limit_are_refused() {
    let limit = OpenLimits::default().max_group_depth;
    let key = DatabaseKey::new().with_password("x");

    // saving: refused before anything is written
    let db = nested(limit + 1);
    let mut out = Vec::new();
    let res = db.save(&mut out, key.clone());
    assert!(
        matches!(res, Err(DatabaseSaveError::GroupNestingTooDeep { limit: l }) if l == limit),
        "{:?}",
        res
    );
    assert!(out.is_empty());

    // opening: a file made with a higher limit
    let unlimited = OpenLimits::unlimited();
    let mut saved = Vec::new();
    db.save_with_limits(&mut saved, key.clone(), &unlimited).unwrap();

    let key2 = key.clone();
    let saved2 = saved.clone();
    on_small_stack(move || {
        let res = Database::parse(&saved2, key2.clone());
        assert!(
            matches!(res, Err(DatabaseOpenError::GroupNestingTooDeep { limit: l }) if l == limit),
            "{:?}",
            res.map(|_| ())
        );
        let res = Database::open(&mut &saved2[..], key2);
        assert!(matches!(res, Err(DatabaseOpenError::GroupNestingTooDeep { .. })));
    });

    // raising the limit lets it through, on the same small stack
    on_small_stack(move || {
        let db = Database::parse_with_limits(
            &saved,
            key,
            &OpenLimits::default().with_max_group_depth(limit + 1),
        )
        .unwrap();
        assert_eq!(db.max_group_depth(), limit + 1);
    });

    // a limit of the application is the limit
    let db = nested(10);
    let limits = OpenLimits::default().with_max_group_depth(9);
    assert!(matches!(
        db.save_with_limits(&mut Vec::new(), DatabaseKey::new().with_password("x"), &limits),
        Err(DatabaseSaveError::GroupNestingTooDeep { limit: 9 })
    ));
    let limits = OpenLimits::default().with_max_group_depth(10);
    assert!(db
        .save_with_limits(&mut Vec::new(), DatabaseKey::new().with_password("x"), &limits)
        .is_ok());
}

/// A file of ten thousand levels (which nothing writes) is refused by a count and not by the
/// stack running out
#[test]
fn thousands_of_levels_are_refused_on_a_small_stack() {
    let key = DatabaseKey::new().with_password("x");
    let db = nested(10_000);
    let mut saved = Vec::new();
    db.save_with_limits(&mut saved, key.clone(), &OpenLimits::unlimited())
        .unwrap();

    on_small_stack(move || {
        for _ in 0..2 {
            assert!(matches!(
                Database::parse(&saved, key.clone()),
                Err(DatabaseOpenError::GroupNestingTooDeep { .. })
            ));
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Every fixture
// ---------------------------------------------------------------------------------------------

/// Everything that is in `tests/resources` opens with the defaults of the library, and its key
/// derivation is within the limits
#[test]
fn every_fixture_opens_within_the_default_limits() {
    let key_file = |name: &str| std::fs::read(format!("{}{}", RESOURCES, name)).unwrap();
    let with_keyfile = |password: Option<&str>, keyfile: &str| {
        let mut key = DatabaseKey::new();
        if let Some(password) = password {
            key = key.with_password(password);
        }
        key.with_keyfile(&mut &key_file(keyfile)[..]).unwrap()
    };
    let password = |p: &str| DatabaseKey::new().with_password(p);

    let fixtures: Vec<(&str, DatabaseKey)> = vec![
        ("test_db_few_rounds.kdbx", password("demopass")),
        ("test_db_kdb3_with_file_larger_1mb.kdbx", password("demopass")),
        ("test_db_kdb_with_password.kdb", password("foobar")),
        ("test_db_kdbx3_with_attachments.kdbx", password("demopass")),
        (
            "test_db_kdbx3_with_chacha20_protected_fields.kdbx",
            password("password"),
        ),
        ("test_db_kdbx41_features.kdbx", password("demopass")),
        ("test_db_kdbx41_with_password_aes.kdbx", password("demopass")),
        (
            "test_db_kdbx4_pykeepass_fields_after_history.kdbx",
            password("demopass"),
        ),
        (
            "test_db_kdbx4_with_keyfile.kdbx",
            with_keyfile(None, "test_key.key"),
        ),
        (
            "test_db_kdbx4_with_keyfile_v2.kdbx",
            with_keyfile(Some("demopass"), "test_db_kdbx4_with_keyfile_v2.keyx"),
        ),
        (
            "test_db_kdbx4_with_keyfile_v2_alt.kdbx",
            with_keyfile(Some("demopass"), "test_db_kdbx4_with_keyfile_v2_alt.keyx"),
        ),
        ("test_db_kdbx4_with_password_aes.kdbx", password("demopass")),
        ("test_db_kdbx4_with_password_argon2.kdbx", password("demopass")),
        (
            "test_db_kdbx4_with_password_argon2_chacha20.kdbx",
            password("demopass"),
        ),
        (
            "test_db_kdbx4_with_password_argon2_twofish.kdbx",
            password("demopass"),
        ),
        ("test_db_kdbx4_with_password_argon2id.kdbx", password("demopass")),
        (
            "test_db_kdbx4_with_password_argon2id_chacha20.kdbx",
            password("demopass"),
        ),
        (
            "test_db_kdbx4_with_password_argon2id_twofish.kdbx",
            password("demopass"),
        ),
        (
            "test_db_kdbx4_with_password_deleted_entry.kdbx",
            password("demopass"),
        ),
        ("test_db_kdbx4_with_totp_entry.kdbx", password("test")),
        ("test_db_kdbx4_with_totp_sha512_entry.kdbx", password("test")),
        ("test_db_with_keyfile.kdbx", with_keyfile(None, "test_key.key")),
        (
            "test_db_with_keyfile_xml.kdbx",
            with_keyfile(None, "test_key_xml.key"),
        ),
        ("test_db_with_password.kdbx", password("demopass")),
    ];

    for (name, key) in fixtures {
        let data = read(name);
        let config = Database::get_kdf_config(&data).unwrap_or_else(|e| panic!("{}: {:?}", name, e));
        KdfLimits::default()
            .check(&config)
            .unwrap_or_else(|e| panic!("{}: {:?} is over the limit {:?}", name, config, e));
        let db = Database::parse(&data, key).unwrap_or_else(|e| panic!("{}: {:?}", name, e));
        assert!(db.num_entries() > 0 || name.contains("deleted"), "{}", name);
    }
}
