//! Opening a malformed file must return an error, never panic.
//!
//! A deterministic mutation test: real fixtures of every format are damaged in thousands of ways
//! (byte flips concentrated in the header, truncations, insertions, length fields set to 0, 1 or
//! the maximum) and opened with the right and with a wrong key. Any panic fails the test and is
//! reported with the fixture, the mutation and the seed that produced it.
//!
//! The pseudo random generator is a fixed-seed xorshift written down here, so a failure can be
//! reproduced exactly.
//!
//! # Key derivation cost
//!
//! The library does not cap the cost parameters of the key derivation function (AES rounds,
//! Argon2 memory, iterations and parallelism) that it reads from a file. A mutation that makes
//! one of them huge would make this test hang or allocate gigabytes, so such a mutation is
//! skipped: `kdf_cost_ok` looks at the *mutated* file the same way the library does and rejects
//! it when the parameters exceed the limits below (a few times what the fixtures use). Nothing
//! else is protected: every other byte, including all length fields around the KDF parameters,
//! is mutated as usual.
#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used)]

use std::convert::TryInto;
use std::fmt::Write as _;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};

use keepass::{Database, DatabaseKey};

const RESOURCES: &str = "tests/resources/";

/// The most AES rounds a mutated file may ask for (the fixtures use at most 6000)
const MAX_AES_ROUNDS: u64 = 10_000;
/// The most Argon2 memory, in bytes, a mutated file may ask for (the fixtures use 1 MiB)
const MAX_ARGON2_MEMORY: u64 = 4 * 1024 * 1024;
/// The most Argon2 iterations a mutated file may ask for (the fixtures use 1)
const MAX_ARGON2_ITERATIONS: u64 = 4;
/// The most Argon2 lanes a mutated file may ask for (the fixtures use 2)
const MAX_ARGON2_PARALLELISM: u32 = 8;

const SEED: u64 = 0x5eed_0f_ca11_ab1e;

/// xorshift64*, fixed seed, no dependencies
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number in `0..n` (`n` must not be 0)
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
}

struct Fixture {
    name: &'static str,
    password: Option<&'static str>,
    keyfile: Option<&'static str>,
    /// how many random mutations to apply
    mutations: usize,
}

fn fixtures() -> Vec<Fixture> {
    vec![
        // KDB
        Fixture {
            name: "test_db_kdb_with_password.kdb",
            password: Some("foobar"),
            keyfile: None,
            mutations: 600,
        },
        // KDBX 3.1, AES KDF
        Fixture {
            name: "test_db_with_password.kdbx",
            password: Some("demopass"),
            keyfile: None,
            mutations: 700,
        },
        Fixture {
            name: "test_db_with_keyfile.kdbx",
            password: None,
            keyfile: Some("test_key.key"),
            mutations: 1000,
        },
        Fixture {
            name: "test_db_kdbx3_with_chacha20_protected_fields.kdbx",
            password: Some("password"),
            keyfile: None,
            mutations: 400,
        },
        // KDBX 4, AES KDF
        Fixture {
            name: "test_db_few_rounds.kdbx",
            password: Some("demopass"),
            keyfile: None,
            mutations: 1200,
        },
        Fixture {
            name: "test_db_kdbx41_with_password_aes.kdbx",
            password: Some("demopass"),
            keyfile: None,
            mutations: 1200,
        },
        // KDBX 4, Argon2 (1 MiB, 1 iteration) and Argon2id
        Fixture {
            name: "test_db_kdbx4_with_password_argon2.kdbx",
            password: Some("demopass"),
            keyfile: None,
            mutations: 300,
        },
        Fixture {
            name: "test_db_kdbx4_with_password_argon2id_chacha20.kdbx",
            password: Some("demopass"),
            keyfile: None,
            mutations: 300,
        },
        Fixture {
            name: "test_db_kdbx4_with_keyfile_v2.kdbx",
            password: Some("demopass"),
            keyfile: Some("test_db_kdbx4_with_keyfile_v2.keyx"),
            mutations: 300,
        },
    ]
}

fn read(name: &str) -> Vec<u8> {
    fs::read(format!("{}{}", RESOURCES, name)).expect("fixture readable")
}

fn make_key(password: Option<&str>, keyfile: Option<&[u8]>) -> DatabaseKey {
    let mut key = DatabaseKey::new();
    if let Some(p) = password {
        key = key.with_password(p);
    }
    if let Some(k) = keyfile {
        key = key.with_keyfile(&mut &k[..]).expect("keyfile readable");
    }
    key
}

impl Fixture {
    fn right_key(&self) -> DatabaseKey {
        make_key(self.password, self.keyfile.map(read).as_deref())
    }

    /// Same shape as the right key (so that the key derivation runs), but wrong
    fn wrong_key(&self) -> DatabaseKey {
        make_key(
            Some("definitely not the password"),
            self.keyfile.map(read).as_deref(),
        )
    }
}

// ---------------------------------------------------------------------------------------------
// KDF cost guard
// ---------------------------------------------------------------------------------------------

fn u16_at(d: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        d.get(pos..pos.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(d: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(pos..pos.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(d: &[u8], pos: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        d.get(pos..pos.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// The key derivation parameters of a (mutated) file, read the way the library reads them
#[derive(Default, Debug)]
struct KdfParams {
    aes_rounds: Option<u64>,
    argon2_memory: Option<u64>,
    argon2_iterations: Option<u64>,
    argon2_parallelism: Option<u32>,
}

/// The `(offset, length)` of the value for each key of a variant dictionary, last one wins
fn variant_dictionary_values(vd: &[u8]) -> Vec<(String, usize, usize)> {
    let mut out: Vec<(String, usize, usize)> = Vec::new();
    if vd.len() < 2 {
        return out;
    }
    let mut pos = 2;
    // the same loop condition as the library
    while pos + 9 < vd.len() {
        pos += 1; // value type
        let Some(key_len) = u32_at(vd, pos) else { break };
        pos += 4;
        let Some(key) = vd.get(pos..pos.saturating_add(key_len as usize)) else {
            break;
        };
        let key = String::from_utf8_lossy(key).to_string();
        pos += key_len as usize;
        let Some(value_len) = u32_at(vd, pos) else { break };
        pos += 4;
        if vd.get(pos..pos.saturating_add(value_len as usize)).is_none() {
            break;
        }
        out.retain(|(k, _, _)| *k != key);
        out.push((key, pos, value_len as usize));
        pos += value_len as usize;
    }
    out
}

fn kdf_params(data: &[u8]) -> KdfParams {
    let mut params = KdfParams::default();
    let Some(magic) = u32_at(data, 4) else {
        return params;
    };

    match magic {
        // KDB: u32 transform rounds at a fixed offset
        0xb54b_fb65 => params.aes_rounds = u32_at(data, 120).map(u64::from),
        0xb54b_fb67 => {
            let major = u16_at(data, 10).unwrap_or(0);
            let mut pos = 12;
            while let Some(&entry_type) = data.get(pos) {
                let (len, header) = if major == 3 {
                    (u16_at(data, pos + 1).map(usize::from), 3)
                } else {
                    (u32_at(data, pos + 1).map(|v| v as usize), 5)
                };
                let Some(len) = len else { break };
                let Some(buf) = data.get(pos + header..(pos + header).saturating_add(len)) else {
                    break;
                };
                pos += header + len;
                match entry_type {
                    0 => break,
                    // KDBX 3: transform rounds
                    6 if major == 3 => params.aes_rounds = u64_at(buf, 0).filter(|_| buf.len() == 8),
                    // KDBX 4: KDF parameters
                    11 if major != 3 => {
                        params = KdfParams::default();
                        for (key, off, len) in variant_dictionary_values(buf) {
                            let value = &buf[off..off + len];
                            match key.as_str() {
                                "R" => params.aes_rounds = u64_at(value, 0).filter(|_| len == 8),
                                "M" => params.argon2_memory = u64_at(value, 0).filter(|_| len == 8),
                                "I" => params.argon2_iterations = u64_at(value, 0).filter(|_| len == 8),
                                "P" => params.argon2_parallelism = u32_at(value, 0).filter(|_| len == 4),
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    params
}

/// Whether opening the file runs a key derivation that is cheap enough for a test
fn kdf_cost_ok(data: &[u8]) -> bool {
    let p = kdf_params(data);
    p.aes_rounds.is_none_or(|v| v <= MAX_AES_ROUNDS)
        && p.argon2_memory.is_none_or(|v| v <= MAX_ARGON2_MEMORY)
        && p.argon2_iterations.is_none_or(|v| v <= MAX_ARGON2_ITERATIONS)
        && p.argon2_parallelism.is_none_or(|v| v <= MAX_ARGON2_PARALLELISM)
}

// ---------------------------------------------------------------------------------------------
// Mutations
// ---------------------------------------------------------------------------------------------

/// `(offset, width)` of every length field in the file's structure
fn length_fields(data: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    match u32_at(data, 4) {
        // KDB: number of groups and entries
        Some(0xb54b_fb65) => out.extend([(48, 4), (52, 4)]),
        Some(0xb54b_fb67) => {
            let major = u16_at(data, 10).unwrap_or(0);
            let mut pos = 12;
            while let Some(&entry_type) = data.get(pos) {
                let (len, width) = if major == 3 {
                    (u16_at(data, pos + 1).map(usize::from), 2)
                } else {
                    (u32_at(data, pos + 1).map(|v| v as usize), 4)
                };
                let Some(len) = len else { break };
                out.push((pos + 1, width));
                let start = pos + 1 + width;
                let Some(buf) = data.get(start..start.saturating_add(len)) else {
                    break;
                };
                if major != 3 && (entry_type == 11 || entry_type == 12) && buf.len() > 2 {
                    // key and value lengths inside the variant dictionary
                    let mut p = 2;
                    while p + 9 < buf.len() {
                        p += 1;
                        let Some(kl) = u32_at(buf, p) else { break };
                        out.push((start + p, 4));
                        p += 4 + kl as usize;
                        let Some(vl) = u32_at(buf, p) else { break };
                        out.push((start + p, 4));
                        p += 4 + vl as usize;
                    }
                }
                pos = start + len;
                if entry_type == 0 {
                    break;
                }
            }
            // the sizes of the first blocks of the HMAC block stream (KDBX 4)
            if major != 3 {
                let mut p = pos + 64;
                for _ in 0..4 {
                    let Some(size) = u32_at(data, p + 32) else { break };
                    out.push((p + 32, 4));
                    p += 36 + size as usize;
                }
            }
        }
        _ => {}
    }
    out
}

fn write_le(data: &mut [u8], offset: usize, width: usize, value: u64) {
    for i in 0..width {
        if let Some(b) = data.get_mut(offset + i) {
            *b = (value >> (8 * i)) as u8;
        }
    }
}

/// How the size of the header region is guessed: the part of the file where mutations are most
/// likely to hit parsing code
fn header_region(data: &[u8]) -> usize {
    data.len().min(330)
}

/// Pick an offset, concentrating on the header region
fn pick_offset(rng: &mut Rng, data: &[u8]) -> usize {
    if data.is_empty() {
        return 0;
    }
    if rng.below(10) < 7 {
        rng.below(header_region(data))
    } else {
        rng.below(data.len())
    }
}

fn mutate(rng: &mut Rng, original: &[u8], fields: &[(usize, usize)]) -> (String, Vec<u8>) {
    let mut data = original.to_vec();
    let description;

    match rng.below(10) {
        // single byte flips (the most common)
        0..=3 => {
            let off = pick_offset(rng, &data);
            let how = rng.below(3);
            let old = data[off];
            data[off] = match how {
                0 => old ^ (1 << rng.below(8)),
                1 => rng.byte(),
                _ => [0x00, 0x01, 0x7f, 0x80, 0xff][rng.below(5)],
            };
            description = format!("flip offset {} {:#04x} -> {:#04x}", off, old, data[off]);
        }
        // truncation
        4 | 5 => {
            let len = if rng.below(2) == 0 {
                rng.below(header_region(&data) + 80).min(data.len())
            } else {
                rng.below(data.len() + 1)
            };
            data.truncate(len);
            description = format!("truncate to {}", len);
        }
        // insertion
        6 | 7 => {
            let off = pick_offset(rng, &data);
            let n = 1 + rng.below(8);
            let bytes: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
            data.splice(off..off, bytes.iter().copied());
            description = format!("insert {:02x?} at offset {}", bytes, off);
        }
        // a length field of the structure set to 0, 1 or the maximum
        _ => {
            if fields.is_empty() {
                let off = pick_offset(rng, &data);
                data[off] = 0xff;
                description = format!("flip offset {} to 0xff (no length fields known)", off);
            } else {
                let (off, width) = fields[rng.below(fields.len())];
                let max = if width >= 8 {
                    u64::MAX
                } else {
                    (1u64 << (8 * width)) - 1
                };
                let value = [0, 1, max, max - 1, 0x8000_0000 & max][rng.below(5)];
                write_le(&mut data, off, width, value);
                description = format!("length field at {} (width {}) = {:#x}", off, width, value);
            }
        }
    }

    (description, data)
}

// ---------------------------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------------------------

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "(non-string panic payload)".to_string()
    }
}

thread_local! {
    /// Set while a panic is expected to be caught and reported by the test itself
    static CATCHING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The panics of the library are caught and reported with the mutation that caused them, so the
/// default hook's message for each of them (to stderr, in a possibly huge number) is only noise.
/// Panics anywhere else, such as a failed assertion of the test, are still reported.
fn silence_panic_messages() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !CATCHING.with(|c| c.get()) {
                default_hook(info);
            }
        }));
    });
}

/// Run `f`, catching a panic
fn catch<R>(f: impl FnOnce() -> R) -> Result<R, Box<dyn std::any::Any + Send>> {
    silence_panic_messages();
    CATCHING.with(|c| c.set(true));
    let result = catch_unwind(AssertUnwindSafe(f));
    CATCHING.with(|c| c.set(false));
    result
}

/// Open `data` with the keys and ask for its version. Returns a description of every panic.
fn try_open(data: &[u8], keys: &[(&str, DatabaseKey)]) -> Vec<String> {
    let mut panics = Vec::new();

    if let Err(e) = catch(|| {
        let _ = Database::get_version(&mut &data[..]);
    }) {
        panics.push(format!("get_version panicked: {}", panic_message(&*e)));
    }

    for (which, key) in keys {
        let key = key.clone();
        if let Err(e) = catch(|| {
            let _ = Database::parse(data, key);
        }) {
            panics.push(format!(
                "parse with {} key panicked: {}",
                which,
                panic_message(&*e)
            ));
        }
    }

    panics
}

#[derive(Default)]
struct Stats {
    run: usize,
    skipped_kdf_cost: usize,
}

fn run_mutation(
    fixture: &Fixture,
    seed: u64,
    index: Option<usize>,
    description: &str,
    data: &[u8],
    keys: &[(&str, DatabaseKey)],
    stats: &mut Stats,
    failures: &mut Vec<String>,
) {
    if !kdf_cost_ok(data) {
        stats.skipped_kdf_cost += 1;
        return;
    }
    stats.run += 1;
    for panic in try_open(data, keys) {
        failures.push(format!(
            "{} [seed {:#x}, mutation {}]: {}: {}",
            fixture.name,
            seed,
            index.map_or("-".to_string(), |i| i.to_string()),
            description,
            panic
        ));
    }
}

fn mutate_fixture(fixture: &Fixture, fixture_index: usize, failures: &mut Vec<String>) -> Stats {
    let original = read(fixture.name);
    let keys = [("right", fixture.right_key()), ("wrong", fixture.wrong_key())];

    // sanity: the unmodified file opens with the right key and is refused with the wrong one,
    // otherwise the mutations below would test nothing
    Database::parse(&original, fixture.right_key()).expect("the unmodified fixture opens");
    assert!(
        Database::parse(&original, fixture.wrong_key()).is_err(),
        "{}: the wrong key opened the fixture",
        fixture.name
    );

    let fields = length_fields(&original);
    let seed = SEED ^ (fixture_index as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut stats = Stats::default();

    // 1. every length field of the structure set to 0, 1, max and max - 1, deterministically
    for &(off, width) in &fields {
        let max = if width >= 8 {
            u64::MAX
        } else {
            (1u64 << (8 * width)) - 1
        };
        for value in [0, 1, max, max - 1] {
            let mut data = original.clone();
            write_le(&mut data, off, width, value);
            let description = format!("length field at {} (width {}) = {:#x}", off, width, value);
            run_mutation(
                fixture,
                seed,
                None,
                &description,
                &data,
                &keys,
                &mut stats,
                failures,
            );
        }
    }

    // 2. every prefix of the header region
    for len in 0..header_region(&original) + 80 {
        if len >= original.len() {
            break;
        }
        let description = format!("truncate to {}", len);
        run_mutation(
            fixture,
            seed,
            None,
            &description,
            &original[..len],
            &keys,
            &mut stats,
            failures,
        );
    }

    // 3. random mutations
    let mut rng = Rng::new(seed);
    for i in 0..fixture.mutations {
        let (description, data) = mutate(&mut rng, &original, &fields);
        run_mutation(
            fixture,
            seed,
            Some(i),
            &description,
            &data,
            &keys,
            &mut stats,
            failures,
        );
    }

    stats
}

#[test]
fn mutated_fixtures_never_panic() {
    let mut failures = Vec::new();
    let mut total = Stats::default();

    for (i, fixture) in fixtures().iter().enumerate() {
        let started = std::time::Instant::now();
        let stats = mutate_fixture(fixture, i, &mut failures);
        println!(
            "{}: {} mutations opened, {} skipped for key derivation cost, {:.1?}",
            fixture.name,
            stats.run,
            stats.skipped_kdf_cost,
            started.elapsed()
        );
        total.run += stats.run;
        total.skipped_kdf_cost += stats.skipped_kdf_cost;
    }

    println!(
        "total: {} mutations opened, {} skipped for key derivation cost",
        total.run, total.skipped_kdf_cost
    );

    // skipping must stay the exception, or the test would not test much
    assert!(
        total.skipped_kdf_cost * 10 < total.run,
        "too many mutations skipped: {} of {}",
        total.skipped_kdf_cost,
        total.run + total.skipped_kdf_cost
    );

    // the same panic is reported once per fixture and message, with the first mutation that hit it
    let mut report = String::new();
    let mut seen = Vec::new();
    for f in &failures {
        let fixture = f.split(' ').next().unwrap_or("").to_string();
        let message = f.rsplit(": ").next().unwrap_or("").to_string();
        if !seen.contains(&(fixture.clone(), message.clone())) {
            seen.push((fixture, message));
            let _ = writeln!(report, "  {}", f);
        }
    }
    assert!(
        failures.is_empty(),
        "{} panics, {} distinct; first of each:\n{}",
        failures.len(),
        seen.len(),
        report
    );
}

/// Mutated key files, used alone and with a password, on the databases that use them.
#[test]
fn mutated_key_files_never_panic() {
    let keyfiles = [
        "test_key.key",                           // 128 bytes of binary: hashed as a bare file
        "test_key_xml.key",                       // XML, version 1, base64
        "test_db_kdbx4_with_keyfile_v2.keyx",     // XML, version 2, hex with spaces
        "test_db_kdbx4_with_keyfile_v2_alt.keyx", // XML, version 2, hex with tabs
    ];
    // KDB (6000 rounds), KDBX 3 (100 rounds), KDBX 4 with AES-KDF (10 rounds)
    let databases = [
        "test_db_kdb_with_password.kdb",
        "test_db_with_keyfile.kdbx",
        "test_db_few_rounds.kdbx",
    ];

    let mut rng = Rng::new(SEED ^ 0x4b45_5946);
    let mut failures = Vec::new();

    for keyfile in keyfiles {
        let original = read(keyfile);
        let mut variants: Vec<(String, Vec<u8>)> = Vec::new();
        variants.push(("unmodified".into(), original.clone()));
        // a 32 byte file and a 64 byte file with only hex digits take their own paths
        variants.push(("32 bytes".into(), (0..32).map(|i| i as u8).collect()));
        variants.push(("64 hex digits".into(), "0123456789abcdef".repeat(4).into_bytes()));
        variants.push(("empty".into(), Vec::new()));
        for _ in 0..60 {
            let mut data = original.clone();
            match rng.below(3) {
                0 => {
                    let off = rng.below(data.len());
                    data[off] ^= 1 << rng.below(8);
                }
                1 => data.truncate(rng.below(data.len() + 1)),
                _ => {
                    let off = rng.below(data.len() + 1);
                    data.insert(off, rng.byte());
                }
            }
            variants.push((format!("mutation {}", variants.len()), data));
        }

        for (what, keyfile_bytes) in &variants {
            for db in databases {
                let db_bytes = read(db);
                for password in [None, Some("foobar"), Some("demopass")] {
                    let key = make_key(password, Some(keyfile_bytes));
                    if let Err(e) = catch(|| {
                        let _ = Database::parse(&db_bytes, key);
                    }) {
                        failures.push(format!(
                            "key file {} ({}) with password {:?} on {}: {}",
                            keyfile,
                            what,
                            password,
                            db,
                            panic_message(&*e)
                        ));
                    }
                }
            }
        }
    }

    assert!(
        failures.is_empty(),
        "{} panics:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Garbage that is not a database at all
#[test]
fn garbage_never_panics() {
    let mut rng = Rng::new(SEED ^ 0x6761_7262);
    let mut failures = Vec::new();
    let signatures: [&[u8]; 3] = [
        &[0x03, 0xd9, 0xa2, 0x9a, 0x65, 0xfb, 0x4b, 0xb5], // KDB
        &[
            0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x03, 0x00,
        ], // KDBX 3.1
        &[
            0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x00, 0x00, 0x04, 0x00,
        ], // KDBX 4.0
    ];

    for i in 0..3000 {
        let len = rng.below(400);
        let mut data: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        // most inputs start with a real signature so that the parsers behind it are reached
        if i % 4 != 0 {
            let sig = signatures[rng.below(signatures.len())];
            let n = sig.len().min(data.len());
            data[..n].copy_from_slice(&sig[..n]);
        }
        if !kdf_cost_ok(&data) {
            continue;
        }
        let keys = [("right", make_key(Some("demopass"), None))];
        for panic in try_open(&data, &keys) {
            failures.push(format!(
                "random input #{} ({} bytes {:02x?}): {}",
                i,
                len,
                &data[..len.min(24)],
                panic
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "{} panics:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
