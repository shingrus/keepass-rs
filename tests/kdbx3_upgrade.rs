//! Upgrading real KDBX 3.1 files to the current format keeps what they hold.
#![cfg(feature = "save_kdbx4")]
#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs::File;

use keepass::{config::InnerCipherConfig, Database, DatabaseKey, DatabaseVersion};

/// Open a KDBX 3.1 file, upgrade it, save it, and open what was saved.
fn upgrade_round_trip(file: &str, password: &str) -> (Database, Database) {
    let key = DatabaseKey::new().with_password(password);
    let path = format!("tests/resources/{file}");
    let original = Database::open(&mut File::open(path).unwrap(), key.clone()).unwrap();
    assert!(matches!(original.config.version, DatabaseVersion::KDB3(_)));

    let mut upgraded = original.clone();
    upgraded.upgrade().unwrap();
    let mut saved = Vec::new();
    upgraded.save(&mut saved, key.clone()).unwrap();

    let reopened = Database::open(&mut saved.as_slice(), key).unwrap();
    (original, reopened)
}

/// Everything but the format settings must be the same before and after.
fn assert_same_content(original: &Database, reopened: &Database) {
    assert_eq!(reopened.config.version, keepass::CURRENT_TARGET_DATABASE_VERSION);
    assert_eq!(reopened.config.inner_cipher_config, InnerCipherConfig::ChaCha20);
    assert_eq!(
        reopened.config.outer_cipher_config,
        original.config.outer_cipher_config
    );
    assert_eq!(
        reopened.config.compression_config,
        original.config.compression_config
    );
    assert_eq!(reopened.config.kdf_config, original.config.kdf_config);

    let mut expected = original.clone();
    expected.config = reopened.config.clone();
    assert_eq!(&expected, reopened);
}

#[test]
fn entries_groups_history_and_deleted_objects_survive() {
    let (original, reopened) = upgrade_round_trip("test_db_with_password.kdbx", "demopass");
    assert!(original.num_entries() > 0);
    assert!(!original.deleted_objects.is_empty());
    assert_same_content(&original, &reopened);
}

#[test]
fn attachments_move_to_the_inner_header() {
    let (original, reopened) = upgrade_round_trip("test_db_kdbx3_with_attachments.kdbx", "demopass");
    assert_eq!(original.num_attachments(), 4);
    assert_same_content(&original, &reopened);

    for entry in original.iter_all_entries() {
        let other = reopened.entry(entry.id()).unwrap();
        for (name, attachment) in entry.attachments_named() {
            let same = other.attachment_by_name(name).unwrap();
            assert_eq!(attachment.data, same.data, "attachment {name}");
        }
    }
}

#[test]
fn a_large_attachment_survives() {
    let (original, reopened) = upgrade_round_trip("test_db_kdb3_with_file_larger_1mb.kdbx", "demopass");
    assert_eq!(original.num_attachments(), 1);
    assert_same_content(&original, &reopened);
}

#[test]
fn protected_values_survive_the_change_of_inner_cipher() {
    let (original, reopened) =
        upgrade_round_trip("test_db_kdbx3_with_chacha20_protected_fields.kdbx", "password");
    assert_same_content(&original, &reopened);

    let protected: Vec<_> = original
        .iter_all_entries()
        .flat_map(|e| {
            e.fields
                .values()
                .filter(|v| v.is_protected())
                .cloned()
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(!protected.is_empty());
}
