//! Entries that share one attachment of the database, and how they are saved.
#![cfg(feature = "save_kdbx4")]
#![forbid(unsafe_code)]
#![allow(missing_docs, clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::fs::File;

use keepass::{
    db::{fields, AttachmentId, Database, EntryId, EntryRef, Value},
    DatabaseKey,
};

fn key() -> DatabaseKey {
    DatabaseKey::new().with_password(common::DEMO_PASSWORD)
}

fn save(db: &Database) -> Vec<u8> {
    let mut db = db.clone();
    db.config.kdf_config = common::fast_aes_kdf();
    // a compressed file would hold a copy of data that is next to its twin for next to nothing
    db.config.compression_config = keepass::config::CompressionConfig::None;
    common::save_to_vec(&db, key())
}

fn reopen(bytes: &[u8]) -> Database {
    Database::open(&mut &bytes[..], key()).expect("reopen")
}

fn data(entry: &EntryRef<'_>, name: &str) -> Option<Vec<u8>> {
    entry.attachment_by_name(name).map(|a| a.data.get().clone())
}

/// 4 KiB that depend on `seed`, so that they do not compress well.
fn blob(seed: u8) -> Vec<u8> {
    let mut x = u32::from(seed) + 1;
    (0..4096)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect()
}

/// Two entries that each have one old version in their history. Both have `big.bin` with the same
/// content, attached to each with `add_attachment`, so the database holds it twice; `original` has
/// the same content again, protected, as `secret.bin`; `copy` has one other file.
fn database_with_copies() -> (Database, EntryId, EntryId) {
    let mut db = Database::new();
    let original = db.root_mut().add_entry().id();
    db.entry_mut(original).unwrap().edit(|e| {
        e.set_unprotected(fields::TITLE, "original");
        e.add_attachment("big.bin", Value::unprotected(blob(1)));
        e.add_attachment("secret.bin", Value::protected(blob(1)));
    });
    // the old version in the history refers to the same attachments as the entry
    db.entry_mut(original)
        .unwrap()
        .edit_tracking(|e| e.set_unprotected(fields::NOTES, "second"));
    let copy = db.root_mut().add_entry().id();
    db.entry_mut(copy).unwrap().edit(|e| {
        e.set_unprotected(fields::TITLE, "copy");
        e.add_attachment("big.bin", Value::unprotected(blob(1)));
        e.add_attachment("other.bin", Value::unprotected(blob(2)));
    });
    db.entry_mut(copy)
        .unwrap()
        .edit_tracking(|e| e.set_unprotected(fields::NOTES, "second"));
    (db, original, copy)
}

fn check_contents(db: &Database, original: EntryId, copy: EntryId) {
    let original = db.entry(original).unwrap();
    assert_eq!(data(&original, "big.bin"), Some(blob(1)));
    assert_eq!(data(&original, "secret.bin"), Some(blob(1)));
    assert!(original
        .attachment_by_name("secret.bin")
        .unwrap()
        .data
        .is_protected());
    assert!(!original
        .attachment_by_name("big.bin")
        .unwrap()
        .data
        .is_protected());
    let old = original.historical(0).unwrap();
    assert_eq!(data(&old, "big.bin"), Some(blob(1)));
    assert_eq!(data(&old, "secret.bin"), Some(blob(1)));

    let copy = db.entry(copy).unwrap();
    assert_eq!(data(&copy, "big.bin"), Some(blob(1)));
    assert_eq!(data(&copy, "other.bin"), Some(blob(2)));
    let old = copy.historical(0).unwrap();
    assert_eq!(data(&old, "big.bin"), Some(blob(1)));
    assert_eq!(data(&old, "other.bin"), Some(blob(2)));
}

#[test]
fn the_writer_stores_every_attachment_of_the_database_once_even_when_the_content_is_the_same() {
    let (db, original, copy) = database_with_copies();
    // big.bin twice, secret.bin, other.bin: a history version shares its entry's attachments
    assert_eq!(db.num_attachments(), 4);

    let bytes = save(&db);

    let reopened = reopen(&bytes);
    assert_eq!(reopened.num_attachments(), 4, "the writer does not merge copies");
    check_contents(&reopened, original, copy);
}

#[test]
fn deduplicating_before_saving_writes_each_content_once_and_every_reference_resolves() {
    let (mut db, original, copy) = database_with_copies();
    let before = save(&db);

    assert_eq!(db.deduplicate_attachments(), 1);
    let after = save(&db);

    // the file is smaller by about the copy that is gone
    assert!(
        before.len() > after.len() + 3000,
        "{} bytes before, {} after",
        before.len(),
        after.len()
    );
    let reopened = reopen(&after);
    assert_eq!(reopened.num_attachments(), 3);
    check_contents(&reopened, original, copy);
    // two entries, and the two versions of each, use one item
    let shared = reopened.find_attachment(&blob(1), false).unwrap();
    assert_eq!(reopened.attachment(shared).unwrap().entries(true).count(), 4);
}

#[test]
fn attachments_shared_when_duplicating_an_entry_and_restoring_a_version_do_not_grow_the_file() {
    let mut db = Database::new();
    let original = db.root_mut().add_entry().id();
    db.entry_mut(original)
        .unwrap()
        .add_attachment("big.bin", Value::unprotected(blob(7)));
    let one_copy = save(&db).len();

    // duplicate the entry: its attachments are shared, not stored again
    let source: Vec<(String, AttachmentId)> = db
        .entry(original)
        .unwrap()
        .attachments_named()
        .map(|(name, a)| (name.to_string(), a.id()))
        .collect();
    let duplicate = db.root_mut().add_entry().id();
    for (name, id) in source {
        db.entry_mut(duplicate)
            .unwrap()
            .add_attachment_shared(name, id)
            .unwrap();
    }

    // restore a version of the original from its history, the same way
    db.entry_mut(original)
        .unwrap()
        .track_changes()
        .as_mut()
        .remove_attachment_by_name("big.bin");
    let old: Vec<(String, AttachmentId)> = db
        .entry(original)
        .unwrap()
        .historical(0)
        .unwrap()
        .attachments_named()
        .map(|(name, a)| (name.to_string(), a.id()))
        .collect();
    for (name, id) in old {
        db.entry_mut(original)
            .unwrap()
            .add_attachment_shared(name, id)
            .unwrap();
    }

    assert_eq!(db.num_attachments(), 1);
    let bytes = save(&db);
    assert!(
        bytes.len() < one_copy + 1000,
        "{} bytes, one copy is {}",
        bytes.len(),
        one_copy
    );

    let reopened = reopen(&bytes);
    assert_eq!(reopened.num_attachments(), 1);
    for id in [original, duplicate] {
        assert_eq!(data(&reopened.entry(id).unwrap(), "big.bin"), Some(blob(7)));
    }
    assert_eq!(
        data(
            &reopened.entry(original).unwrap().historical(0).unwrap(),
            "big.bin"
        ),
        Some(blob(7))
    );
    let shared = reopened.find_attachment(&blob(7), false).unwrap();
    assert_eq!(reopened.attachment(shared).unwrap().entries(true).count(), 3);
}

#[test]
fn what_a_removal_left_in_the_database_is_still_what_the_file_holds() {
    let (mut db, original, copy) = database_with_copies();
    db.deduplicate_attachments();
    let shared = db.find_attachment(&blob(1), false).unwrap();

    // `copy` lets go of the shared file (its history still has it), then the entry goes
    db.entry_mut(copy).unwrap().remove_attachment_by_name("big.bin");
    let reopened = reopen(&save(&db));
    assert_eq!(data(&reopened.entry(original).unwrap(), "big.bin"), Some(blob(1)));
    assert_eq!(
        data(&reopened.entry(copy).unwrap().historical(0).unwrap(), "big.bin"),
        Some(blob(1))
    );
    assert!(reopened
        .attachment(reopened.find_attachment(&blob(1), false).unwrap())
        .is_some());

    db.entry_mut(copy).unwrap().remove();
    assert!(db.attachment(shared).is_some(), "`original` still uses it");
    let reopened = reopen(&save(&db));
    assert_eq!(data(&reopened.entry(original).unwrap(), "big.bin"), Some(blob(1)));
    assert_eq!(reopened.num_attachments(), 2, "big.bin and secret.bin");
}

#[test]
fn a_kdbx31_database_is_deduplicated_and_saved_as_kdbx4() {
    let file = "tests/resources/test_db_kdbx3_with_attachments.kdbx";
    let key = DatabaseKey::new().with_password("demopass");
    let mut db = Database::open(&mut File::open(file).unwrap(), key.clone()).unwrap();
    assert!(matches!(db.config.version, keepass::DatabaseVersion::KDB3(_)));
    let entries: Vec<(EntryId, Vec<(String, Vec<u8>)>)> = db
        .iter_all_entries()
        .map(|e| {
            let attachments = e
                .attachments_named()
                .map(|(name, a)| (name.to_string(), a.data.get().clone()))
                .collect();
            (e.id(), attachments)
        })
        .filter(|(_, attachments): &(EntryId, Vec<_>)| !attachments.is_empty())
        .collect();
    assert!(!entries.is_empty());

    // add every file of the file to a new entry, as a copy and shared
    let (copy, shared) = (db.root_mut().add_entry().id(), db.root_mut().add_entry().id());
    for (_, attachments) in &entries {
        for (name, content) in attachments {
            db.entry_mut(copy)
                .unwrap()
                .add_attachment(name.clone(), Value::unprotected(content.clone()));
            let id = db.find_attachment(content, false);
            if let Some(id) = id {
                db.entry_mut(shared)
                    .unwrap()
                    .add_attachment_shared(name.clone(), id)
                    .unwrap();
            }
        }
    }
    let before = db.num_attachments();
    let removed = db.deduplicate_attachments();
    assert!(removed > 0);
    assert_eq!(db.num_attachments(), before - removed);

    db.upgrade().unwrap();
    let mut saved = Vec::new();
    db.save(&mut saved, key.clone()).unwrap();
    let reopened = Database::open(&mut saved.as_slice(), key).unwrap();

    for (id, attachments) in entries
        .iter()
        .map(|(id, a)| (*id, a))
        .chain([(copy, &entries[0].1)])
    {
        for (name, content) in attachments {
            let entry = reopened.entry(id).unwrap();
            assert_eq!(data(&entry, name).as_ref(), Some(content), "{name}");
        }
    }
    assert!(reopened.entry(shared).is_some());
}

/// An entry with `old.bin` in the one version of its history, and without it now: the state in
/// which a caller would want to restore the attachment of that version. `history_max_items` is 1.
fn entry_to_restore_from_history() -> (Database, EntryId, AttachmentId) {
    let mut db = Database::new();
    db.meta.history_max_items = Some(1);
    let entry = db.root_mut().add_entry().id();
    db.entry_mut(entry)
        .unwrap()
        .add_attachment("old.bin", Value::unprotected(blob(5)));
    db.entry_mut(entry)
        .unwrap()
        .edit_tracking(|e| e.set_unprotected(fields::NOTES, "second"));
    db.entry_mut(entry).unwrap().remove_attachment_by_name("old.bin");

    // only the version in the history has the attachment now
    let old = db
        .entry(entry)
        .unwrap()
        .historical(0)
        .unwrap()
        .attachment_by_name("old.bin")
        .unwrap()
        .id();
    assert_eq!(db.num_attachments(), 1);
    assert!(db.entry(entry).unwrap().attachment_by_name("old.bin").is_none());
    (db, entry, old)
}

/// Starting a tracked edit files a version and enforces `history_max_items` at once, which prunes
/// the version that is being restored together with the attachment only it used.
#[test]
fn restoring_from_the_history_inside_a_tracked_edit_can_find_the_attachment_gone() {
    let (mut db, entry, old) = entry_to_restore_from_history();

    let mut entry_mut = db.entry_mut(entry).unwrap();
    let mut tracked = entry_mut.track_changes();
    let result = tracked.add_attachment_shared("old.bin", old);

    assert_eq!(
        result.err().map(|e| e.to_string()),
        Some(format!("Attachment {old} not found"))
    );
    drop(tracked);
    drop(entry_mut);
    assert_eq!(db.num_attachments(), 0);
    assert!(db.entry(entry).unwrap().attachment_by_name("old.bin").is_none());
}

/// The shared reference added to the current entry before the tracked edit starts keeps the
/// attachment alive when the version is pruned.
#[test]
fn adding_the_shared_reference_before_the_tracked_edit_restores_the_attachment() {
    let (mut db, entry, old) = entry_to_restore_from_history();

    db.entry_mut(entry)
        .unwrap()
        .add_attachment_shared("old.bin", old)
        .unwrap();
    db.entry_mut(entry)
        .unwrap()
        .edit_tracking(|e| e.set_unprotected(fields::NOTES, "restored"));

    assert_eq!(db.num_attachments(), 1);
    let entry_ref = db.entry(entry).unwrap();
    assert_eq!(data(&entry_ref, "old.bin"), Some(blob(5)));
    assert_eq!(entry_ref.history.as_ref().unwrap().get_entries().len(), 1);
    drop(entry_ref);

    let reopened = reopen(&save(&db));
    assert_eq!(data(&reopened.entry(entry).unwrap(), "old.bin"), Some(blob(5)));
}
