//! Characters XML 1.0 cannot hold are left out when a database is written.
#![cfg(feature = "save_kdbx4")]
#![forbid(unsafe_code)]
#![allow(missing_docs, clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::HashSet;

use keepass::{
    db::{
        fields, CustomDataItem, CustomDataValue, Database, DatabaseSaveError, EntryId, GroupId, NameKind,
        NameLocation, Value,
    },
    DatabaseKey,
};
use rand::{rngs::StdRng, RngExt, SeedableRng};

/// Every character XML 1.0 cannot hold.
fn forbidden() -> Vec<char> {
    let mut chars: Vec<char> = (0u32..0x20)
        .filter(|c| ![0x9, 0xA, 0xD].contains(c))
        .filter_map(char::from_u32)
        .collect();
    chars.extend(['\u{FFFE}', '\u{FFFF}']);
    chars
}

/// Characters XML 1.0 can hold, which are not letters: they must come back as they were.
const ALLOWED: &str = "\t\n\r\u{85}\u{7F}\u{D7FF}\u{E000}\u{FFFD}\u{1F600}\u{10FFFF}";

fn key() -> DatabaseKey {
    DatabaseKey::new().with_password(common::DEMO_PASSWORD)
}

fn save_and_reopen(db: &Database) -> Database {
    let mut db = db.clone();
    db.config.kdf_config = common::fast_aes_kdf();
    let bytes = common::save_to_vec(&db, key());
    Database::open(&mut bytes.as_slice(), key()).expect("reopen")
}

/// A database with `text` in the database name, a group name, and the title, notes, tag and the
/// name of a custom field of an entry.
fn database_with(text: &str) -> (Database, GroupId, EntryId) {
    let mut db = Database::new();
    db.meta.database_name = Some(format!("db-{text}-end"));
    let group = db
        .root_mut()
        .add_group()
        .edit(|g| g.name = format!("group-{text}-end"))
        .id();
    let entry = db
        .group_mut(group)
        .unwrap()
        .add_entry()
        .edit(|e| {
            e.set_unprotected(fields::TITLE, format!("title-{text}-end"));
            e.set_unprotected(fields::NOTES, format!("notes-{text}-end"));
            e.set_unprotected(format!("field-{text}-end"), "value");
            // a tab separates tags
            e.tags.push(format!("tag-{}-end", text.replace('\t', "")));
        })
        .id();
    (db, group, entry)
}

fn check_clean(db: &Database, group: GroupId, entry: EntryId, expected: &str) {
    assert_eq!(
        db.meta.database_name.as_deref(),
        Some(format!("db-{expected}-end").as_str())
    );
    assert_eq!(db.group(group).unwrap().name, format!("group-{expected}-end"));
    let entry = db.entry(entry).unwrap();
    assert_eq!(
        entry.get(fields::TITLE),
        Some(format!("title-{expected}-end").as_str())
    );
    assert_eq!(
        entry.get(fields::NOTES),
        Some(format!("notes-{expected}-end").as_str())
    );
    assert_eq!(entry.get(&format!("field-{expected}-end")), Some("value"));
    assert_eq!(
        entry.tags,
        vec![format!("tag-{}-end", expected.replace('\t', ""))]
    );
}

#[test]
fn every_forbidden_character_is_left_out_of_the_text_that_is_written() {
    for c in forbidden() {
        let (db, group, entry) = database_with(&c.to_string());
        let reopened = save_and_reopen(&db);
        check_clean(&reopened, group, entry, "");
    }
}

#[test]
fn all_forbidden_characters_together_are_left_out_and_the_rest_of_the_text_stays() {
    let mixed: String = forbidden().iter().flat_map(|c| ['a', *c, 'b']).collect();
    let (db, group, entry) = database_with(&mixed);

    let reopened = save_and_reopen(&db);

    check_clean(&reopened, group, entry, &"ab".repeat(forbidden().len()));
}

#[test]
fn allowed_characters_are_written_unchanged() {
    let (db, group, entry) = database_with(ALLOWED);

    let reopened = save_and_reopen(&db);

    check_clean(&reopened, group, entry, ALLOWED);
}

#[test]
fn the_document_has_no_forbidden_character() {
    let mixed: String = forbidden().iter().collect();
    let (db, _, _) = database_with(&mixed);
    let mut db = db;
    db.config.kdf_config = common::fast_aes_kdf();
    let bytes = common::save_to_vec(&db, key());

    let xml = Database::get_xml(&mut bytes.as_slice(), key()).expect("xml");
    let xml = String::from_utf8(xml).expect("utf-8");

    assert!(xml.contains("<Name>group--end</Name>"), "{}", xml);
    assert!(!xml.chars().any(|c| forbidden().contains(&c)));
}

#[test]
fn protected_values_keep_every_character() {
    let text: String = forbidden()
        .iter()
        .chain(ALLOWED.chars().collect::<Vec<_>>().iter())
        .collect();
    let mut db = Database::new();
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_protected(fields::PASSWORD, text.clone());
            e.set_protected("secret field", text.clone());
        })
        .id();

    let reopened = save_and_reopen(&db);

    let entry = reopened.entry(entry).unwrap();
    assert_eq!(entry.get(fields::PASSWORD), Some(text.as_str()));
    assert_eq!(entry.get("secret field"), Some(text.as_str()));
}

fn string_item(value: &str) -> CustomDataItem {
    CustomDataItem {
        value: Some(CustomDataValue::String(value.into())),
        last_modification_time: None,
    }
}

#[test]
fn history_versions_and_custom_data_are_cleaned_too() {
    let (mut db, _, entry) = database_with("");
    // what the version in the history will hold: a forbidden character in a field value, a field
    // name, an attachment name, and the key and value of custom data
    db.entry_mut(entry).unwrap().edit(|e| {
        e.set_unprotected(fields::NOTES, "before\u{1}");
        e.set_unprotected("old\u{4}field", "old\u{5}value");
        e.add_attachment("old\u{6}.bin", Value::unprotected(vec![1, 2, 3]));
        e.custom_data
            .insert("old\u{7}key".to_string(), string_item("old\u{8}data"));
    });
    db.entry_mut(entry).unwrap().edit_tracking(|e| {
        e.set_unprotected(fields::NOTES, "now\u{1}");
        e.custom_data
            .insert("key\u{2}".to_string(), string_item("value\u{3}"));
    });

    // the history version has the characters in memory, and the file does not
    let entry_ref = db.entry(entry).unwrap();
    let version = entry_ref.historical(0).unwrap();
    assert_eq!(version.get(fields::NOTES), Some("before\u{1}"));
    assert_eq!(version.get("old\u{4}field"), Some("old\u{5}value"));
    let reopened = save_and_reopen(&db);

    let entry = reopened.entry(entry).unwrap();
    assert_eq!(entry.get(fields::NOTES), Some("now"));
    assert_eq!(
        entry.custom_data["key"].value,
        Some(CustomDataValue::String("value".into()))
    );
    let version = entry.historical(0).unwrap();
    assert_eq!(version.get(fields::NOTES), Some("before"));
    assert_eq!(version.get("oldfield"), Some("oldvalue"));
    assert_eq!(
        version
            .attachment_by_name("old.bin")
            .map(|a| a.data.get().clone()),
        Some(vec![1, 2, 3])
    );
    assert_eq!(
        version.custom_data["oldkey"].value,
        Some(CustomDataValue::String("olddata".into()))
    );
    assert!(!version.custom_data.contains_key("old\u{7}key"));
}

/// Save without writing anywhere that matters: the error, and what was written (nothing) when it
/// is one.
fn save_result(db: &Database) -> (Result<(), DatabaseSaveError>, usize) {
    let mut db = db.clone();
    db.config.kdf_config = common::fast_aes_kdf();
    let mut out = Vec::new();
    let result = db.save(&mut out, key());
    (result, out.len())
}

/// The save is refused, with nothing written, because two names of this kind in this place are the
/// same without the forbidden characters.
#[track_caller]
fn assert_collision(db: &Database, kind: NameKind, location: NameLocation, name: &str) {
    match save_result(db) {
        (
            Err(DatabaseSaveError::NameCollision {
                kind: k,
                location: l,
                name: n,
            }),
            written,
        ) => {
            assert_eq!((k, l, n.as_str()), (kind, location, name));
            assert_eq!(written, 0, "something was written");
        }
        (other, _) => panic!("expected a name collision, got {:?}", other),
    }
}

#[test]
fn a_custom_field_that_is_the_password_without_a_forbidden_character_is_refused() {
    let mut db = Database::new();
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_protected(fields::PASSWORD, "real-password");
            e.set_unprotected("Password\u{1}", "custom");
        })
        .id();

    assert_collision(&db, NameKind::Field, NameLocation::Entry(entry), "Password");
    // the database is as it was
    assert_eq!(
        db.entry(entry).unwrap().get(fields::PASSWORD),
        Some("real-password")
    );
}

#[test]
fn two_fields_that_are_the_same_without_forbidden_characters_are_refused() {
    let mut db = Database::new();
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected("a", "1");
            e.set_unprotected("a\u{1}", "2");
        })
        .id();

    assert_collision(&db, NameKind::Field, NameLocation::Entry(entry), "a");
}

#[test]
fn two_attachments_that_are_the_same_without_forbidden_characters_are_refused() {
    let mut db = Database::new();
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.add_attachment("f", Value::unprotected(vec![1]));
            e.add_attachment("f\u{1}", Value::unprotected(vec![2]));
        })
        .id();

    assert_collision(&db, NameKind::Attachment, NameLocation::Entry(entry), "f");
}

#[test]
fn two_custom_data_keys_that_are_the_same_without_forbidden_characters_are_refused() {
    let both = |custom_data: &mut std::collections::HashMap<String, CustomDataItem>| {
        custom_data.insert("k".into(), string_item("1"));
        custom_data.insert("k\u{1}".into(), string_item("2"));
    };

    let mut db = Database::new();
    let entry = db.root_mut().add_entry().edit(|e| both(&mut e.custom_data)).id();
    assert_collision(&db, NameKind::CustomDataKey, NameLocation::Entry(entry), "k");

    let mut db = Database::new();
    let group = db.root_mut().add_group().edit(|g| both(&mut g.custom_data)).id();
    assert_collision(&db, NameKind::CustomDataKey, NameLocation::Group(group), "k");

    let mut db = Database::new();
    both(&mut db.meta.custom_data);
    assert_collision(&db, NameKind::CustomDataKey, NameLocation::Meta, "k");
}

#[test]
fn a_collision_in_a_version_of_the_history_is_refused() {
    // the version that is filed has both names, the entry itself no longer has the second one
    let mut db = Database::new();
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected("a", "1");
            e.set_unprotected("a\u{2}", "2");
            e.add_attachment("f", Value::unprotected(vec![1]));
            e.add_attachment("f\u{3}", Value::unprotected(vec![2]));
            e.custom_data.insert("k".into(), string_item("1"));
            e.custom_data.insert("k\u{4}".into(), string_item("2"));
        })
        .id();
    db.entry_mut(entry).unwrap().edit_tracking(|e| {
        e.fields.shift_remove("a\u{2}");
        e.custom_data.remove("k\u{4}");
        e.as_mut().remove_attachment_by_name("f\u{3}");
    });
    let location = NameLocation::EntryHistory { entry, version: 0 };
    // the current version is fine, the old one has all three: one of them is reported
    match save_result(&db) {
        (
            Err(DatabaseSaveError::NameCollision {
                location: l, name, ..
            }),
            0,
        ) => {
            assert_eq!(l, location);
            assert!(["a", "f", "k"].contains(&name.as_str()), "{}", name);
        }
        (other, written) => panic!("expected a name collision, got {:?} ({} bytes)", other, written),
    }

    // each kind on its own
    let mut db = Database::new();
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected("a", "1");
            e.set_unprotected("a\u{2}", "2");
        })
        .id();
    db.entry_mut(entry).unwrap().edit_tracking(|e| {
        e.fields.shift_remove("a\u{2}");
    });
    assert_collision(
        &db,
        NameKind::Field,
        NameLocation::EntryHistory { entry, version: 0 },
        "a",
    );

    let mut db = Database::new();
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.add_attachment("f", Value::unprotected(vec![1]));
            e.add_attachment("f\u{3}", Value::unprotected(vec![2]));
        })
        .id();
    db.entry_mut(entry)
        .unwrap()
        .edit_tracking(|e| e.as_mut().remove_attachment_by_name("f\u{3}"));
    assert_collision(
        &db,
        NameKind::Attachment,
        NameLocation::EntryHistory { entry, version: 0 },
        "f",
    );

    let mut db = Database::new();
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.custom_data.insert("k".into(), string_item("1"));
            e.custom_data.insert("k\u{4}".into(), string_item("2"));
        })
        .id();
    db.entry_mut(entry).unwrap().edit_tracking(|e| {
        e.custom_data.remove("k\u{4}");
    });
    assert_collision(
        &db,
        NameKind::CustomDataKey,
        NameLocation::EntryHistory { entry, version: 0 },
        "k",
    );
}

#[test]
fn the_message_says_what_and_where_but_holds_no_value() {
    let mut db = Database::new();
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_protected(fields::PASSWORD, "real-password");
            e.set_unprotected("Password\u{1}", "custom-secret");
        })
        .id();

    let message = save_result(&db).0.unwrap_err().to_string();

    assert_eq!(
        message,
        format!(
            "Two field names of entry {entry} are the same once the characters XML 1.0 cannot hold are left out: \"Password\""
        )
    );
    assert!(!message.contains("real-password") && !message.contains("custom-secret"));
}

#[test]
fn names_with_forbidden_characters_that_do_not_collide_are_saved_without_them() {
    let mut db = Database::new();
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            // each of these is different from the others, with and without its character
            e.set_unprotected("a\u{1}", "1");
            e.set_unprotected("b", "2");
            e.set_unprotected("c\u{FFFF}d", "3");
            e.set_unprotected("cd\u{2}x", "4");
            e.add_attachment("f\u{1}.bin", Value::unprotected(vec![1]));
            e.add_attachment("g.bin", Value::unprotected(vec![2]));
            e.custom_data.insert("k\u{1}".into(), string_item("1"));
            e.custom_data.insert("l".into(), string_item("2"));
        })
        .id();
    db.meta.custom_data.insert("m\u{1}".into(), string_item("1"));
    db.meta.custom_data.insert("n".into(), string_item("2"));
    let group = db
        .root_mut()
        .add_group()
        .edit(|g| {
            g.custom_data.insert("p\u{1}".into(), string_item("1"));
            g.custom_data.insert("q".into(), string_item("2"));
        })
        .id();

    let reopened = save_and_reopen(&db);

    let entry = reopened.entry(entry).unwrap();
    assert_eq!(entry.get("a"), Some("1"));
    assert_eq!(entry.get("b"), Some("2"));
    assert_eq!(entry.get("cd"), Some("3"));
    assert_eq!(entry.get("cdx"), Some("4"));
    assert_eq!(
        entry.attachment_by_name("f.bin").map(|a| a.data.get().clone()),
        Some(vec![1])
    );
    assert!(entry.attachment_by_name("g.bin").is_some());
    assert!(entry.custom_data.contains_key("k") && entry.custom_data.contains_key("l"));
    assert!(reopened.meta.custom_data.contains_key("m") && reopened.meta.custom_data.contains_key("n"));
    let custom_data = &reopened.group(group).unwrap().custom_data;
    assert!(custom_data.contains_key("p") && custom_data.contains_key("q"));
}

#[test]
fn a_name_that_is_empty_without_its_forbidden_characters_is_refused_only_when_it_collides() {
    let mut db = Database::new();
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected("\u{1}", "1");
            e.set_unprotected("x", "2");
        })
        .id();
    assert!(save_result(&db).0.is_ok());

    db.entry_mut(entry).unwrap().set_unprotected("\u{2}", "3");
    assert_collision(&db, NameKind::Field, NameLocation::Entry(entry), "");
}

/// The place the names of one kind are held in, to test them all the same way.
#[derive(Clone, Copy, Debug)]
enum Place {
    Field,
    Attachment,
    EntryCustomData,
    GroupCustomData,
    MetaCustomData,
}

fn database_with_names(place: Place, names: &[String]) -> (Database, NameKind, NameLocation) {
    let mut db = Database::new();
    match place {
        Place::Field => {
            let entry = db.root_mut().add_entry().id();
            let mut e = db.entry_mut(entry).unwrap();
            for name in names {
                e.set_unprotected(name.clone(), "value");
            }
            drop(e);
            (db, NameKind::Field, NameLocation::Entry(entry))
        }
        Place::Attachment => {
            let entry = db.root_mut().add_entry().id();
            let mut e = db.entry_mut(entry).unwrap();
            for name in names {
                e.add_attachment(name.clone(), Value::unprotected(vec![1]));
            }
            drop(e);
            (db, NameKind::Attachment, NameLocation::Entry(entry))
        }
        Place::EntryCustomData => {
            let entry = db.root_mut().add_entry().id();
            let mut e = db.entry_mut(entry).unwrap();
            for name in names {
                e.custom_data.insert(name.clone(), string_item("value"));
            }
            drop(e);
            (db, NameKind::CustomDataKey, NameLocation::Entry(entry))
        }
        Place::GroupCustomData => {
            let group = db.root_mut().add_group().id();
            let mut g = db.group_mut(group).unwrap();
            for name in names {
                g.custom_data.insert(name.clone(), string_item("value"));
            }
            drop(g);
            (db, NameKind::CustomDataKey, NameLocation::Group(group))
        }
        Place::MetaCustomData => {
            for name in names {
                db.meta.custom_data.insert(name.clone(), string_item("value"));
            }
            (db, NameKind::CustomDataKey, NameLocation::Meta)
        }
    }
}

/// For random sets of names, with and without forbidden characters, saving fails exactly when two
/// of the names are equal once the forbidden characters are left out.
#[test]
fn saving_fails_exactly_when_two_names_are_equal_without_the_forbidden_characters() {
    let alphabet = [
        'a', 'b', 'c', '\u{1}', '\u{8}', '\u{FFFE}', '\u{FFFF}', '\u{1F}', 'é',
    ];
    let mut rng = StdRng::seed_from_u64(0x5eed_cafe);
    let mut collisions = 0;
    let mut saved = 0;

    for round in 0..400 {
        let place = [
            Place::Field,
            Place::Attachment,
            Place::EntryCustomData,
            Place::GroupCustomData,
            Place::MetaCustomData,
        ][round % 5];

        // a set of different names (the keys of a map are)
        let wanted = rng.random_range(1..=5);
        let mut names: Vec<String> = Vec::new();
        for _ in 0..wanted * 3 {
            let length = rng.random_range(0..=3);
            let name: String = (0..length)
                .map(|_| alphabet[rng.random_range(0..alphabet.len())])
                .collect();
            if !names.contains(&name) && names.len() < wanted {
                names.push(name);
            }
        }
        let stripped: Vec<String> = names
            .iter()
            .map(|n| n.chars().filter(|c| !forbidden().contains(c)).collect())
            .collect();
        let distinct: HashSet<&String> = stripped.iter().collect();
        let collides = distinct.len() < names.len();

        let (db, kind, location) = database_with_names(place, &names);
        match (save_result(&db), collides) {
            ((Ok(()), written), false) => {
                assert!(written > 0);
                saved += 1;
            }
            (
                (
                    Err(DatabaseSaveError::NameCollision {
                        kind: k,
                        location: l,
                        name,
                    }),
                    0,
                ),
                true,
            ) => {
                assert_eq!((k, l), (kind, location), "{place:?} {names:?}");
                // the name is one that two of the names have
                assert!(
                    stripped.iter().filter(|s| **s == name).count() >= 2,
                    "{:?} {:?} {:?}",
                    place,
                    names,
                    name
                );
                collisions += 1;
            }
            (other, collides) => panic!(
                "{:?} {:?}: collides {}, saving gave {:?}",
                place, names, collides, other
            ),
        }
    }

    // the test has seen both
    assert!(collisions > 20 && saved > 20, "{} {}", collisions, saved);
}
