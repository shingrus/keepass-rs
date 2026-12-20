use crate::db::Entry;

/// An entry's history: its old versions, **oldest first**.
///
/// This is the order KeePass 2 and KeePassXC keep in a file (a new version is appended at the
/// end, and the limits `HistoryMaxItems` and `HistoryMaxSize` of the database's
/// [Meta][crate::db::Meta] are enforced by removing the oldest versions: the ones with the
/// smallest last modification time). The history is written in the order it has, and read in the
/// order of the file: files of other clients, and of this library before it kept the history
/// oldest first, may have it newest first, and nothing reorders it on its way.
#[derive(Debug, Default, Eq, PartialEq, Clone)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct History {
    pub(crate) entries: Vec<Entry>,
}

impl History {
    /// Add a new entry to the history, as its most recent version (at the end).
    ///
    /// This does not enforce the limits of the database's [Meta][crate::db::Meta]
    /// (`history_max_items` and `history_max_size`): a history knows nothing of the database.
    /// Recording a version through [EntryMut::track_changes][crate::db::EntryMut::track_changes]
    /// (or [edit_tracking][crate::db::EntryMut::edit_tracking]) does enforce them.
    pub fn add_entry(&mut self, mut entry: Entry) {
        // DISCUSS: should we make sure that the last modification time is not the same
        // or older than the entry at the end of the history?

        // Remove the history from the new history entry to avoid having
        // an exponential number of history entries.
        entry.history.take();

        self.entries.push(entry);
    }

    /// Get the history entries, oldest first.
    pub fn get_entries(&self) -> &Vec<Entry> {
        &self.entries
    }

    /// The most recent old version of the entry: the one with the greatest last modification
    /// time, wherever it is in the history, so it is right for a history that is not oldest first
    /// (as files of other clients, and of this library before it kept them oldest first, may have
    /// it newest first).
    ///
    /// Of several versions with the greatest time, the one later in the history. A version without
    /// a time counts as older than any version with one, so when no version has a time, the result
    /// is the last one of the history. `None` for an empty history.
    pub fn latest(&self) -> Option<&Entry> {
        // (`max_by_key` returns the last of several equal maxima, and `None` is below any `Some`)
        self.entries.iter().max_by_key(|v| v.times.last_modification)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::collections::HashSet;

    use super::History;
    use crate::{
        db::{
            fields, AutoType, AutoTypeAssociation, CustomDataItem, CustomDataValue, Entry, EntryId, Icon, Value,
        },
        Database,
    };

    /// A fixed point in time, `secs` seconds after the epoch.
    fn at(secs: i64) -> chrono::NaiveDateTime {
        chrono::DateTime::from_timestamp(secs, 0).unwrap().naive_utc()
    }

    /// A database with one entry with the title "v0", edited `edits` times with edit tracking
    /// (titles "v1", "v2", ...); the version "vN" was saved at `at(N)`. The limits of the
    /// history are set before the edits.
    fn edited(edits: i64, max_items: Option<isize>, max_size: Option<isize>) -> (Database, EntryId) {
        let mut db = Database::new();
        db.meta.history_max_items = max_items;
        db.meta.history_max_size = max_size;
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| e.set_unprotected(fields::TITLE, "v0"))
            .id();
        for i in 1..=edits {
            let mut entry = db.entry_mut(id).unwrap();
            entry.times.last_modification = Some(at(i - 1));
            entry.edit_tracking(|e| e.set_unprotected(fields::TITLE, format!("v{}", i)));
        }
        db.assert_refs_consistent();
        (db, id)
    }

    fn titles(db: &Database, id: EntryId) -> Vec<String> {
        let entry = db.entry(id).unwrap();
        entry
            .history
            .as_ref()
            .unwrap()
            .get_entries()
            .iter()
            .map(|v| v.get(fields::TITLE).unwrap().to_string())
            .collect()
    }

    #[test]
    fn add_entry_appends_and_latest_is_the_last_version() {
        let mut db = Database::new();
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        let id = entry.id();
        let mut history = History::default();
        assert!(history.latest().is_none());

        for title in ["one", "two", "three"] {
            entry.set_unprotected(fields::TITLE, title);
            let mut version = entry.clone();
            // the history of a version is dropped, however many it had
            version.history = Some(History::default());
            history.add_entry(version);
        }

        let titles: Vec<_> = history
            .get_entries()
            .iter()
            .map(|e| e.get(fields::TITLE))
            .collect();
        assert_eq!(titles, [Some("one"), Some("two"), Some("three")]);
        assert_eq!(history.latest().unwrap().get(fields::TITLE), Some("three"));
        assert!(history.get_entries().iter().all(|e| e.history.is_none()));
        assert_eq!(history.latest().unwrap().id(), id);
    }

    /// After n tracked edits, the history is the versions before them, oldest first
    #[test]
    fn tracked_edits_are_appended_oldest_first() {
        let (db, id) = edited(5, None, None);
        assert_eq!(titles(&db, id), ["v0", "v1", "v2", "v3", "v4"]);
        assert_eq!(db.entry(id).unwrap().get(fields::TITLE), Some("v5"));

        // the times of the versions only grow
        let entry = db.entry(id).unwrap();
        let history = entry.history.as_ref().unwrap();
        let times: Vec<_> = history
            .get_entries()
            .iter()
            .map(|v| v.times.last_modification)
            .collect();
        assert!(times.windows(2).all(|w| w[0] < w[1]), "{:?}", times);
        assert_eq!(history.latest().unwrap().get(fields::TITLE), Some("v4"));

        // and historical(i) is the i-th of them
        for i in 0..5 {
            assert_eq!(
                entry.historical(i).unwrap().get(fields::TITLE),
                Some(format!("v{}", i).as_str())
            );
        }
        assert!(entry.historical(5).is_none());
    }

    /// The number of versions is limited by removing the oldest ones.
    #[test]
    fn max_items_removes_the_oldest_versions() {
        for (limit, expected) in [
            (Some(0), vec![]),
            (Some(1), vec!["v4"]),
            (Some(3), vec!["v2", "v3", "v4"]),
            (Some(5), vec!["v0", "v1", "v2", "v3", "v4"]),
            (Some(100), vec!["v0", "v1", "v2", "v3", "v4"]),
            // negative: no limit, as in KeePass
            (Some(-1), vec!["v0", "v1", "v2", "v3", "v4"]),
            (Some(isize::MIN), vec!["v0", "v1", "v2", "v3", "v4"]),
            // missing: no limit
            (None, vec!["v0", "v1", "v2", "v3", "v4"]),
        ] {
            let (db, id) = edited(5, limit, None);
            assert_eq!(titles(&db, id), expected, "limit {:?}", limit);
            assert_eq!(db.entry(id).unwrap().get(fields::TITLE), Some("v5"));
        }
    }

    /// The limit is not applied to a history that is there already (opening and saving a file
    /// do not touch it), only when a version is added
    #[test]
    fn the_limits_apply_when_a_version_is_added_only() {
        let (mut db, id) = edited(5, None, None);
        db.meta.history_max_items = Some(2);
        assert_eq!(titles(&db, id).len(), 5);

        let mut entry = db.entry_mut(id).unwrap();
        entry.times.last_modification = Some(at(5));
        entry.edit_tracking(|e| e.set_unprotected(fields::TITLE, "v6"));
        assert_eq!(titles(&db, id), ["v4", "v5"]);
        db.assert_refs_consistent();
    }

    /// Every version of "Title" = "vN" is 5 + 2 bytes; the history is limited in size by
    /// removing the oldest versions.
    #[test]
    fn max_size_removes_the_oldest_versions() {
        for (limit, expected) in [
            // nothing fits
            (Some(0), vec![]),
            (Some(6), vec![]),
            // exactly one, two, three versions fit
            (Some(7), vec!["v4"]),
            (Some(13), vec!["v4"]),
            (Some(14), vec!["v3", "v4"]),
            (Some(21), vec!["v2", "v3", "v4"]),
            (Some(35), vec!["v0", "v1", "v2", "v3", "v4"]),
            (Some(1_000_000), vec!["v0", "v1", "v2", "v3", "v4"]),
            (Some(-1), vec!["v0", "v1", "v2", "v3", "v4"]),
            (None, vec!["v0", "v1", "v2", "v3", "v4"]),
        ] {
            let (db, id) = edited(5, None, limit);
            assert_eq!(titles(&db, id), expected, "limit {:?}", limit);
        }
    }

    /// A database with an entry that had versions with notes of the given lengths ("Notes" is a
    /// field of 5 + length bytes, and the title one of 7); the last one is the entry itself.
    fn with_notes(notes: &[usize], max_size: isize) -> (Database, EntryId) {
        let mut db = Database::new();
        db.meta.history_max_size = Some(max_size);
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected(fields::TITLE, "v0");
                if notes[0] > 0 {
                    e.set_unprotected(fields::NOTES, "x".repeat(notes[0]));
                }
            })
            .id();
        for (i, len) in notes.iter().enumerate().skip(1) {
            let mut entry = db.entry_mut(id).unwrap();
            entry.times.last_modification = Some(at(i as i64 - 1));
            entry.edit_tracking(|e| {
                e.set_unprotected(fields::TITLE, format!("v{}", i));
                e.fields.shift_remove(fields::NOTES);
                if *len > 0 {
                    e.set_unprotected(fields::NOTES, "x".repeat(*len));
                }
            });
        }
        (db, id)
    }

    /// The oldest versions go, however large they are, and not the largest ones
    #[test]
    fn max_size_removes_from_the_front_not_the_largest() {
        // the sizes of the versions in the history: 7, 7, 112, 7 (v4 is the entry)
        let notes = [0, 0, 100, 0, 0];
        for (limit, expected) in [
            (133, vec!["v0", "v1", "v2", "v3"]),
            (132, vec!["v1", "v2", "v3"]),
            (126, vec!["v1", "v2", "v3"]),
            (125, vec!["v2", "v3"]),
            (119, vec!["v2", "v3"]),
            // the large one goes with the older ones before it, and the newest stays
            (118, vec!["v3"]),
            (112, vec!["v3"]),
            (7, vec!["v3"]),
            (6, vec![]),
        ] {
            let (db, id) = with_notes(&notes, limit);
            assert_eq!(titles(&db, id), expected, "limit {}", limit);
            db.assert_refs_consistent();
        }

        // a newest version that is larger than the limit goes too, and so does the whole history
        let (db, id) = with_notes(&[0, 0, 0, 100, 0], 50);
        assert_eq!(titles(&db, id), Vec::<String>::new());
        let (db, id) = with_notes(&[0, 0, 0, 100, 0], 112);
        assert_eq!(titles(&db, id), ["v3"]);
    }

    /// The size is counted in bytes of UTF-8, as KeePassXC 2.7 counts it: fields, attachments
    /// (name and data), tags, Auto-Type associations and custom data (key and value), but not the
    /// URL override and the default Auto-Type sequence.
    #[test]
    fn the_size_of_a_version_counts_what_keepassxc_counts() {
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        {
            let mut entry = db.entry_mut(id).unwrap();
            entry.set_unprotected("Title", "é€"); // 5 + 2 + 3 bytes
            entry.set_protected("Password", "secret"); // 8 + 6
            entry.tags = vec!["tag".to_string(), "ä".to_string()]; // 3 + 2
            entry.override_url = Some("https://x".to_string()); // not counted
            entry.autotype = Some(AutoType {
                default_sequence: Some("{USERNAME}".to_string()), // not counted
                associations: vec![AutoTypeAssociation {
                    window: "win".to_string(),   // 3
                    sequence: "seq".to_string(), // 3
                }],
                ..Default::default()
            });
            entry.add_attachment("a.bin", Value::protected(vec![0u8; 100])); // 5 + 100
            entry.custom_data.insert(
                "k1".to_string(), // 2 + 5
                CustomDataItem {
                    value: Some(CustomDataValue::String("value".to_string())),
                    last_modification_time: Some(at(5)),
                },
            );
            entry.custom_data.insert(
                "bin".to_string(), // 3 + 4
                CustomDataItem {
                    value: Some(CustomDataValue::Binary(vec![1, 2, 3, 4])),
                    last_modification_time: None,
                },
            );
            entry.custom_data.insert(
                "nov".to_string(), // 3, no value
                CustomDataItem::default(),
            );
            // the icon, the colors, the times and the quality check are not counted either
            entry.set_icon_builtin(3);
            entry.quality_check = false;
        }
        let entry = db.entries.get(&id).unwrap().clone();
        let expected = (10 + 14) + 5 + 6 + 105 + (7 + 7 + 3);
        assert_eq!(db.history_version_size(&entry), expected);

        // the override URL and the default sequence count nothing, whatever they are
        let mut other = entry.clone();
        other.override_url = None;
        other.autotype.as_mut().unwrap().default_sequence = None;
        assert_eq!(db.history_version_size(&other), expected);
        other.override_url = Some("x".repeat(1000));
        other.autotype.as_mut().unwrap().default_sequence = Some("y".repeat(1000));
        assert_eq!(db.history_version_size(&other), expected);

        // an attachment is counted in every version that has it
        let mut second = entry.clone();
        second.tags.clear();
        assert_eq!(db.history_version_size(&second), expected - 5);

        // a reference to an attachment the database does not have counts its name only
        let mut dangling = entry.clone();
        dangling
            .attachments
            .insert("gone".to_string(), crate::db::AttachmentId::new(1234));
        assert_eq!(db.history_version_size(&dangling), expected + 4);
    }

    /// A version of the entry for each of (title, time, length of the notes), with no history.
    fn versions_of(db: &Database, id: EntryId, versions: &[(&str, Option<i64>, usize)]) -> Vec<Entry> {
        versions
            .iter()
            .map(|&(title, secs, notes)| {
                let mut v = db.entries.get(&id).unwrap().clone();
                v.history = None;
                v.fields
                    .insert(fields::TITLE.to_string(), Value::unprotected(title));
                if notes > 0 {
                    v.fields
                        .insert(fields::NOTES.to_string(), Value::unprotected("x".repeat(notes)));
                }
                v.times.last_modification = secs.map(at);
                v
            })
            .collect()
    }

    /// A database whose entry (titled "cu", modified at `cur_secs`) has the given versions as
    /// its history, in the order given (whatever it is: files of other clients, and of this
    /// library as it was, have it newest first). Then the entry is edited with edit tracking,
    /// which files "cu" as the newest version and applies the limits.
    fn filed_after(
        versions: &[(&str, Option<i64>, usize)],
        cur_secs: i64,
        max_items: Option<isize>,
        max_size: Option<isize>,
    ) -> (Database, EntryId) {
        let mut db = Database::new();
        db.meta.history_max_items = max_items;
        db.meta.history_max_size = max_size;
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| e.set_unprotected(fields::TITLE, "cu"))
            .id();
        let entries = versions_of(&db, id, versions);
        let entry = db.entries.get_mut(&id).unwrap();
        entry.times.last_modification = Some(at(cur_secs));
        entry.history = Some(History { entries });

        let mut entry = db.entry_mut(id).unwrap();
        entry.edit_tracking(|e| e.set_unprotected(fields::TITLE, "edited"));
        db.assert_refs_consistent();
        (db, id)
    }

    const NEWEST_FIRST: [(&str, Option<i64>, usize); 3] =
        [("v3", Some(30), 0), ("v2", Some(20), 0), ("v1", Some(10), 0)];
    const MIXED: [(&str, Option<i64>, usize); 4] = [
        ("v2", Some(20), 0),
        ("v4", Some(40), 0),
        ("v1", Some(10), 0),
        ("v3", Some(30), 0),
    ];
    const UNTIMED: [(&str, Option<i64>, usize); 4] = [
        ("v2", Some(20), 0),
        ("u1", None, 0),
        ("v1", Some(10), 0),
        ("u2", None, 0),
    ];
    const TIES: [(&str, Option<i64>, usize); 3] = [("b", Some(10), 0), ("a", Some(10), 0), ("c", Some(20), 0)];

    /// A history that is newest first (as files of other clients and of this library as it was
    /// have it) loses its oldest versions, not the ones at its front; the versions that are left
    /// are not reordered.
    #[test]
    fn max_items_removes_the_oldest_version_wherever_it_is() {
        for (versions, cur_secs, limit, expected) in [
            // the legacy order: the most recent old version is first
            (&NEWEST_FIRST[..], 40, 4, vec!["v3", "v2", "v1", "cu"]),
            (&NEWEST_FIRST[..], 40, 3, vec!["v3", "v2", "cu"]),
            (&NEWEST_FIRST[..], 40, 2, vec!["v3", "cu"]),
            (&NEWEST_FIRST[..], 40, 1, vec!["cu"]),
            (&NEWEST_FIRST[..], 40, 0, vec![]),
            // in no order at all
            (&MIXED[..], 50, 5, vec!["v2", "v4", "v1", "v3", "cu"]),
            (&MIXED[..], 50, 4, vec!["v2", "v4", "v3", "cu"]),
            (&MIXED[..], 50, 3, vec!["v4", "v3", "cu"]),
            (&MIXED[..], 50, 2, vec!["v4", "cu"]),
            // without a time: older than any version with one, the first of them first
            (&UNTIMED[..], 50, 4, vec!["v2", "v1", "u2", "cu"]),
            (&UNTIMED[..], 50, 3, vec!["v2", "v1", "cu"]),
            (&UNTIMED[..], 50, 2, vec!["v2", "cu"]),
            // the same time: the one that comes first in the history goes first
            (&TIES[..], 30, 3, vec!["a", "c", "cu"]),
            (&TIES[..], 30, 2, vec!["c", "cu"]),
        ] {
            let (db, id) = filed_after(versions, cur_secs, Some(limit), None);
            assert_eq!(titles(&db, id), expected, "{:?} limit {}", versions, limit);
            assert_eq!(db.entry(id).unwrap().get(fields::TITLE), Some("edited"));
        }
    }

    /// The same for the limit of the size: the oldest versions go first, not the first or the
    /// largest ones.
    #[test]
    fn max_size_removes_the_oldest_version_wherever_it_is() {
        // every version "Title" = "vN" is 7 bytes
        for (versions, cur_secs, limit, expected) in [
            (&NEWEST_FIRST[..], 40, 28, vec!["v3", "v2", "v1", "cu"]),
            (&NEWEST_FIRST[..], 40, 27, vec!["v3", "v2", "cu"]),
            (&NEWEST_FIRST[..], 40, 21, vec!["v3", "v2", "cu"]),
            (&NEWEST_FIRST[..], 40, 20, vec!["v3", "cu"]),
            (&NEWEST_FIRST[..], 40, 14, vec!["v3", "cu"]),
            (&NEWEST_FIRST[..], 40, 13, vec!["cu"]),
            (&NEWEST_FIRST[..], 40, 7, vec!["cu"]),
            (&NEWEST_FIRST[..], 40, 6, vec![]),
            (&MIXED[..], 50, 28, vec!["v2", "v4", "v3", "cu"]),
            (&MIXED[..], 50, 21, vec!["v4", "v3", "cu"]),
            (&MIXED[..], 50, 35, vec!["v2", "v4", "v1", "v3", "cu"]),
            (&MIXED[..], 50, 14, vec!["v4", "cu"]),
            (&UNTIMED[..], 50, 28, vec!["v2", "v1", "u2", "cu"]),
            (&UNTIMED[..], 50, 21, vec!["v2", "v1", "cu"]),
            (&UNTIMED[..], 50, 14, vec!["v2", "cu"]),
            (&TIES[..], 30, 21, vec!["a", "c", "cu"]),
        ] {
            let (db, id) = filed_after(versions, cur_secs, None, Some(limit));
            assert_eq!(titles(&db, id), expected, "{:?} limit {}", versions, limit);
        }

        // the sizes are 7, 112 (a large one in the middle), 7 and 7, newest first
        let large = [("v3", Some(30), 0), ("v2", Some(20), 100), ("v1", Some(10), 0)];
        for (limit, expected) in [
            (133, vec!["v3", "v2", "v1", "cu"]),
            (132, vec!["v3", "v2", "cu"]),
            (126, vec!["v3", "v2", "cu"]),
            // the large one goes with the older ones before it, and the newer ones stay
            (125, vec!["v3", "cu"]),
            (14, vec!["v3", "cu"]),
            (13, vec!["cu"]),
        ] {
            let (db, id) = filed_after(&large, 40, None, Some(limit));
            assert_eq!(titles(&db, id), expected, "limit {}", limit);
        }
    }

    /// Both limits at once, on a history that is newest first
    #[test]
    fn both_limits_remove_the_oldest_versions() {
        // the items first (4 versions to 3: v1 goes), then the size (v2 goes)
        let (db, id) = filed_after(&NEWEST_FIRST, 40, Some(3), Some(20));
        assert_eq!(titles(&db, id), ["v3", "cu"]);
        let (db, id) = filed_after(&NEWEST_FIRST, 40, Some(2), Some(1000));
        assert_eq!(titles(&db, id), ["v3", "cu"]);
    }

    /// The versions that the oldest-first rule leaves keep their attachments and custom icons,
    /// and the ones it takes lose them, whatever place they had in the history
    #[test]
    fn pruning_a_legacy_history_keeps_the_back_references_right() {
        let mut db = Database::new();
        db.meta.history_max_items = Some(2);
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected(fields::TITLE, "v0");
                e.add_attachment("old.bin", Value::unprotected(b"old".to_vec()));
                e.set_icon_custom_new(vec![1]);
            })
            .id();
        let first_icon = match db.entry(id).unwrap().icon {
            Some(Icon::Custom(icon)) => icon,
            _ => panic!("no custom icon"),
        };
        let mut second_icon = None;
        for (i, replace) in [(0, true), (1, false)] {
            let mut entry = db.entry_mut(id).unwrap();
            entry.times.last_modification = Some(at(i));
            entry.edit_tracking(|e| {
                e.set_unprotected(fields::TITLE, format!("v{}", i + 1));
                if replace {
                    e.as_mut().remove_attachment_by_name("old.bin");
                    e.add_attachment("new.bin", Value::unprotected(b"new".to_vec()));
                    second_icon = Some(e.set_icon_custom_new(vec![2]).id());
                }
            });
        }
        let second_icon = second_icon.unwrap();
        // the history is [v0 (old.bin, the first icon) @0, v1 (new.bin, the second icon) @1]
        // and the entry is v2; the history is turned into the legacy order
        db.entries
            .get_mut(&id)
            .unwrap()
            .history
            .as_mut()
            .unwrap()
            .entries
            .reverse();
        db.remove_unused_attachments();
        assert_eq!(titles(&db, id), ["v1", "v0"]);
        db.assert_refs_consistent();

        // filing v2 makes three versions: the oldest, v0, goes
        let mut entry = db.entry_mut(id).unwrap();
        entry.times.last_modification = Some(at(2));
        entry.edit_tracking(|e| e.set_unprotected(fields::TITLE, "v3"));
        assert_eq!(titles(&db, id), ["v1", "v2"]);
        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 1);
        assert!(db.attachments.values().all(|a| a.data.get() == b"new"));
        let new = db.attachments.values().next().unwrap();
        assert_eq!(
            new.entries,
            vec![(id, None), (id, Some(0)), (id, Some(1))]
                .into_iter()
                .collect::<HashSet<_>>()
        );
        assert!(db.custom_icons[&first_icon].entries.is_empty());
        assert_eq!(
            db.custom_icons[&second_icon].entries,
            vec![(id, None), (id, Some(0)), (id, Some(1))]
                .into_iter()
                .collect::<HashSet<_>>()
        );
    }

    /// The latest version is the one with the greatest time, wherever it is in the history
    #[test]
    fn latest_is_the_version_with_the_greatest_modification_time() {
        fn latest(versions: &[(&str, Option<i64>, usize)]) -> Option<String> {
            let mut db = Database::new();
            let id = db.root_mut().add_entry().id();
            let history = History {
                entries: versions_of(&db, id, versions),
            };
            history
                .latest()
                .map(|v| v.get(fields::TITLE).unwrap().to_string())
        }

        assert_eq!(latest(&[]), None);
        // oldest first, newest first, in no order
        assert_eq!(
            latest(&[("v1", Some(10), 0), ("v2", Some(20), 0), ("v3", Some(30), 0)]).unwrap(),
            "v3"
        );
        assert_eq!(latest(&NEWEST_FIRST).unwrap(), "v3");
        assert_eq!(latest(&MIXED).unwrap(), "v4");
        // the same greatest time: the later one in the history
        assert_eq!(
            latest(&[
                ("a", Some(30), 0),
                ("b", Some(10), 0),
                ("c", Some(30), 0),
                ("d", Some(20), 0)
            ])
            .unwrap(),
            "c"
        );
        assert_eq!(latest(&[("a", Some(30), 0), ("b", Some(30), 0)]).unwrap(), "b");
        // a version without a time is older than any version with one
        assert_eq!(latest(&[("v1", Some(10), 0), ("u", None, 0)]).unwrap(), "v1");
        assert_eq!(
            latest(&[("u", None, 0), ("v1", Some(0), 0), ("u2", None, 0)]).unwrap(),
            "v1"
        );
        // and when none has a time, the last one of the history
        assert_eq!(
            latest(&[("u1", None, 0), ("u2", None, 0), ("u3", None, 0)]).unwrap(),
            "u3"
        );
        assert_eq!(latest(&[("only", None, 0)]).unwrap(), "only");
    }

    /// An attachment is counted against the limit, and so goes with the version that was its
    /// last user, but not while another version or the entry still uses it
    #[test]
    fn pruning_keeps_the_attachments_back_references_right() {
        let mut db = Database::new();
        db.meta.history_max_items = Some(2);
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected(fields::TITLE, "v0");
                // used by the oldest version only, and by nothing once it is gone
                e.add_attachment("old.bin", Value::unprotected(b"old".to_vec()));
                // used by every version, and the entry
                e.add_attachment("always.bin", Value::unprotected(b"always".to_vec()));
            })
            .id();
        let step = |db: &mut Database, secs: i64, edit: fn(&mut crate::db::EntryTrack<'_>)| {
            let mut entry = db.entry_mut(id).unwrap();
            entry.times.last_modification = Some(at(secs));
            entry.edit_tracking(edit);
            db.assert_refs_consistent();
        };
        // v0: old, always. v1 (the entry): always, new
        step(&mut db, 0, |e| {
            e.set_unprotected(fields::TITLE, "v1");
            e.as_mut().remove_attachment_by_name("old.bin");
            e.add_attachment("new.bin", Value::unprotected(b"new".to_vec()));
        });
        assert_eq!(db.num_attachments(), 3);
        assert_eq!(titles(&db, id), ["v0"]);

        // v1: always, new; the entry: always
        step(&mut db, 1, |e| {
            e.set_unprotected(fields::TITLE, "v2");
            e.as_mut().remove_attachment_by_name("new.bin");
        });
        assert_eq!(titles(&db, id), ["v0", "v1"]);
        assert_eq!(db.num_attachments(), 3);

        // the third version goes over the limit of two: v0, the only one with "old.bin", goes,
        // and so does that file; "new.bin" is used by v1, which is now the first
        step(&mut db, 2, |e| e.set_unprotected(fields::TITLE, "v3"));
        assert_eq!(titles(&db, id), ["v1", "v2"]);
        assert_eq!(db.num_attachments(), 2);
        let attachments: Vec<_> = db.attachments.values().collect();
        let new = attachments.iter().find(|a| a.data.get() == b"new").unwrap();
        assert_eq!(
            new.entries,
            vec![(id, Some(0))].into_iter().collect::<HashSet<_>>()
        );
        let always = attachments.iter().find(|a| a.data.get() == b"always").unwrap();
        assert_eq!(
            always.entries,
            vec![(id, None), (id, Some(0)), (id, Some(1))]
                .into_iter()
                .collect::<HashSet<_>>()
        );
        assert!(attachments.iter().all(|a| a.data.get() != b"old"));

        // v1 goes too: "new.bin" with it
        step(&mut db, 3, |e| e.set_unprotected(fields::TITLE, "v4"));
        assert_eq!(titles(&db, id), ["v2", "v3"]);
        assert_eq!(db.num_attachments(), 1);
    }

    /// The back-references of custom icons follow the versions that move to the front, and a
    /// version that goes does not leave one behind (an icon stays in the database, as it does
    /// when nothing uses it any more for another reason)
    #[test]
    fn pruning_keeps_the_custom_icons_back_references_right() {
        let mut db = Database::new();
        db.meta.history_max_items = Some(2);
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected(fields::TITLE, "v0");
                e.set_icon_custom_new(vec![1]);
            })
            .id();
        let first_icon = match db.entry(id).unwrap().icon {
            Some(Icon::Custom(icon)) => icon,
            _ => panic!("no custom icon"),
        };
        db.assert_refs_consistent();
        assert_eq!(
            db.custom_icons[&first_icon].entries,
            vec![(id, None)].into_iter().collect::<HashSet<_>>()
        );

        let mut second_icon = None;
        for (i, new_icon) in [(1, Some(vec![2u8])), (2, None), (3, None)] {
            let mut entry = db.entry_mut(id).unwrap();
            entry.times.last_modification = Some(at(i));
            entry.edit_tracking(|e| {
                e.set_unprotected(fields::TITLE, format!("v{}", i));
                if let Some(data) = new_icon {
                    second_icon = Some(e.set_icon_custom_new(data).id());
                }
            });
            db.assert_refs_consistent();
        }
        let second_icon = second_icon.unwrap();

        // v0 (first icon), v1 (second icon) and v2 (second icon) were filed; the entry is v3
        // with the second icon: v0 is gone with the last reference to the first icon
        assert_eq!(titles(&db, id), ["v1", "v2"]);
        assert_eq!(db.num_custom_icons(), 2);
        assert!(db.custom_icons[&first_icon].entries.is_empty());
        assert_eq!(
            db.custom_icons[&second_icon].entries,
            vec![(id, None), (id, Some(0)), (id, Some(1))]
                .into_iter()
                .collect::<HashSet<_>>()
        );
    }
}
