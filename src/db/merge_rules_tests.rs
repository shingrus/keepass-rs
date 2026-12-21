#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Tests of the rules of `Database::merge`, one rule at a time, and a random property test.
//!
//! Every time is built explicitly (no sleeping): either with the test clock
//! (`Times::set_test_clock`) or by setting the fields of the times directly.

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::NaiveDateTime;
use uuid::Uuid;

use super::*;
use crate::config::{KdfConfig, OuterCipherConfig};
use crate::db::{fields, CustomDataItem, CustomDataValue, EntryRef, Icon, MemoryProtection, Value};

// ---- helpers -----------------------------------------------------------------------------------

const ROOT: u128 = 1;
const G1: u128 = 0x10;
const G11: u128 = 0x11;
const G2: u128 = 0x20;
const E1: u128 = 0x100;

/// A fixed point in time, `secs` seconds after the epoch.
fn at(secs: i64) -> NaiveDateTime {
    chrono::DateTime::from_timestamp(secs, 0).unwrap().naive_utc()
}

/// Run `f` with the clock of `Times::now()` fixed at `secs`.
fn clocked<R>(secs: i64, f: impl FnOnce() -> R) -> R {
    Times::set_test_clock(Some(at(secs)));
    let result = f();
    Times::set_test_clock(None);
    result
}

fn gid(n: u128) -> GroupId {
    GroupId::from_uuid(Uuid::from_u128(n))
}

fn eid(n: u128) -> EntryId {
    EntryId::from_uuid(Uuid::from_u128(n))
}

/// A database with the root group only (everything created at second 10).
fn new_db() -> Database {
    clocked(10, || Database::new_with_root_id(gid(ROOT)))
}

fn add_group(db: &mut Database, parent: u128, n: u128, secs: i64) {
    clocked(secs, || {
        db.group_mut(gid(parent))
            .unwrap()
            .add_group_with_id(gid(n))
            .unwrap()
            .edit(|g| g.name = format!("g{:x}", n));
    });
}

fn add_entry(db: &mut Database, parent: u128, n: u128, title: &str, secs: i64) {
    clocked(secs, || {
        db.group_mut(gid(parent))
            .unwrap()
            .add_entry_with_id(eid(n))
            .unwrap()
            .edit(|e| e.set_unprotected(fields::TITLE, title));
    });
}

/// root, with g1 (holding g11 and the entry E1 "base") and g2. All created at second 10.
fn standard() -> Database {
    let mut db = new_db();
    add_group(&mut db, ROOT, G1, 10);
    add_group(&mut db, G1, G11, 10);
    add_group(&mut db, ROOT, G2, 10);
    add_entry(&mut db, G1, E1, "base", 10);
    db
}

/// Edit the title of an entry with edit tracking, at `secs`.
fn edit(db: &mut Database, n: u128, title: &str, secs: i64) {
    clocked(secs, || {
        db.entry_mut(eid(n))
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::TITLE, title));
    });
}

fn move_entry(db: &mut Database, n: u128, to: u128, secs: i64) {
    clocked(secs, || {
        db.entry_mut(eid(n))
            .unwrap()
            .track_changes()
            .move_to(gid(to))
            .unwrap();
    });
}

fn move_group(db: &mut Database, n: u128, to: u128, secs: i64) {
    clocked(secs, || {
        db.group_mut(gid(n))
            .unwrap()
            .track_changes()
            .move_to(gid(to))
            .unwrap();
    });
}

fn entry(db: &Database, n: u128) -> &Entry {
    db.entries.get(&eid(n)).unwrap()
}

fn group(db: &Database, n: u128) -> &Group {
    db.groups.get(&gid(n)).unwrap()
}

fn title_of(entry: &Entry) -> String {
    entry.get(fields::TITLE).unwrap_or("").to_string()
}

fn title(db: &Database, n: u128) -> String {
    title_of(entry(db, n))
}

fn history_titles(db: &Database, n: u128) -> Vec<String> {
    entry(db, n)
        .history
        .as_ref()
        .map(|h| h.entries.iter().map(title_of).collect())
        .unwrap_or_default()
}

fn history_times(db: &Database, n: u128) -> Vec<Option<NaiveDateTime>> {
    entry(db, n)
        .history
        .as_ref()
        .map(|h| h.entries.iter().map(|v| v.times.last_modification).collect())
        .unwrap_or_default()
}

fn entry_events(log: &MergeLog, n: u128) -> Vec<MergeEventType> {
    let id = eid(n);
    log.events
        .iter()
        .filter(|e| matches!(&e.target, MergeEventTarget::Entry(x) if *x == id))
        .map(|e| e.event_type.clone())
        .collect()
}

fn group_events(log: &MergeLog, n: u128) -> Vec<MergeEventType> {
    let id = gid(n);
    log.events
        .iter()
        .filter(|e| matches!(&e.target, MergeEventTarget::Group(x) if *x == id))
        .map(|e| e.event_type.clone())
        .collect()
}

fn meta_events(log: &MergeLog) -> Vec<MetaField> {
    log.events
        .iter()
        .filter_map(|e| match &e.target {
            MergeEventTarget::Meta(field) => Some(field.clone()),
            _ => None,
        })
        .collect()
}

fn has_warning(log: &MergeLog, needle: &str) -> bool {
    log.warnings.iter().any(|w| w.contains(needle))
}

/// `dest.merge(source)` on a copy, with the references checked.
fn merged(dest: &Database, source: &Database) -> (Database, MergeLog) {
    let mut db = dest.clone();
    let log = db.merge(source).unwrap();
    db.assert_refs_consistent();
    (db, log)
}

/// Merging the same source again changes nothing, and reports nothing.
fn assert_stable(merged: &Database, source: &Database) {
    let mut again = merged.clone();
    let log = again.merge(source).unwrap();
    assert_eq!(log.events.len(), 0, "a second merge reported {:?}", log.events);
    assert!(again == *merged, "a second merge changed the database");
    again.assert_refs_consistent();
}

type Content = Vec<(String, Vec<u8>, bool)>;

/// The attachments of an entry or of a version of it, as name, bytes and protection, by name.
fn attachments_of(entry: EntryRef<'_>) -> Content {
    let mut items: Content = entry
        .attachments_named()
        .map(|(name, attachment)| {
            (
                name.to_string(),
                attachment.data.get().clone(),
                attachment.data.is_protected(),
            )
        })
        .collect();
    items.sort();
    items
}

fn current_attachments(db: &Database, n: u128) -> Content {
    attachments_of(db.entry(eid(n)).unwrap())
}

fn version_attachments(db: &Database, n: u128, index: usize) -> Content {
    attachments_of(db.entry(eid(n)).unwrap().historical(index).unwrap())
}

fn content(name: &str, data: &[u8], protected: bool) -> (String, Vec<u8>, bool) {
    (name.to_string(), data.to_vec(), protected)
}

#[derive(Debug, PartialEq)]
struct VersionSnap {
    fields: Vec<(String, String, bool)>,
    tags: Vec<String>,
    last_modification: Option<NaiveDateTime>,
    location_changed: Option<NaiveDateTime>,
    attachments: Content,
}

#[derive(Debug, PartialEq)]
struct EntrySnap {
    parent: GroupId,
    current: VersionSnap,
    history: Vec<VersionSnap>,
}

fn version_snap(db: &Database, entry: &Entry) -> VersionSnap {
    let mut attachments: Content = entry
        .attachments
        .iter()
        .map(|(name, id)| match db.attachments.get(id) {
            Some(a) => (name.clone(), a.data.get().clone(), a.data.is_protected()),
            None => (name.clone(), b"<missing>".to_vec(), false),
        })
        .collect();
    attachments.sort();
    VersionSnap {
        fields: entry
            .fields
            .iter()
            .map(|(k, v)| (k.clone(), v.get().clone(), v.is_protected()))
            .collect(),
        tags: entry.tags.clone(),
        last_modification: entry.times.last_modification,
        location_changed: entry.times.location_changed,
        attachments,
    }
}

/// Everything about the entries of a database that two merges in opposite directions must agree
/// on.
fn snapshot(db: &Database) -> BTreeMap<Uuid, EntrySnap> {
    db.entries
        .iter()
        .map(|(id, entry)| {
            let history = entry
                .history
                .as_ref()
                .map(|h| h.entries.iter().map(|v| version_snap(db, v)).collect())
                .unwrap_or_default();
            (
                id.uuid(),
                EntrySnap {
                    parent: entry.parent,
                    current: version_snap(db, entry),
                    history,
                },
            )
        })
        .collect()
}

/// The groups of a database: id, parent and name.
fn group_snapshot(db: &Database) -> BTreeMap<Uuid, (Option<Uuid>, String)> {
    db.groups
        .iter()
        .map(|(id, g)| (id.uuid(), (g.parent.map(|p| p.uuid()), g.name.clone())))
        .collect()
}

/// A.merge(B) and B.merge(A) give the same entries (with their histories) and groups. Returns
/// the first.
fn assert_converges(a: &Database, b: &Database) -> Database {
    let (ab, _) = merged(a, b);
    let (ba, _) = merged(b, a);
    assert_eq!(snapshot(&ab), snapshot(&ba), "entries differ with the direction");
    assert_eq!(
        group_snapshot(&ab),
        group_snapshot(&ba),
        "groups differ with the direction"
    );
    ab
}

/// The groups form a tree under the root that holds every group and entry once.
fn check_tree(db: &Database) -> Result<(), String> {
    for id in db.groups.keys() {
        let mut current = *id;
        let mut steps = 0;
        while current != db.root {
            let group = db.groups.get(&current).ok_or("a group is missing")?;
            let parent_id = group.parent.ok_or_else(|| format!("{} has no parent", current))?;
            let parent = db
                .groups
                .get(&parent_id)
                .ok_or_else(|| format!("the parent {} of {} does not exist", parent_id, current))?;
            if !parent.groups.contains(&current) {
                return Err(format!("{} does not list {} as a child", parent_id, current));
            }
            current = parent_id;
            steps += 1;
            if steps > db.groups.len() {
                return Err(format!("{} is in a cycle", id));
            }
        }
    }
    for (id, entry) in &db.entries {
        let parent = db
            .groups
            .get(&entry.parent)
            .ok_or_else(|| format!("the parent of entry {} does not exist", id))?;
        if !parent.entries.contains(id) {
            return Err(format!("{} does not list entry {}", entry.parent, id));
        }
    }
    let listed_entries: usize = db.groups.values().map(|g| g.entries.len()).sum();
    let listed_groups: usize = db.groups.values().map(|g| g.groups.len()).sum();
    if listed_entries != db.entries.len() {
        return Err("a group lists an entry that does not exist, or twice".to_string());
    }
    if listed_groups + 1 != db.groups.len() {
        return Err("a group lists a group that does not exist, or twice".to_string());
    }
    if groups_in_order(db).len() != db.groups.len() {
        return Err("a group cannot be reached from the root".to_string());
    }
    Ok(())
}

// ---- 1. entries changed on both sides ---------------------------------------------------------

/// Two databases from one base (E1 "base" at 10): the first edited E1 to "A" at `ta`, the second to
/// "B" at `tb`.
fn divergent(ta: i64, tb: i64) -> (Database, Database) {
    let base = standard();
    let mut a = base.clone();
    let mut b = base;
    edit(&mut a, E1, "A", ta);
    edit(&mut b, E1, "B", tb);
    (a, b)
}

/// An entry changed on both sides: the version with the newer modification time is the entry
/// now, the version it replaced is filed in the history once, and the event is a conflict that
/// says the destination's version was not kept.
#[test]
fn conflict_source_newer_replaces_destination_and_files_it() {
    let (a, b) = divergent(100, 200);
    let (m, log) = merged(&a, &b);
    assert_eq!(title(&m, E1), "B");
    assert_eq!(entry(&m, E1).times.last_modification, Some(at(200)));
    assert_eq!(history_titles(&m, E1), ["base", "A"]);
    assert_eq!(history_times(&m, E1), [Some(at(10)), Some(at(100))]);
    let events = entry_events(&log, E1);
    assert!(
        matches!(
            events.as_slice(),
            [MergeEventType::Conflict {
                kept_destination: false
            }]
        ),
        "{:?}",
        events
    );
    assert_eq!(log.events.len(), 1, "{:?}", log.events);
    assert_stable(&m, &b);
}

/// An entry changed on both sides, the destination newer: it stays, the source's version is
/// filed in the history once, and the event says the destination's version was kept.
#[test]
fn conflict_destination_newer_stays_and_files_the_source() {
    let (a, b) = divergent(100, 200);
    let (m, log) = merged(&b, &a);
    assert_eq!(title(&m, E1), "B");
    assert_eq!(history_titles(&m, E1), ["base", "A"]);
    let events = entry_events(&log, E1);
    assert!(
        matches!(
            events.as_slice(),
            [MergeEventType::Conflict {
                kept_destination: true
            }]
        ),
        "{:?}",
        events
    );
    assert_eq!(log.events.len(), 1, "{:?}", log.events);
    assert_stable(&m, &a);
}

/// The same conflict with the times the other way round: the value of `kept_destination` follows
/// the winner, not the side.
#[test]
fn conflict_event_follows_the_winner_in_both_directions() {
    let (a, b) = divergent(300, 200);
    let (m, log) = merged(&a, &b);
    assert_eq!(title(&m, E1), "A");
    assert_eq!(history_titles(&m, E1), ["base", "B"]);
    assert!(matches!(
        entry_events(&log, E1).as_slice(),
        [MergeEventType::Conflict {
            kept_destination: true
        }]
    ));
    let (m, log) = merged(&b, &a);
    assert_eq!(title(&m, E1), "A");
    assert_eq!(history_titles(&m, E1), ["base", "B"]);
    assert!(matches!(
        entry_events(&log, E1).as_slice(),
        [MergeEventType::Conflict {
            kept_destination: false
        }]
    ));
}

/// The destination just lacks later edits (the source's history already holds the destination's
/// current version): that is no conflict. The source's version replaces ours as an update, and
/// the histories are united without the shared version twice.
#[test]
fn fast_forward_is_an_update_not_a_conflict() {
    let base = standard();
    let a = base.clone();
    let mut b = base;
    edit(&mut b, E1, "B1", 100);
    edit(&mut b, E1, "B2", 200);

    let (m, log) = merged(&a, &b);
    assert_eq!(title(&m, E1), "B2");
    assert_eq!(history_titles(&m, E1), ["base", "B1"]);
    let events = entry_events(&log, E1);
    assert!(
        matches!(events.as_slice(), [MergeEventType::Updated]),
        "{:?}",
        events
    );
    assert_eq!(log.events.len(), 1, "{:?}", log.events);
    assert_stable(&m, &b);
}

/// A destination that is newer than an older version of the source (which its history holds)
/// gets no event, and nothing changes.
#[test]
fn destination_newer_than_an_older_source_version_has_no_event() {
    let base = standard();
    let a = base.clone();
    let mut b = base;
    edit(&mut b, E1, "B1", 100);
    edit(&mut b, E1, "B2", 200);

    let (m, log) = merged(&b, &a);
    assert_eq!(log.events.len(), 0, "{:?}", log.events);
    assert!(m == b, "the database changed");
    assert_stable(&m, &a);
}

// ---- 2. equal times ---------------------------------------------------------------------------

/// Different content with the same modification time: the destination's version stays current,
/// the source's is filed in the history, a warning is logged, and the event is a conflict that
/// kept the destination's version.
#[test]
fn equal_times_keep_the_destination_and_file_the_source() {
    let (a, b) = divergent(100, 100);
    let (m, log) = merged(&a, &b);
    assert_eq!(title(&m, E1), "A");
    assert_eq!(history_titles(&m, E1), ["base", "B"]);
    assert!(has_warning(&log, "same time"), "{:?}", log.warnings);
    let events = entry_events(&log, E1);
    assert!(
        matches!(
            events.as_slice(),
            [MergeEventType::Conflict {
                kept_destination: true
            }]
        ),
        "{:?}",
        events
    );
    assert_eq!(log.events.len(), 1, "{:?}", log.events);
    assert_stable(&m, &b);

    // and the other way round: that side's version is the one that stays
    let (m, log) = merged(&b, &a);
    assert_eq!(title(&m, E1), "B");
    assert_eq!(history_titles(&m, E1), ["base", "A"]);
    assert!(has_warning(&log, "same time"));
    assert!(matches!(
        entry_events(&log, E1).as_slice(),
        [MergeEventType::Conflict {
            kept_destination: true
        }]
    ));
    assert_stable(&m, &a);
}

/// The same version on both sides is no conflict and raises no warning.
#[test]
fn equal_times_and_equal_content_is_nothing() {
    let (a, _) = divergent(100, 100);
    let b = a.clone();
    let (m, log) = merged(&a, &b);
    assert_eq!(log.events.len(), 0);
    assert_eq!(log.warnings.len(), 0, "{:?}", log.warnings);
    assert!(m == a);
}

// ---- 3. convergence ---------------------------------------------------------------------------

/// Merging in either direction gives the same current entries and the same histories, whichever
/// side is newer and however long the histories are.
#[test]
fn merging_in_either_direction_converges() {
    // a conflict, either side newer
    for (ta, tb) in [(100, 200), (200, 100)] {
        let (a, b) = divergent(ta, tb);
        let m = assert_converges(&a, &b);
        assert_eq!(title(&m, E1), if tb > ta { "B" } else { "A" });
        assert_eq!(history_titles(&m, E1).len(), 2);
    }

    // a fast forward
    let base = standard();
    let a = base.clone();
    let mut b = base;
    edit(&mut b, E1, "B1", 100);
    edit(&mut b, E1, "B2", 200);
    let m = assert_converges(&a, &b);
    assert_eq!(title(&m, E1), "B2");
    assert_eq!(history_titles(&m, E1), ["base", "B1"]);

    // both sides edited several times, interleaved
    let base = standard();
    let mut a = base.clone();
    let mut b = base;
    for (secs, title) in [(100, "A100"), (120, "A120"), (140, "A140")] {
        edit(&mut a, E1, title, secs);
    }
    for (secs, title) in [(110, "B110"), (130, "B130")] {
        edit(&mut b, E1, title, secs);
    }
    let m = assert_converges(&a, &b);
    assert_eq!(title(&m, E1), "A140");
    assert_eq!(history_titles(&m, E1), ["base", "A100", "B110", "A120", "B130"]);
    assert_eq!(
        history_times(&m, E1),
        [10, 100, 110, 120, 130].map(|s| Some(at(s)))
    );
}

/// The destination just lacks later edits, and the source also moved the entry since: still no
/// conflict, the destination's old version is in the source's history (its location change time
/// does not make it another version), so it is an update and nothing is filed twice. Both
/// directions give the same result.
///
/// (This fails: the location change time of the destination's entry is brought up to the
/// source's before its version is compared with the source's history, which holds that version
/// with the older location change time.)
#[test]
fn fast_forward_over_a_later_move_is_still_an_update() {
    let base = standard();
    let a = base.clone();
    let mut b = base;
    edit(&mut b, E1, "B1", 100);
    clocked(150, || {
        let mut entry = b.entry_mut(eid(E1)).unwrap();
        entry.move_to(gid(G2)).unwrap();
        entry.times.location_changed = Some(Times::now());
    });

    let (m, log) = merged(&a, &b);
    assert_eq!(title(&m, E1), "B1");
    assert_eq!(entry(&m, E1).parent, gid(G2));
    assert_eq!(history_titles(&m, E1), ["base"], "the old version is filed twice");
    assert!(
        !entry_events(&log, E1)
            .iter()
            .any(|e| matches!(e, MergeEventType::Conflict { .. })),
        "{:?}",
        log.events
    );
    assert_converges(&a, &b);
}

/// A move made with `track_changes` files a version of the entry in its history on one side. The
/// entry itself is the same on both sides (the modification time is the same and so is the
/// content), but the histories are not: merging in either direction must give the same
/// history, as `Database::merge` promises.
///
/// (This fails: when the two current versions are the same, the destination's history is left
/// as it is and the source's is not brought over, so the result depends on the direction.)
#[test]
fn a_version_filed_by_a_move_is_united_when_the_entry_is_the_same() {
    let base = standard();
    let mut a = base.clone();
    let b = base;
    move_entry(&mut a, E1, G2, 100);
    assert_eq!(history_titles(&a, E1), ["base"]);
    assert_converges(&a, &b);
}

// ---- 4. deletion of entries -------------------------------------------------------------------

fn set_times(db: &mut Database, n: u128, last_modification: Option<i64>, location_changed: Option<i64>) {
    let entry = db.entries.get_mut(&eid(n)).unwrap();
    entry.times.last_modification = last_modification.map(at);
    entry.times.location_changed = location_changed.map(at);
}

const LONE: u128 = 0x200;

/// The destination has the entry and the source's records say it was deleted at `deleted`.
/// Returns whether the merge deleted it.
fn deleted_when_only_in_destination(
    last_modification: Option<i64>,
    location_changed: Option<i64>,
    deleted: Option<i64>,
) -> bool {
    let mut dest = standard();
    add_entry(&mut dest, G2, LONE, "lone", 10);
    set_times(&mut dest, LONE, last_modification, location_changed);
    let mut source = standard();
    source.deleted_objects.insert(eid(LONE).uuid(), deleted.map(at));

    let (m, log) = merged(&dest, &source);
    let events = entry_events(&log, LONE);
    let gone = !m.entries.contains_key(&eid(LONE));
    if gone {
        assert!(
            matches!(events.as_slice(), [MergeEventType::Deleted]),
            "{:?}",
            events
        );
        assert_eq!(m.deleted_objects.get(&eid(LONE).uuid()), Some(&deleted.map(at)));
        assert!(!m.group(gid(G2)).unwrap().entries().any(|e| e.id() == eid(LONE)));
    } else {
        assert!(events.is_empty(), "{:?}", events);
        assert!(!m.deleted_objects.contains_key(&eid(LONE).uuid()));
    }
    assert_stable(&m, &source);
    gone
}

/// The destination's record says the entry the source has was deleted at `deleted`. Returns
/// whether the merge brought the entry over.
fn added_when_only_in_source(
    last_modification: Option<i64>,
    location_changed: Option<i64>,
    deleted: Option<i64>,
) -> bool {
    let dest_base = standard();
    let mut dest = dest_base.clone();
    dest.deleted_objects.insert(eid(LONE).uuid(), deleted.map(at));
    let mut source = dest_base;
    add_entry(&mut source, G2, LONE, "lone", 10);
    set_times(&mut source, LONE, last_modification, location_changed);

    let (m, log) = merged(&dest, &source);
    let events = entry_events(&log, LONE);
    let added = m.entries.contains_key(&eid(LONE));
    if added {
        assert!(
            matches!(events.as_slice(), [MergeEventType::Created]),
            "{:?}",
            events
        );
        // the record is obsolete now
        assert!(!m.deleted_objects.contains_key(&eid(LONE).uuid()));
        assert_eq!(m.entry(eid(LONE)).unwrap().parent().id(), gid(G2));
    } else {
        assert!(events.is_empty(), "{:?}", events);
        assert_eq!(m.deleted_objects.get(&eid(LONE).uuid()), Some(&deleted.map(at)));
    }
    assert_stable(&m, &source);
    added
}

/// The rules of deletion, as a table of (modification, location change, time of the record, and
/// whether the record wins): an entry that only one side has is deleted when the other side's
/// record has a time not earlier than the last modification and the last location change.
const DELETION_TABLE: [(Option<i64>, Option<i64>, Option<i64>, bool); 10] = [
    // the record is exactly as late as the entry
    (Some(10), Some(10), Some(10), true),
    (Some(50), Some(10), Some(50), true),
    (Some(10), Some(50), Some(50), true),
    // the record is later
    (Some(10), Some(10), Some(50), true),
    // modified after the deletion: it survives
    (Some(60), Some(10), Some(50), false),
    // moved after the deletion (and modified before it): it survives
    (Some(10), Some(60), Some(50), false),
    // a record without a time loses to an entry with a known time
    (Some(10), Some(10), None, false),
    // an entry without times loses to a record with a time; when neither has one the entry goes
    (None, None, Some(50), true),
    (None, None, None, true),
    (Some(10), None, Some(50), true),
];

/// An entry only the destination has is deleted when the source's records hold it with a time
/// not earlier than its last modification and its last location change; an entry changed or
/// moved later stays.
#[test]
fn deletion_of_entries_only_the_destination_has() {
    for (lm, loc, deleted, wins) in DELETION_TABLE {
        assert_eq!(
            deleted_when_only_in_destination(lm, loc, deleted),
            wins,
            "modification {:?}, location {:?}, record {:?}",
            lm,
            loc,
            deleted
        );
    }
}

/// An entry only the source has is not brought over when the destination's records hold it with
/// a time not earlier than its last modification and its last location change; an entry changed
/// or moved later is added (and the obsolete record goes).
#[test]
fn deletion_of_entries_only_the_source_has() {
    for (lm, loc, deleted, wins) in DELETION_TABLE {
        assert_eq!(
            added_when_only_in_source(lm, loc, deleted),
            !wins,
            "modification {:?}, location {:?}, record {:?}",
            lm,
            loc,
            deleted
        );
    }
}

/// The moved-after-deletion case spelled out: the entry was last modified (10) before the
/// deletion (50) but moved (60) after it, so it stays; moved before it, it goes.
#[test]
fn an_entry_moved_after_its_deletion_stays() {
    assert!(!deleted_when_only_in_destination(Some(10), Some(60), Some(50)));
    assert!(deleted_when_only_in_destination(Some(10), Some(40), Some(50)));
    assert!(added_when_only_in_source(Some(10), Some(60), Some(50)));
    assert!(!added_when_only_in_source(Some(10), Some(40), Some(50)));
}

// ---- 5. deletion of groups --------------------------------------------------------------------

const GA: u128 = 0x30;
const GB: u128 = 0x31;
const GC: u128 = 0x32;
const GD: u128 = 0x33;

/// A group whose subgroup holds an entry that was modified after the deletion record is not
/// deleted, and neither is its parent chain; an empty sibling that was deleted is.
#[test]
fn a_group_with_a_surviving_entry_is_not_deleted_with_its_parents() {
    let mut dest = new_db();
    add_group(&mut dest, ROOT, GA, 10);
    add_group(&mut dest, GA, GB, 10);
    add_group(&mut dest, GB, GC, 10);
    add_group(&mut dest, GA, GD, 10);
    add_entry(&mut dest, GC, 0x300, "survivor", 50);
    let mut source = new_db();
    for n in [GA, GB, GC, GD, 0x300] {
        source.deleted_objects.insert(Uuid::from_u128(n), Some(at(30)));
    }

    let (m, log) = merged(&dest, &source);
    for n in [GA, GB, GC] {
        assert!(m.groups.contains_key(&gid(n)), "group {:x} was deleted", n);
        assert!(group_events(&log, n).is_empty());
    }
    assert!(m.entries.contains_key(&eid(0x300)));
    assert!(!m.groups.contains_key(&gid(GD)));
    assert!(matches!(
        group_events(&log, GD).as_slice(),
        [MergeEventType::Deleted]
    ));
    assert_eq!(log.events.len(), 1, "{:?}", log.events);
    // only what was deleted has a record now
    assert_eq!(m.deleted_objects.len(), 1);
    assert_eq!(m.deleted_objects.get(&gid(GD).uuid()), Some(&Some(at(30))));
    check_tree(&m).unwrap();
    assert_stable(&m, &source);
}

/// A group the source deleted, empty after its entry was deleted too, is deleted, the deepest
/// first; the recycle bin pointer to it is cleared.
#[test]
fn deleted_empty_groups_go_deepest_first_and_clear_the_recycle_bin() {
    let mut dest = new_db();
    add_group(&mut dest, ROOT, GA, 10);
    add_group(&mut dest, GA, GB, 10);
    add_entry(&mut dest, GB, 0x300, "doomed", 10);
    dest.meta.recyclebin_uuid = Some(gid(GB).uuid());
    let mut source = new_db();
    for n in [GA, GB, 0x300] {
        source.deleted_objects.insert(Uuid::from_u128(n), Some(at(30)));
    }

    let (m, log) = merged(&dest, &source);
    assert!(!m.groups.contains_key(&gid(GA)));
    assert!(!m.groups.contains_key(&gid(GB)));
    assert!(!m.entries.contains_key(&eid(0x300)));
    assert_eq!(m.meta.recyclebin_uuid, None);
    let position = |target: MergeEventTarget| {
        log.events
            .iter()
            .position(|e| {
                matches!(e.event_type, MergeEventType::Deleted)
                    && format!("{:?}", e.target) == format!("{:?}", target)
            })
            .unwrap()
    };
    assert!(position(MergeEventTarget::Entry(eid(0x300))) < position(MergeEventTarget::Group(gid(GB))));
    assert!(position(MergeEventTarget::Group(gid(GB))) < position(MergeEventTarget::Group(gid(GA))));
    for n in [GA, GB, 0x300] {
        assert_eq!(m.deleted_objects.get(&Uuid::from_u128(n)), Some(&Some(at(30))));
    }
    check_tree(&m).unwrap();
    assert_stable(&m, &source);
}

/// A group the source deleted is not deleted while something is left in it: here an entry the
/// source never had.
#[test]
fn a_deleted_group_that_is_not_empty_stays() {
    let mut dest = new_db();
    add_group(&mut dest, ROOT, GA, 10);
    add_group(&mut dest, GA, GB, 10);
    add_entry(&mut dest, GA, 0x301, "kept", 10);
    let mut source = new_db();
    for n in [GA, GB] {
        source.deleted_objects.insert(Uuid::from_u128(n), Some(at(30)));
    }

    let (m, log) = merged(&dest, &source);
    assert!(m.groups.contains_key(&gid(GA)));
    assert!(!m.groups.contains_key(&gid(GB)));
    assert!(m.entries.contains_key(&eid(0x301)));
    assert_eq!(log.events.len(), 1, "{:?}", log.events);
    assert_stable(&m, &source);
}

/// A group of the source that the destination deleted is brought back when an entry that
/// survives (modified after the deletion) needs it, with the groups above it; a group whose
/// entry does not survive stays deleted.
#[test]
fn a_deleted_group_comes_back_for_a_surviving_entry() {
    let dest = new_db();
    let mut dest = dest;
    let mut source = new_db();
    add_group(&mut source, ROOT, GA, 10);
    add_group(&mut source, GA, GB, 10);
    add_entry(&mut source, GB, 0x300, "survivor", 50);
    add_group(&mut source, ROOT, GC, 10);
    add_entry(&mut source, GC, 0x301, "gone", 10);
    for n in [GA, GB, 0x300, GC, 0x301] {
        dest.deleted_objects.insert(Uuid::from_u128(n), Some(at(30)));
    }

    let (m, log) = merged(&dest, &source);
    assert!(m.groups.contains_key(&gid(GA)));
    assert!(m.groups.contains_key(&gid(GB)));
    assert_eq!(m.groups[&gid(GB)].parent, Some(gid(GA)));
    assert_eq!(m.groups[&gid(GA)].parent, Some(gid(ROOT)));
    assert_eq!(m.entries[&eid(0x300)].parent, gid(GB));
    assert!(!m.groups.contains_key(&gid(GC)));
    assert!(!m.entries.contains_key(&eid(0x301)));
    assert!(matches!(
        group_events(&log, GA).as_slice(),
        [MergeEventType::Created]
    ));
    assert!(matches!(
        group_events(&log, GB).as_slice(),
        [MergeEventType::Created]
    ));
    assert!(matches!(
        entry_events(&log, 0x300).as_slice(),
        [MergeEventType::Created]
    ));
    // the records of what is back are obsolete, the others stay
    for n in [GA, GB, 0x300] {
        assert!(!m.deleted_objects.contains_key(&Uuid::from_u128(n)));
    }
    for n in [GC, 0x301] {
        assert!(m.deleted_objects.contains_key(&Uuid::from_u128(n)));
    }
    check_tree(&m).unwrap();
    assert_stable(&m, &source);
}

// ---- 6. location ------------------------------------------------------------------------------

/// The side with the newer location change decides the parent of an entry, whichever side it
/// is, and the later location change time is kept.
#[test]
fn newer_location_change_decides_the_parent_of_an_entry() {
    for (ta, tb) in [(100, 200), (200, 100)] {
        let base = standard();
        let mut a = base.clone();
        let mut b = base;
        move_entry(&mut a, E1, G2, ta);
        move_entry(&mut b, E1, G11, tb);
        let winner = if tb > ta { G11 } else { G2 };
        let winning_time = Some(at(ta.max(tb)));

        let (m, log) = merged(&a, &b);
        assert_eq!(entry(&m, E1).parent, gid(winner), "times {} {}", ta, tb);
        assert_eq!(entry(&m, E1).times.location_changed, winning_time);
        let expected = if tb > ta { 1 } else { 0 };
        assert_eq!(entry_events(&log, E1).len(), expected, "{:?}", log.events);
        assert_eq!(log.events.len(), expected, "{:?}", log.events);
        assert!(group_of_entry_lists_it(&m, E1));
        assert_stable(&m, &b);

        let (m, log) = merged(&b, &a);
        assert_eq!(entry(&m, E1).parent, gid(winner), "times {} {}", ta, tb);
        assert_eq!(entry(&m, E1).times.location_changed, winning_time);
        assert_eq!(log.events.len(), 1 - expected, "{:?}", log.events);
        assert!(group_of_entry_lists_it(&m, E1));
        assert_stable(&m, &a);
    }
}

fn group_of_entry_lists_it(db: &Database, n: u128) -> bool {
    let parent = entry(db, n).parent;
    group_ids_in(db, parent).contains(&eid(n))
}

fn group_ids_in(db: &Database, parent: GroupId) -> Vec<EntryId> {
    db.groups[&parent].entries.iter().copied().collect()
}

/// The side with the newer location change decides the parent of a group, whichever side it is.
#[test]
fn newer_location_change_decides_the_parent_of_a_group() {
    for (ta, tb) in [(100, 200), (200, 100)] {
        let base = standard();
        let mut a = base.clone();
        let mut b = base;
        move_group(&mut a, G11, G2, ta);
        move_group(&mut b, G11, ROOT, tb);
        let winner = if tb > ta { ROOT } else { G2 };

        let (m, log) = merged(&a, &b);
        assert_eq!(group(&m, G11).parent, Some(gid(winner)), "times {} {}", ta, tb);
        assert_eq!(group(&m, G11).times.location_changed, Some(at(ta.max(tb))));
        let expected = if tb > ta { 1 } else { 0 };
        assert_eq!(group_events(&log, G11).len(), expected, "{:?}", log.events);
        if tb > ta {
            assert!(matches!(
                group_events(&log, G11).as_slice(),
                [MergeEventType::LocationUpdated]
            ));
        }
        check_tree(&m).unwrap();
        assert_stable(&m, &b);

        let (m, log) = merged(&b, &a);
        assert_eq!(group(&m, G11).parent, Some(gid(winner)), "times {} {}", ta, tb);
        assert_eq!(group_events(&log, G11).len(), 1 - expected, "{:?}", log.events);
        check_tree(&m).unwrap();
        assert_stable(&m, &a);
    }
}

/// With the same parent on both sides there is no move, but the location change time ends as
/// the later of the two (on both sides, whichever way the merge goes).
#[test]
fn location_changed_ends_as_the_later_without_a_move() {
    let base = standard();
    let mut a = base.clone();
    let mut b = base;
    for (db, secs) in [(&mut a, 100), (&mut b, 300)] {
        db.entries.get_mut(&eid(E1)).unwrap().times.location_changed = Some(at(secs));
        db.groups.get_mut(&gid(G11)).unwrap().times.location_changed = Some(at(secs));
    }
    for (dest, source) in [(&a, &b), (&b, &a)] {
        let (m, log) = merged(dest, source);
        assert_eq!(entry(&m, E1).times.location_changed, Some(at(300)));
        assert_eq!(group(&m, G11).times.location_changed, Some(at(300)));
        assert!(entry_events(&log, E1).is_empty());
        assert!(group_events(&log, G11).is_empty());
        assert_stable(&m, source);
    }
}

/// A move into a group that the destination deleted (and so does not have) brings the group
/// back, for an entry and for a group: the destination did not know of the move, and when the
/// merge goes the other way the group is not empty and stays, so both ways end the same.
#[test]
fn a_move_into_a_group_the_destination_deleted_brings_it_back() {
    let gn = 0x40;
    // an entry
    let base = standard();
    let mut dest = base.clone();
    let mut source = base;
    add_group(&mut source, ROOT, gn, 150);
    move_entry(&mut source, E1, gn, 200);
    dest.deleted_objects.insert(gid(gn).uuid(), Some(at(300)));
    let (m, log) = merged(&dest, &source);
    assert_eq!(entry(&m, E1).parent, gid(gn));
    assert!(m.groups.contains_key(&gid(gn)));
    assert!(!m.deleted_objects.contains_key(&gid(gn).uuid()));
    assert!(!has_warning(&log, "Cannot move entry"), "{:?}", log.warnings);
    check_tree(&m).unwrap();
    assert_stable(&m, &source);
    // and the other way round
    let (back, _) = merged(&source, &dest);
    assert_eq!(entry(&back, E1).parent, gid(gn));

    // a group
    let base = standard();
    let mut dest = base.clone();
    let mut source = base;
    add_group(&mut source, ROOT, gn, 150);
    move_group(&mut source, G2, gn, 200);
    dest.deleted_objects.insert(gid(gn).uuid(), Some(at(300)));
    let (m, log) = merged(&dest, &source);
    assert_eq!(group(&m, G2).parent, Some(gid(gn)));
    assert!(m.groups.contains_key(&gid(gn)));
    assert!(!has_warning(&log, "Cannot move group"), "{:?}", log.warnings);
    check_tree(&m).unwrap();
    assert_stable(&m, &source);
}

/// Entries and groups new from the source are appended after the destination's own, in the
/// source's order, whatever the order of the hash maps. Checked 20 times with databases built
/// from scratch (each with its own hasher state).
#[test]
fn new_objects_are_appended_in_the_source_order() {
    let own_entries = [0x101u128, 0x102];
    let new_entries = [0x1f3u128, 0x1a1, 0x1e2, 0x1b9, 0x1c0];
    let new_groups = [0x93u128, 0x91, 0x92];
    for round in 0..20 {
        let mut dest = new_db();
        add_group(&mut dest, ROOT, G1, 10);
        for n in own_entries {
            add_entry(&mut dest, G1, n, "own", 10);
        }
        let mut source = dest.clone();
        for n in new_entries {
            add_entry(&mut source, G1, n, "new", 20);
        }
        for n in new_groups {
            add_group(&mut source, ROOT, n, 20);
        }
        // the source has its own entries in another order, with the new ones among them
        let mut source_order = vec![new_entries[0], own_entries[1], new_entries[1], own_entries[0]];
        source_order.extend(new_entries[2..].iter().copied());
        source.groups.get_mut(&gid(G1)).unwrap().entries = source_order.into_iter().map(eid).collect();

        let (m, log) = merged(&dest, &source);
        let order: Vec<EntryId> = m.group(gid(G1)).unwrap().entry_ids().collect();
        let expected: Vec<EntryId> = own_entries
            .iter()
            .chain(new_entries.iter())
            .map(|&n| eid(n))
            .collect();
        assert_eq!(order, expected, "round {}", round);
        let groups: Vec<GroupId> = m.root().group_ids().collect();
        let expected: Vec<GroupId> = [G1].iter().chain(new_groups.iter()).map(|&n| gid(n)).collect();
        assert_eq!(groups, expected, "round {}", round);
        assert_eq!(log.events.len(), new_entries.len() + new_groups.len());
    }
}

// ---- 7. group cycles --------------------------------------------------------------------------

const X: u128 = 0x21;
const Y: u128 = 0x22;
const Z: u128 = 0x23;

/// root with the groups X, Y and Z side by side, each with an entry (0x2X1).
fn siblings() -> Database {
    let mut db = new_db();
    for n in [X, Y, Z] {
        add_group(&mut db, ROOT, n, 10);
        add_entry(&mut db, n, 0x1000 + n, "in group", 10);
    }
    db
}

fn parent_of(db: &Database, n: u128) -> GroupId {
    group(db, n).parent.unwrap()
}

/// No cycle, nobody lost, and the same places whichever side is the destination.
fn assert_no_cycle_and_same_both_ways(a: &Database, b: &Database) -> Database {
    let m = assert_converges(a, b);
    check_tree(&m).unwrap();
    assert_eq!(m.groups.len(), a.groups.len());
    assert_eq!(m.entries.len(), a.entries.len());
    for n in [X, Y, Z] {
        assert_eq!(entry(&m, 0x1000 + n).parent, gid(n), "an entry left its group");
    }
    m
}

/// One side moves X into Y, the other Y into X: no cycle, the oldest move is undone, and both
/// merge directions agree.
#[test]
fn a_cycle_of_two_moves_undoes_the_oldest() {
    for (ta, tb) in [(100, 200), (200, 100), (150, 150)] {
        let base = siblings();
        let mut a = base.clone();
        let mut b = base;
        move_group(&mut a, X, Y, ta);
        move_group(&mut b, Y, X, tb);
        let m = assert_no_cycle_and_same_both_ways(&a, &b);
        match ta.cmp(&tb) {
            std::cmp::Ordering::Less => {
                // A's move (X into Y) is the oldest: undone
                assert_eq!(parent_of(&m, X), gid(ROOT));
                assert_eq!(parent_of(&m, Y), gid(X));
            }
            std::cmp::Ordering::Greater => {
                assert_eq!(parent_of(&m, Y), gid(ROOT));
                assert_eq!(parent_of(&m, X), gid(Y));
            }
            std::cmp::Ordering::Equal => {}
        }
        // exactly one move was undone
        let at_root = [X, Y].iter().filter(|&&n| parent_of(&m, n) == gid(ROOT)).count();
        assert_eq!(at_root, 1, "times {} {}", ta, tb);
        let (m, log) = merged(&a, &b);
        assert!(has_warning(&log, "inside itself"), "{:?}", log.warnings);
        assert_stable(&m, &b);
    }
}

/// One side moves G2 into G11, the other moves G1 (which holds G11) into G2 and deletes G11: the
/// moves make a cycle, the oldest is undone, and G11 is then empty and deleted, whichever side is
/// the destination. (A group that is brought back only as the place of a move that is undone in
/// the end must not stay; this was a difference between the two directions.)
#[test]
fn a_group_deleted_on_one_side_goes_when_the_move_into_it_is_undone_in_a_cycle() {
    let base = standard();
    let mut a = base.clone();
    let mut b = base;
    move_group(&mut a, G2, G11, 2006);
    const GA1: u128 = 0x41;
    const A2: u128 = 0x4a2;
    add_group(&mut a, G2, GA1, 2020);
    add_entry(&mut a, GA1, A2, "in the new group", 2028);
    move_group(&mut b, G1, G2, 2017);
    clocked(2043, || {
        b.group_mut(gid(G11)).unwrap().remove();
        b.deleted_objects.insert(gid(G11).uuid(), Some(at(2043)));
    });

    let m = assert_converges(&a, &b);
    check_tree(&m).unwrap();
    assert!(!m.groups.contains_key(&gid(G11)), "the empty group stays");
    assert!(m.deleted_objects.contains_key(&gid(G11).uuid()));
    // the oldest move (A's) was undone, B's stands
    assert_eq!(parent_of(&m, G2), gid(ROOT));
    assert_eq!(parent_of(&m, G1), gid(G2));
    assert_eq!(entry(&m, A2).parent, gid(GA1));
    // no event says that the group was added
    for (dest, source) in [(&a, &b), (&b, &a)] {
        let (merged_db, log) = merged(dest, source);
        assert!(!merged_db.groups.contains_key(&gid(G11)));
        assert!(
            !log.events.iter().any(
                |event| matches!(event.target, MergeEventTarget::Group(id) if id == gid(G11))
                    && matches!(event.event_type, MergeEventType::Created)
            ),
            "{:?}",
            log.events
        );
        assert_stable(&merged_db, source);
    }
}

/// A cycle of three moves (X into Y and Z into X on one side, Y into Z on the other), whatever
/// the order of their times: the oldest of the three is undone, and nothing else.
#[test]
fn a_cycle_of_three_moves_undoes_the_oldest() {
    let orders = [
        (100, 110, 120),
        (100, 120, 110),
        (110, 100, 120),
        (110, 120, 100),
        (120, 100, 110),
        (120, 110, 100),
    ];
    for (t_x, t_z, t_y) in orders {
        let base = siblings();
        let mut a = base.clone();
        let mut b = base;
        move_group(&mut a, X, Y, t_x);
        move_group(&mut a, Z, X, t_z);
        move_group(&mut b, Y, Z, t_y);
        let m = assert_no_cycle_and_same_both_ways(&a, &b);

        let oldest = t_x.min(t_z).min(t_y);
        let undone = if oldest == t_x {
            X
        } else if oldest == t_z {
            Z
        } else {
            Y
        };
        assert_eq!(parent_of(&m, undone), gid(ROOT), "times {:?}", (t_x, t_z, t_y));
        let expected_parent = |n: u128| match n {
            X => Y,
            Z => X,
            _ => Z,
        };
        for n in [X, Y, Z] {
            if n != undone {
                assert_eq!(
                    parent_of(&m, n),
                    gid(expected_parent(n)),
                    "times {:?}",
                    (t_x, t_z, t_y)
                );
            }
        }
    }
}

// ---- 8. group settings ------------------------------------------------------------------------

fn make_group_variant(db: &mut Database, n: u128, label: &str, icon: usize, last_modification: i64) {
    let mut group = db.group_mut(gid(n)).unwrap();
    group.name = format!("name {}", label);
    group.notes = Some(format!("notes {}", label));
    group.tags = vec![format!("tag {}", label)];
    group.set_icon_builtin(icon);
    group.times.last_modification = Some(at(last_modification));
}

/// Name, notes, tags and icon of a group come from the side with the newer modification time.
#[test]
fn group_settings_come_from_the_newer_side() {
    for (here, there) in [(100, 200), (200, 100)] {
        let base = standard();
        let mut a = base.clone();
        let mut b = base;
        make_group_variant(&mut a, G1, "A", 1, here);
        make_group_variant(&mut b, G1, "B", 2, there);
        let (m, log) = merged(&a, &b);
        let g = group(&m, G1);
        let (label, icon) = if there > here { ("B", 2) } else { ("A", 1) };
        assert_eq!(g.name, format!("name {}", label));
        assert_eq!(g.notes, Some(format!("notes {}", label)));
        assert_eq!(g.tags, vec![format!("tag {}", label)]);
        assert_eq!(g.icon(), Some(&Icon::BuiltIn(icon)));
        assert_eq!(g.times.last_modification, Some(at(here.max(there))));
        if there > here {
            assert!(matches!(
                group_events(&log, G1).as_slice(),
                [MergeEventType::Updated]
            ));
        } else {
            assert!(log.events.is_empty(), "{:?}", log.events);
        }
        assert!(log.warnings.is_empty(), "{:?}", log.warnings);
        assert_stable(&m, &b);
        assert_converges(&a, &b);
    }
}

/// Equal modification times and different settings: the destination's stay, with a warning and
/// no event.
#[test]
fn group_settings_with_equal_times_keep_the_destination_and_warn() {
    let base = standard();
    let mut a = base.clone();
    let mut b = base;
    make_group_variant(&mut a, G1, "A", 1, 100);
    make_group_variant(&mut b, G1, "B", 2, 100);
    let (m, log) = merged(&a, &b);
    assert_eq!(group(&m, G1).name, "name A");
    assert_eq!(group(&m, G1).icon(), Some(&Icon::BuiltIn(1)));
    assert!(has_warning(&log, "same time"), "{:?}", log.warnings);
    assert!(log.events.is_empty(), "{:?}", log.events);
    assert_stable(&m, &b);

    // the same settings: nothing to say
    let mut c = a.clone();
    c.groups.get_mut(&gid(G1)).unwrap().times.last_access = Some(at(5));
    let (_, log) = merged(&a, &c);
    assert!(log.warnings.is_empty(), "{:?}", log.warnings);
    assert!(log.events.is_empty());
}

// ---- 9. metadata ------------------------------------------------------------------------------

fn custom_item(value: &str, secs: Option<i64>) -> CustomDataItem {
    CustomDataItem {
        value: Some(CustomDataValue::String(value.to_string())),
        last_modification_time: secs.map(at),
    }
}

fn custom_value(db: &Database, key: &str) -> Option<String> {
    match db.meta.custom_data.get(key)?.value.as_ref()? {
        CustomDataValue::String(s) => Some(s.clone()),
        _ => None,
    }
}

/// Name, description and default username each follow their own changed timestamp: the newer
/// side's value is taken, and only then.
#[test]
fn meta_values_follow_their_own_timestamps() {
    let mut a = standard();
    let mut b = a.clone();
    a.meta.database_name = Some("name A".into());
    a.meta.database_name_changed = Some(at(100));
    a.meta.database_description = Some("description A".into());
    a.meta.database_description_changed = Some(at(300));
    a.meta.default_username = Some("user A".into());
    a.meta.default_username_changed = Some(at(100));
    b.meta.database_name = Some("name B".into());
    b.meta.database_name_changed = Some(at(200));
    b.meta.database_description = Some("description B".into());
    b.meta.database_description_changed = Some(at(200));
    b.meta.default_username = Some("user B".into());
    b.meta.default_username_changed = Some(at(200));

    let (m, log) = merged(&a, &b);
    assert_eq!(m.meta.database_name.as_deref(), Some("name B"));
    assert_eq!(m.meta.database_name_changed, Some(at(200)));
    assert_eq!(m.meta.database_description.as_deref(), Some("description A"));
    assert_eq!(m.meta.database_description_changed, Some(at(300)));
    assert_eq!(m.meta.default_username.as_deref(), Some("user B"));
    assert_eq!(
        meta_events(&log),
        vec![MetaField::DatabaseName, MetaField::DefaultUsername]
    );
    assert_stable(&m, &b);

    let (m, log) = merged(&b, &a);
    assert_eq!(m.meta.database_name.as_deref(), Some("name B"));
    assert_eq!(m.meta.database_description.as_deref(), Some("description A"));
    assert_eq!(m.meta.default_username.as_deref(), Some("user B"));
    assert_eq!(meta_events(&log), vec![MetaField::DatabaseDescription]);
    assert_stable(&m, &a);
}

/// The recycle bin setting follows its changed timestamp.
#[test]
fn the_recycle_bin_setting_follows_its_timestamp() {
    let mut a = standard();
    let mut b = a.clone();
    a.meta.recyclebin_enabled = Some(true);
    a.meta.recyclebin_uuid = Some(gid(G1).uuid());
    a.meta.recyclebin_changed = Some(at(100));
    b.meta.recyclebin_enabled = Some(false);
    b.meta.recyclebin_uuid = Some(gid(G2).uuid());
    b.meta.recyclebin_changed = Some(at(200));

    let (m, log) = merged(&a, &b);
    assert_eq!(m.meta.recyclebin_uuid, Some(gid(G2).uuid()));
    assert_eq!(m.meta.recyclebin_enabled, Some(false));
    assert_eq!(meta_events(&log), vec![MetaField::RecycleBin]);
    assert_stable(&m, &b);

    let (m, log) = merged(&b, &a);
    assert_eq!(m.meta.recyclebin_uuid, Some(gid(G2).uuid()));
    assert_eq!(m.meta.recyclebin_enabled, Some(false));
    assert!(meta_events(&log).is_empty());
}

/// Custom data is merged by key: items on one side are united, and for a key both have the
/// newer item (by its own time) wins; without times the settings time decides.
#[test]
fn custom_data_is_merged_by_key() {
    let mut a = standard();
    let mut b = a.clone();
    a.meta.settings_changed = Some(at(50));
    b.meta.settings_changed = Some(at(60));
    a.meta
        .custom_data
        .insert("newer in b".into(), custom_item("a", Some(100)));
    a.meta
        .custom_data
        .insert("newer in a".into(), custom_item("a", Some(300)));
    a.meta
        .custom_data
        .insert("only in a".into(), custom_item("a", Some(1)));
    a.meta
        .custom_data
        .insert("untimed".into(), custom_item("a", None));
    b.meta
        .custom_data
        .insert("newer in b".into(), custom_item("b", Some(200)));
    b.meta
        .custom_data
        .insert("newer in a".into(), custom_item("b", Some(200)));
    b.meta
        .custom_data
        .insert("only in b".into(), custom_item("b", Some(1)));
    b.meta
        .custom_data
        .insert("untimed".into(), custom_item("b", None));

    let (m, log) = merged(&a, &b);
    assert_eq!(custom_value(&m, "newer in b").as_deref(), Some("b"));
    assert_eq!(custom_value(&m, "newer in a").as_deref(), Some("a"));
    assert_eq!(custom_value(&m, "only in a").as_deref(), Some("a"));
    assert_eq!(custom_value(&m, "only in b").as_deref(), Some("b"));
    // the settings of b are newer, so its untimed item wins
    assert_eq!(custom_value(&m, "untimed").as_deref(), Some("b"));
    let mut updated: Vec<String> = meta_events(&log)
        .into_iter()
        .filter_map(|f| match f {
            MetaField::CustomData(key) => Some(key),
            _ => None,
        })
        .collect();
    updated.sort();
    assert_eq!(updated, ["newer in b", "only in b", "untimed"]);
    assert_stable(&m, &b);

    // and the other way round: the destination's settings are the newer ones
    let (m, _) = merged(&b, &a);
    assert_eq!(custom_value(&m, "newer in b").as_deref(), Some("b"));
    assert_eq!(custom_value(&m, "newer in a").as_deref(), Some("a"));
    assert_eq!(custom_value(&m, "only in a").as_deref(), Some("a"));
    assert_eq!(custom_value(&m, "only in b").as_deref(), Some("b"));
    assert_eq!(custom_value(&m, "untimed").as_deref(), Some("b"));
}

/// Both sides created a recycle bin (different groups, each with an entry): afterwards the
/// metadata names exactly one existing group, the newer side's choice, in either direction; the
/// other bin is an ordinary group that still holds its entry.
#[test]
fn two_recycle_bins_leave_one_bin_and_one_ordinary_group() {
    let bin_a = 0x50;
    let bin_b = 0x51;
    for (ta, tb) in [(100, 200), (300, 200)] {
        let base = standard();
        let mut a = base.clone();
        let mut b = base;
        for (db, bin, entry_n, secs) in [(&mut a, bin_a, 0x500, ta), (&mut b, bin_b, 0x501, tb)] {
            add_group(db, ROOT, bin, 20);
            add_entry(db, bin, entry_n, "deleted", 20);
            db.meta.recyclebin_enabled = Some(true);
            db.meta.recyclebin_uuid = Some(gid(bin).uuid());
            db.meta.recyclebin_changed = Some(at(secs));
        }
        let (winner, other) = if tb > ta { (bin_b, bin_a) } else { (bin_a, bin_b) };
        for (dest, source) in [(&a, &b), (&b, &a)] {
            let (m, _) = merged(dest, source);
            assert_eq!(m.meta.recyclebin_uuid, Some(gid(winner).uuid()));
            assert!(m.recycle_bin().is_some());
            assert_eq!(m.recycle_bin().unwrap().id(), gid(winner));
            // the other bin is an ordinary group, with its entry
            assert!(m.groups.contains_key(&gid(other)));
            assert_eq!(group(&m, other).parent, Some(gid(ROOT)));
            assert_eq!(group(&m, other).entries.len(), 1);
            assert_eq!(group(&m, winner).entries.len(), 1);
            check_tree(&m).unwrap();
            assert_stable(&m, source);
        }
    }
}

/// A recycle bin or entry templates pointer to a group that does not exist is cleared; when the
/// newer side's pointer is dangling, the other side's valid one is kept.
#[test]
fn pointers_to_missing_groups_are_cleared() {
    let nowhere = Uuid::from_u128(0xdead);
    let mut a = standard();
    a.meta.recyclebin_uuid = Some(nowhere);
    a.meta.entry_templates_group = Some(nowhere);
    let b = a.clone();
    let (m, _) = merged(&a, &b);
    assert_eq!(m.meta.recyclebin_uuid, None);
    assert_eq!(m.meta.entry_templates_group, None);

    // the source's newer pointer goes nowhere: the destination's group stays the bin
    let mut a = standard();
    a.meta.recyclebin_uuid = Some(gid(G2).uuid());
    a.meta.recyclebin_changed = Some(at(100));
    a.meta.entry_templates_group = Some(gid(G2).uuid());
    a.meta.entry_templates_group_changed = Some(at(100));
    let mut b = a.clone();
    b.meta.recyclebin_uuid = Some(nowhere);
    b.meta.recyclebin_changed = Some(at(200));
    b.meta.entry_templates_group = Some(nowhere);
    b.meta.entry_templates_group_changed = Some(at(200));
    let (m, _) = merged(&a, &b);
    assert_eq!(m.meta.recyclebin_uuid, Some(gid(G2).uuid()));
    assert_eq!(m.meta.entry_templates_group, Some(gid(G2).uuid()));
    assert_stable(&m, &b);
}

/// The key derivation, the cipher and the time the master key was changed of the destination are
/// never taken from the source (`merge` does not look at the configuration at all). The settings
/// that have no time of their own (history limits, memory protection, maintenance days, master
/// key change recommendation and requirement, colour) go with the time of the settings: the
/// source's when it is newer; when it is not, the destination's, unless the options say to take
/// the source's on equal or unknown times.
#[test]
fn settings_follow_the_time_of_the_settings_and_the_key_is_never_taken() {
    let mut a = standard();
    a.config.kdf_config = KdfConfig::Aes { rounds: 11 };
    a.config.outer_cipher_config = OuterCipherConfig::AES256;
    a.meta.master_key_changed = Some(at(100));
    a.meta.history_max_items = Some(7);
    a.meta.history_max_size = Some(70_000);
    a.meta.maintenance_history_days = Some(5);
    a.meta.master_key_change_rec = Some(30);
    a.meta.master_key_change_force = Some(60);
    a.meta.memory_protection = Some(MemoryProtection::default());
    a.meta.settings_changed = Some(at(100));
    let mut b = a.clone();
    b.config.kdf_config = KdfConfig::Aes { rounds: 22 };
    b.config.outer_cipher_config = OuterCipherConfig::ChaCha20;
    b.meta.master_key_changed = Some(at(900));
    b.meta.history_max_items = Some(3);
    b.meta.history_max_size = Some(30);
    b.meta.maintenance_history_days = Some(9);
    b.meta.master_key_change_rec = Some(31);
    b.meta.master_key_change_force = Some(61);
    b.meta.memory_protection = Some(MemoryProtection {
        protect_title: true,
        protect_username: true,
        protect_password: false,
        protect_url: true,
        protect_notes: true,
    });
    b.meta.settings_changed = Some(at(900));
    b.meta.last_selected_group = Some(gid(G2).uuid());

    // the newer source's settings are taken, the key and the configuration are not
    let (m, _) = merged(&a, &b);
    assert_eq!(m.config, a.config);
    assert_eq!(m.meta.master_key_changed, a.meta.master_key_changed);
    assert_eq!(m.meta.history_max_items, Some(3));
    assert_eq!(m.meta.history_max_size, Some(30));
    assert_eq!(m.meta.maintenance_history_days, Some(9));
    assert_eq!(m.meta.master_key_change_rec, Some(31));
    assert_eq!(m.meta.master_key_change_force, Some(61));
    assert_eq!(m.meta.memory_protection, b.meta.memory_protection);
    assert_eq!(m.meta.settings_changed, Some(at(900)));
    assert_eq!(m.meta.last_selected_group, a.meta.last_selected_group);
    assert_stable(&m, &b);

    // the older source's are not, the other way round
    let (m, _) = merged(&b, &a);
    assert_eq!(m.meta.history_max_items, Some(3));
    assert_eq!(m.meta.memory_protection, b.meta.memory_protection);
    assert_eq!(m.config, b.config);

    // equal times: the destination's, unless the options say otherwise
    let mut c = b.clone();
    c.meta.settings_changed = Some(at(100));
    let (m, _) = merged(&a, &c);
    assert_eq!(m.meta.history_max_items, Some(7));
    let mut taken = a.clone();
    taken
        .merge_with(&c, &MergeOptions::default().prefer_source_settings_on_tie(true))
        .unwrap();
    assert_eq!(taken.meta.history_max_items, Some(3));
    assert_eq!(taken.meta.memory_protection, c.meta.memory_protection);
    assert_eq!(taken.config, a.config);
    // ... but not when the destination's time is the newer
    let mut newer = a.clone();
    newer.meta.settings_changed = Some(at(500));
    newer
        .merge_with(&c, &MergeOptions::default().prefer_source_settings_on_tie(true))
        .unwrap();
    assert_eq!(newer.meta.history_max_items, Some(7));
}

// ---- 10. attachments --------------------------------------------------------------------------

/// Put an item in the attachment pool under an ID of our choice.
fn pool(db: &mut Database, id: usize, data: &[u8], protected: bool) {
    let id = AttachmentId::new(id);
    let data = if protected {
        Value::protected(data.to_vec())
    } else {
        Value::unprotected(data.to_vec())
    };
    db.attachments.insert(
        id,
        Attachment {
            id,
            entries: HashSet::new(),
            data,
        },
    );
}

/// Make an entry (`version` is `None`) or a version of its history refer to the pool item.
fn attach(db: &mut Database, n: u128, version: Option<usize>, name: &str, id: usize) {
    let entry = db.entries.get_mut(&eid(n)).unwrap();
    let target = match version {
        None => entry,
        Some(i) => &mut entry.history.as_mut().unwrap().entries[i],
    };
    target.attachments.insert(name.to_string(), AttachmentId::new(id));
}

/// File a copy of the entry as the next version of its history, with the given time and
/// attachments (name, pool ID), and without anything else changed.
fn file_version(db: &mut Database, n: u128, secs: i64, title: &str, attachments: &[(&str, usize)]) {
    let entry = db.entries.get_mut(&eid(n)).unwrap();
    let mut version = entry.clone();
    version.history = None;
    version.times.last_modification = Some(at(secs));
    version
        .fields
        .insert(fields::TITLE.to_string(), Value::unprotected(title));
    version.attachments.clear();
    for (name, id) in attachments {
        version
            .attachments
            .insert(name.to_string(), AttachmentId::new(*id));
    }
    entry
        .history
        .get_or_insert_with(History::default)
        .entries
        .push(version);
}

fn set_current(db: &mut Database, n: u128, secs: i64, title: &str) {
    let entry = db.entries.get_mut(&eid(n)).unwrap();
    entry.times.last_modification = Some(at(secs));
    entry
        .fields
        .insert(fields::TITLE.to_string(), Value::unprotected(title));
}

fn settle(db: &mut Database) {
    db.rebuild_attachment_refs();
    db.assert_refs_consistent();
}

/// The pool has no item that nothing refers to and no two items with the same bytes and
/// protection (given that the databases of the test had none to begin with).
fn assert_pool_healthy(db: &Database) {
    db.assert_refs_consistent();
    let mut copy = db.clone();
    assert_eq!(
        copy.remove_unused_attachments(),
        0,
        "the pool holds unreferenced items"
    );
    let mut seen = HashSet::new();
    for attachment in db.attachments.values() {
        assert!(
            seen.insert((attachment.data.get().clone(), attachment.data.is_protected())),
            "the pool holds the same data twice"
        );
    }
}

const A_BYTES: &[u8] = b"AAAA";
const B_BYTES: &[u8] = b"BBBB";

/// The attachment IDs of the two databases mean different things (ID 0 is "A" in the
/// destination and "B" in the source, "A" is ID 1 in the source): after the merge every current
/// entry and every history version has exactly the data it had on its side, with its protection;
/// the pool holds each item once, and a protected and an unprotected item with the same bytes
/// stay two items.
#[test]
fn attachments_with_reused_ids_keep_their_content() {
    let mut base = standard();
    add_entry(&mut base, G2, 0x300, "dest only", 10);
    let mut dest = base.clone();
    pool(&mut dest, 0, A_BYTES, false);
    attach(&mut dest, E1, None, "f", 0);
    attach(&mut dest, 0x300, None, "z", 0);
    settle(&mut dest);

    let mut source = base;
    source.entry_mut(eid(0x300)).unwrap().remove();
    add_entry(&mut source, G2, 0x200, "source only", 10);
    pool(&mut source, 0, B_BYTES, false);
    pool(&mut source, 1, A_BYTES, false);
    pool(&mut source, 2, A_BYTES, true);
    // E1 in the source: newer, and its old version is what the destination has (f is "A")
    file_version(&mut source, E1, 10, "base", &[("f", 1)]);
    set_current(&mut source, E1, 20, "src");
    attach(&mut source, E1, None, "f", 0);
    attach(&mut source, E1, None, "g", 1);
    attach(&mut source, 0x200, None, "x", 0);
    attach(&mut source, 0x200, None, "y", 1);
    attach(&mut source, 0x200, None, "p", 2);
    settle(&mut source);

    let (m, log) = merged(&dest, &source);
    assert_eq!(title(&m, E1), "src");
    assert_eq!(
        current_attachments(&m, E1),
        [content("f", B_BYTES, false), content("g", A_BYTES, false)]
    );
    assert_eq!(history_titles(&m, E1), ["base"]);
    assert_eq!(version_attachments(&m, E1, 0), [content("f", A_BYTES, false)]);
    assert_eq!(
        current_attachments(&m, 0x200),
        [
            content("p", A_BYTES, true),
            content("x", B_BYTES, false),
            content("y", A_BYTES, false)
        ]
    );
    assert_eq!(current_attachments(&m, 0x300), [content("z", A_BYTES, false)]);
    assert_eq!(m.num_attachments(), 3);
    assert_pool_healthy(&m);
    assert!(matches!(
        entry_events(&log, E1).as_slice(),
        [MergeEventType::Updated]
    ));
    assert_stable(&m, &source);

    // the other way round: the source's own data does not change, and the destination's entry
    // is the one that comes over
    let (m, _) = merged(&source, &dest);
    assert_eq!(
        current_attachments(&m, E1),
        [content("f", B_BYTES, false), content("g", A_BYTES, false)]
    );
    assert_eq!(version_attachments(&m, E1, 0), [content("f", A_BYTES, false)]);
    assert_eq!(current_attachments(&m, 0x300), [content("z", A_BYTES, false)]);
    assert_eq!(
        current_attachments(&m, 0x200),
        [
            content("p", A_BYTES, true),
            content("x", B_BYTES, false),
            content("y", A_BYTES, false)
        ]
    );
    assert_eq!(m.num_attachments(), 3);
    assert_pool_healthy(&m);
    assert_stable(&m, &dest);
}

/// An entry deleted by the merge was the only user of a pool item that an entry added from the
/// source also uses (with the same bytes): the added entry keeps its data. (Tried with the
/// source's item under an ID next to the destination's, and far from it.)
#[test]
fn an_added_entry_keeps_data_the_deleted_entry_used() {
    for source_id in [0, 1, 7] {
        let base = standard();
        let mut dest = base.clone();
        add_entry(&mut dest, G2, 0x300, "doomed", 10);
        pool(&mut dest, 0, A_BYTES, false);
        attach(&mut dest, 0x300, None, "x", 0);
        settle(&mut dest);

        let mut source = base;
        source.deleted_objects.insert(eid(0x300).uuid(), Some(at(50)));
        add_entry(&mut source, G2, 0x400, "added", 20);
        pool(&mut source, source_id, A_BYTES, false);
        attach(&mut source, 0x400, None, "y", source_id);
        settle(&mut source);

        let (m, log) = merged(&dest, &source);
        assert!(!m.entries.contains_key(&eid(0x300)));
        assert!(matches!(
            entry_events(&log, 0x300).as_slice(),
            [MergeEventType::Deleted]
        ));
        assert_eq!(
            current_attachments(&m, 0x400),
            [content("y", A_BYTES, false)],
            "source ID {}",
            source_id
        );
        assert_eq!(m.num_attachments(), 1);
        assert_pool_healthy(&m);
        assert_stable(&m, &source);
    }
}

/// An entry only the source has comes over with its history, and every version keeps the data
/// it used, also where the destination's pool uses the same IDs for other data.
#[test]
fn a_new_entry_brings_the_attachments_of_its_history() {
    let base = standard();
    let mut dest = base.clone();
    pool(&mut dest, 0, b"ZZZZ", false);
    attach(&mut dest, E1, None, "other", 0);
    settle(&mut dest);

    let mut source = base;
    add_entry(&mut source, G2, 0x500, "new", 30);
    pool(&mut source, 0, A_BYTES, false);
    pool(&mut source, 1, b"CCCC", false);
    pool(&mut source, 2, B_BYTES, true);
    file_version(&mut source, 0x500, 10, "v0", &[("a", 0)]);
    file_version(&mut source, 0x500, 20, "v1", &[("a", 0), ("b", 2)]);
    attach(&mut source, 0x500, None, "c", 1);
    settle(&mut source);

    let (m, log) = merged(&dest, &source);
    assert!(matches!(
        entry_events(&log, 0x500).as_slice(),
        [MergeEventType::Created]
    ));
    assert_eq!(current_attachments(&m, 0x500), [content("c", b"CCCC", false)]);
    assert_eq!(history_titles(&m, 0x500), ["v0", "v1"]);
    assert_eq!(version_attachments(&m, 0x500, 0), [content("a", A_BYTES, false)]);
    assert_eq!(
        version_attachments(&m, 0x500, 1),
        [content("a", A_BYTES, false), content("b", B_BYTES, true)]
    );
    assert_eq!(current_attachments(&m, E1), [content("other", b"ZZZZ", false)]);
    assert_eq!(m.num_attachments(), 4);
    assert_pool_healthy(&m);
    assert_stable(&m, &source);
}

/// With a history limit of 0 versions, the version a merge files because it lost is kept anyway
/// (with its attachment): the history is one version over the limit, until the next edit of the
/// entry applies the limit as for any version.
#[test]
fn a_version_filed_as_the_loser_is_kept_over_a_limit_of_zero() {
    // the destination's version loses and is filed
    let base = standard();
    let mut dest = base.clone();
    dest.meta.history_max_items = Some(0);
    set_current(&mut dest, E1, 100, "dest");
    pool(&mut dest, 0, b"PPPP", false);
    attach(&mut dest, E1, None, "f", 0);
    settle(&mut dest);
    let mut source = base.clone();
    set_current(&mut source, E1, 200, "src");

    let (m, log) = merged(&dest, &source);
    assert_eq!(title(&m, E1), "src");
    assert_eq!(history_titles(&m, E1), ["dest"]);
    assert_eq!(m.num_attachments(), 1);
    assert_eq!(version_attachments(&m, E1, 0), [content("f", b"PPPP", false)]);
    assert!(matches!(
        entry_events(&log, E1).as_slice(),
        [MergeEventType::Conflict {
            kept_destination: false
        }]
    ));
    assert_pool_healthy(&m);

    // the source's version loses and is filed
    let mut dest = base.clone();
    dest.meta.history_max_items = Some(0);
    set_current(&mut dest, E1, 200, "dest");
    let mut source = base;
    set_current(&mut source, E1, 100, "src");
    pool(&mut source, 0, b"RRRR", false);
    attach(&mut source, E1, None, "f", 0);
    settle(&mut source);

    let (m, log) = merged(&dest, &source);
    assert_eq!(title(&m, E1), "dest");
    assert_eq!(history_titles(&m, E1), ["src"]);
    assert_eq!(version_attachments(&m, E1, 0), [content("f", b"RRRR", false)]);
    assert_eq!(m.num_attachments(), 1);
    assert!(matches!(
        entry_events(&log, E1).as_slice(),
        [MergeEventType::Conflict {
            kept_destination: true
        }]
    ));
    assert_pool_healthy(&m);
}

// ---- 11. different roots ----------------------------------------------------------------------

/// Databases with different root groups are not versions of one database: the merge refuses and
/// changes nothing.
#[test]
fn different_roots_are_refused_and_change_nothing() {
    let mut a = standard();
    let before = a.clone();
    let b = clocked(10, || Database::new_with_root_id(gid(0x999)));
    match a.merge(&b) {
        Err(MergeError::DifferentRoots(ours, theirs)) => {
            assert_eq!(ours, gid(ROOT));
            assert_eq!(theirs, gid(0x999));
        }
        other => panic!("expected DifferentRoots, got {:?}", other),
    }
    assert!(a == before, "the destination changed");

    // and the other way round
    let mut b = b;
    let before = b.clone();
    assert!(matches!(
        b.merge(&standard()),
        Err(MergeError::DifferentRoots(_, _))
    ));
    assert!(b == before);
}

// ---- 12. a random property test ---------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn sorted_entries(db: &Database) -> Vec<EntryId> {
    let mut ids: Vec<EntryId> = db.entries.keys().copied().collect();
    ids.sort_by_key(|id| id.uuid());
    ids
}

fn sorted_groups(db: &Database) -> Vec<GroupId> {
    let mut ids: Vec<GroupId> = db.groups.keys().copied().collect();
    ids.sort_by_key(|id| id.uuid());
    ids
}

/// A database with groups, entries, some with attachments and history, all older than the
/// operations of a case.
fn property_base() -> Database {
    let mut db = new_db();
    add_group(&mut db, ROOT, G1, 10);
    add_group(&mut db, ROOT, G2, 10);
    add_group(&mut db, G1, G11, 10);
    add_group(&mut db, G2, 0x21, 10);
    let places = [ROOT, G1, G11, G2, 0x21, G1];
    for (i, parent) in places.iter().enumerate() {
        add_entry(&mut db, *parent, E1 + i as u128, &format!("e{}", i), 10);
    }
    clocked(15, || {
        db.entry_mut(eid(E1))
            .unwrap()
            .add_attachment("a.bin", Value::unprotected(vec![1u8]));
        db.entry_mut(eid(E1 + 1))
            .unwrap()
            .add_attachment("b.bin", Value::protected(vec![2u8]));
        db.entry_mut(eid(E1 + 3))
            .unwrap()
            .add_attachment("a.bin", Value::unprotected(vec![1u8]));
    });
    edit(&mut db, E1, "e0 edited", 20);
    edit(&mut db, E1 + 2, "e2 edited", 30);
    edit(&mut db, E1 + 2, "e2 edited again", 40);
    edit(&mut db, E1 + 4, "e4 edited", 50);
    db.assert_refs_consistent();
    db
}

/// How the random operations move entries.
#[derive(Clone, Copy)]
enum EntryMoves {
    /// With `track_changes`, which files a version of the entry in its history.
    Tracked,
    /// Without filing a version, as KeePassXC moves an entry.
    Untracked,
    /// Entries are not moved (they are edited instead).
    Never,
}

/// Apply one random operation to a database, at the time `t`; returns what it was.
fn random_operation(db: &mut Database, rng: &mut Rng, t: i64, moves: EntryMoves) -> String {
    Times::set_test_clock(Some(at(t)));
    let entries = sorted_entries(db);
    let groups = sorted_groups(db);
    let unique = t as u128;
    let mut what = String::from("nothing");
    match rng.below(9) {
        0 | 1 => {
            if !entries.is_empty() {
                let id = entries[rng.below(entries.len())];
                db.entry_mut(id)
                    .unwrap()
                    .edit_tracking(|e| e.set_unprotected(fields::TITLE, format!("t{}", t)));
                what = format!("edit {}", id);
            }
        }
        2 => {
            if !entries.is_empty() {
                let id = entries[rng.below(entries.len())];
                let to = groups[rng.below(groups.len())];
                match moves {
                    EntryMoves::Tracked => {
                        db.entry_mut(id).unwrap().track_changes().move_to(to).unwrap();
                    }
                    EntryMoves::Untracked => {
                        let mut entry = db.entry_mut(id).unwrap();
                        entry.move_to(to).unwrap();
                        entry.times.location_changed = Some(Times::now());
                    }
                    EntryMoves::Never => {
                        db.entry_mut(id)
                            .unwrap()
                            .edit_tracking(|e| e.set_unprotected(fields::TITLE, format!("t{}", t)));
                    }
                }
                what = format!("move entry {} to {}", id, to);
            }
        }
        3 => {
            let id = groups[rng.below(groups.len())];
            let to = groups[rng.below(groups.len())];
            if id != db.root {
                // a move into itself or into a child is refused
                let moved = db.group_mut(id).unwrap().track_changes().move_to(to).is_ok();
                what = format!("move group {} to {}: {}", id, to, moved);
            }
        }
        4 => {
            let to = groups[rng.below(groups.len())];
            db.group_mut(to)
                .unwrap()
                .add_entry_with_id(eid(0x10_0000 + unique))
                .unwrap()
                .edit(|e| e.set_unprotected(fields::TITLE, format!("new{}", t)));
            what = format!("add entry {:x} to {}", 0x10_0000 + unique, to);
        }
        5 => {
            let to = groups[rng.below(groups.len())];
            db.group_mut(to)
                .unwrap()
                .add_group_with_id(gid(0x20_0000 + unique))
                .unwrap()
                .edit(|g| g.name = format!("group{}", t));
            what = format!("add group {:x} to {}", 0x20_0000 + unique, to);
        }
        6 => {
            if !entries.is_empty() {
                let id = entries[rng.below(entries.len())];
                db.entry_mut(id).unwrap().track_changes().remove();
                what = format!("delete {}", id);
            }
        }
        7 => {
            if !entries.is_empty() {
                let id = entries[rng.below(entries.len())];
                let data = vec![(rng.below(3) + 1) as u8];
                let protected = rng.below(2) == 0;
                let name = format!("f{}.bin", rng.below(3));
                what = format!("attach {} {:?} to {}", name, data, id);
                db.entry_mut(id).unwrap().edit_tracking(|e| {
                    let value = if protected {
                        Value::protected(data)
                    } else {
                        Value::unprotected(data)
                    };
                    e.add_attachment(name, value);
                });
            }
        }
        _ => {
            let with_attachments: Vec<EntryId> = entries
                .iter()
                .copied()
                .filter(|id| !db.entries[id].attachments.is_empty())
                .collect();
            if !with_attachments.is_empty() {
                let id = with_attachments[rng.below(with_attachments.len())];
                let names: Vec<String> = db.entries[&id].attachments.keys().cloned().collect();
                let name = names[rng.below(names.len())].clone();
                let mut entry = db.entry_mut(id).unwrap();
                let mut tracked = entry.track_changes();
                tracked.as_mut().remove_attachment_by_name(&name);
                tracked.times.last_modification = Some(Times::now());
                what = format!("detach {} from {}", name, id);
            }
        }
    }
    Times::set_test_clock(None);
    format!("t={} {}", t, what)
}

/// What two merges in opposite directions must agree on: the entries with their parents, titles,
/// history titles and attachments, and the groups with their parents.
fn shape(
    db: &Database,
) -> (
    BTreeMap<Uuid, (Uuid, Vec<String>, Content)>,
    BTreeMap<Uuid, Option<Uuid>>,
) {
    let entries = db
        .entries
        .iter()
        .map(|(id, entry)| {
            let mut titles = vec![title_of(entry)];
            titles.extend(entry.history.iter().flat_map(|h| h.entries.iter().map(title_of)));
            (
                id.uuid(),
                (
                    entry.parent.uuid(),
                    titles,
                    attachments_of(db.entry(*id).unwrap()),
                ),
            )
        })
        .collect();
    let groups = db
        .groups
        .iter()
        .map(|(id, g)| (id.uuid(), g.parent.map(|p| p.uuid())))
        .collect();
    (entries, groups)
}

/// What a case of the property test adds to the random operations.
#[derive(Clone, Copy, Default)]
struct Mode {
    /// Side A has times far in the future in places (a current entry, a version of a history,
    /// custom data, a group, a record of deletion).
    future: bool,
    /// Each merge is told which entries its side has not changed since the base (the database both
    /// sides started from), as a program that keeps the digests of the file it read would.
    base_aware: bool,
}

/// The latest time that a merge in the property tests believes: the pinned clock and a day.
fn believed_until() -> NaiveDateTime {
    at(PROPERTY_CLOCK + 24 * 3600)
}

/// Put times far in the future into a database, a few places at random. `taken` holds the places
/// that were used (on the other side too): two times that are not believed are equal, and a tie is
/// decided for the destination, so the two sides do not both put one into the same place.
fn put_future_times(db: &mut Database, rng: &mut Rng, taken: &mut HashSet<String>) {
    let future = Some(at(YEAR_3000));
    for _ in 0..1 + rng.below(3) {
        let entries = sorted_entries(db);
        let groups = sorted_groups(db);
        match rng.below(7) {
            0 => {
                let id = entries[rng.below(entries.len())];
                if taken.insert(format!("entry {} and its history", id)) {
                    db.entries.get_mut(&id).unwrap().times.last_modification = future;
                }
            }
            5 => {
                let id = entries[rng.below(entries.len())];
                if taken.insert(format!("entry {} location", id)) {
                    db.entries.get_mut(&id).unwrap().times.location_changed = future;
                }
            }
            6 => {
                let id = groups[rng.below(groups.len())];
                if taken.insert(format!("group {} location", id)) {
                    db.groups.get_mut(&id).unwrap().times.location_changed = future;
                }
            }
            1 => {
                let id = entries[rng.below(entries.len())];
                if !taken.insert(format!("entry {} and its history", id)) {
                    continue;
                }
                if let Some(history) = db.entries.get_mut(&id).unwrap().history.as_mut() {
                    // the newest version: a history stays in the order of its times
                    if let Some(newest) = history.entries.last_mut() {
                        newest.times.last_modification = future;
                    }
                }
            }
            2 => {
                // (a change of the entry: its modification time says so, in a second that no
                // operation of the case uses)
                let id = entries[rng.below(entries.len())];
                if !taken.insert(format!("entry {} and its history", id)) {
                    continue;
                }
                let entry = db.entries.get_mut(&id).unwrap();
                entry.custom_data.insert(
                    "k".to_string(),
                    CustomDataItem {
                        value: Some(CustomDataValue::String("v".to_string())),
                        last_modification_time: future,
                    },
                );
                entry.times.last_modification = Some(at(30_001));
            }
            3 => {
                let id = groups[rng.below(groups.len())];
                if taken.insert(format!("group {}", id)) {
                    db.groups.get_mut(&id).unwrap().times.last_modification = future;
                }
            }
            _ => {
                if taken.insert("deletion records".to_string()) {
                    for time in db.deleted_objects.values_mut() {
                        *time = future;
                    }
                }
            }
        }
    }
}

/// The entries of `db` whose state is the one the base has.
fn unchanged_since(db: &Database, base: &HashMap<EntryId, [u8; 32]>) -> HashSet<EntryId> {
    db.current_state_digests()
        .into_iter()
        .filter(|(id, digest)| base.get(id) == Some(digest))
        .map(|(id, _)| id)
        .collect()
}

fn options_for(
    mode: Mode,
    base: &HashMap<EntryId, [u8; 32]>,
    dest: &Database,
    source: &Database,
) -> MergeOptions {
    if !mode.base_aware {
        return MergeOptions::default();
    }
    MergeOptions::default()
        .unchanged_in_destination(unchanged_since(dest, base))
        .unchanged_in_source(unchanged_since(source, base))
}

/// Run one case of the property test: random operations on two copies of a database, then the
/// merges. Returns the problems found, each with its kind.
/// The pinned clock of the property tests.
const PROPERTY_CLOCK: i64 = 20_000;

fn check_random_case(case: u64, moves: EntryMoves, mode: Mode) -> Vec<(&'static str, String)> {
    // the clock is pinned: nothing here may depend on the wall clock moving between two merges
    // (what is believed depends on "now", and two merges a second apart would differ)
    clocked(PROPERTY_CLOCK, || {
        check_random_case_at_a_fixed_time(case, moves, mode)
    })
}

fn check_random_case_at_a_fixed_time(case: u64, moves: EntryMoves, mode: Mode) -> Vec<(&'static str, String)> {
    let mut problems: Vec<(&'static str, String)> = Vec::new();
    let mut rng = Rng(case.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1234_5678);
    let base = property_base();
    let base_digests = base.current_state_digests();
    let mut a = base.clone();
    let mut b = base;

    // the operations of both sides in a random order; each has its own second, even for A and odd
    // for B, increasing over the whole case
    let (count_a, count_b) = (rng.below(7), rng.below(7));
    let mut sides: Vec<bool> = std::iter::repeat(false)
        .take(count_a)
        .chain(std::iter::repeat(true).take(count_b))
        .collect();
    for i in (1..sides.len()).rev() {
        let j = rng.below(i + 1);
        sides.swap(i, j);
    }
    let mut operations = Vec::new();
    for (k, is_b) in sides.iter().enumerate() {
        let t = 10_000 + 2 * k as i64 + *is_b as i64;
        let db = if *is_b { &mut b } else { &mut a };
        let what = random_operation(db, &mut rng, t, moves);
        operations.push(format!("{} {}", if *is_b { "B" } else { "A" }, what));
    }
    // implausible times on either side, or on both
    if mode.future {
        let mut taken = HashSet::new();
        if rng.below(2) == 0 {
            put_future_times(&mut a, &mut rng, &mut taken);
        }
        if rng.below(2) == 0 {
            put_future_times(&mut b, &mut rng, &mut taken);
        }
    }
    a.assert_refs_consistent();
    b.assert_refs_consistent();

    let mut ab = a.clone();
    let log_ab = ab
        .merge_with(&b, &options_for(mode, &base_digests, &a, &b))
        .unwrap();
    let mut ba = b.clone();
    let log_ba = ba
        .merge_with(&a, &options_for(mode, &base_digests, &b, &a))
        .unwrap();
    let mut report = |kind: &'static str, text: String| {
        problems.push((kind, format!("{}\n    operations: {:#?}", text, operations)));
    };
    // every version that a merge says it filed (and protected) is in the history it made
    for (name, db, log) in [("A.merge(B)", &ab, &log_ab), ("B.merge(A)", &ba, &log_ba)] {
        let filed: HashSet<EntryId> = log.filed_destination_versions.iter().map(|(id, _)| *id).collect();
        let versions = db.entry_versions(&filed);
        for (id, digest) in &log.filed_destination_versions {
            if !versions.get(id).is_some_and(|v| v.history.contains(digest)) {
                report(
                    "filed",
                    format!(
                        "{}: the version filed for entry {} is not in its history",
                        name, id
                    ),
                );
            }
        }
    }
    for (name, db) in [("A.merge(B)", &ab), ("B.merge(A)", &ba)] {
        if let Err(text) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| db.assert_refs_consistent()))
                .map_err(|_| format!("{}: the references are not consistent", name))
        {
            report("references", text);
        }
        if let Err(text) = check_tree(db) {
            report("tree", format!("{} is not a tree: {}", name, text));
        }
    }

    let (shape_ab, shape_ba) = (shape(&ab), shape(&ba));
    if shape_ab != shape_ba {
        let mut differences = Vec::new();
        for (id, ours) in &shape_ab.0 {
            if shape_ba.0.get(id) != Some(ours) {
                differences.push(format!(
                    "entry {}: {:?} against {:?}",
                    id,
                    ours,
                    shape_ba.0.get(id)
                ));
            }
        }
        for id in shape_ba.0.keys().filter(|id| !shape_ab.0.contains_key(id)) {
            differences.push(format!("entry {} only in B.merge(A)", id));
        }
        if shape_ab.1 != shape_ba.1 {
            differences.push(format!("groups: {:?} against {:?}", shape_ab.1, shape_ba.1));
        }
        report(
            "directions",
            format!("the directions differ: {}", differences.join("; ")),
        );
    }

    // nothing that neither side deleted is missing
    let deleted: HashSet<Uuid> = a
        .deleted_objects
        .keys()
        .chain(b.deleted_objects.keys())
        .copied()
        .collect();
    for id in a.entries.keys().chain(b.entries.keys()) {
        if !deleted.contains(&id.uuid()) && !ab.entries.contains_key(id) {
            report("missing", format!("entry {} is missing", id));
        }
    }
    for id in a.groups.keys().chain(b.groups.keys()) {
        if !deleted.contains(&id.uuid()) && !ab.groups.contains_key(id) {
            report("missing", format!("group {} is missing", id));
        }
    }

    // When the base is known: no conflict is reported for an entry whose loser side did not
    // change it since the base and whose winner is strictly newer by time.
    if mode.base_aware {
        let (unchanged_a, unchanged_b) = (
            unchanged_since(&a, &base_digests),
            unchanged_since(&b, &base_digests),
        );
        for (name, log, dest, source, unchanged_dest, unchanged_source) in [
            ("A.merge(B)", &log_ab, &a, &b, &unchanged_a, &unchanged_b),
            ("B.merge(A)", &log_ba, &b, &a, &unchanged_b, &unchanged_a),
        ] {
            for event in &log.events {
                if let (MergeEventTarget::Entry(id), MergeEventType::Conflict { .. }) =
                    (&event.target, &event.event_type)
                {
                    // (a time that lies far in the future is not believed: it is as unknown)
                    let (here, there) = (
                        dest.entries
                            .get(id)
                            .and_then(|e| e.times.last_modification)
                            .filter(|t| *t <= believed_until()),
                        source
                            .entries
                            .get(id)
                            .and_then(|e| e.times.last_modification)
                            .filter(|t| *t <= believed_until()),
                    );
                    let loser_unchanged = if there > here {
                        unchanged_dest.contains(id)
                    } else {
                        unchanged_source.contains(id)
                    };
                    if loser_unchanged && there != here {
                        report(
                            "conflict",
                            format!(
                                "{}: a conflict for {}, whose loser side did not change it and whose winner is newer",
                                name, id
                            ),
                        );
                    }
                }
            }
        }
    }

    // A copy of the file that is OLDER than what this side has (the base itself: a stale device, a
    // restored backup) cannot roll anything back: every entry that this side has keeps its state,
    // and merging the copy twice is the same as once.
    if mode.base_aware {
        let older = property_base();
        for (name, side) in [("A", &a), ("B", &b)] {
            let options = options_for(mode, &base_digests, side, &older);
            let mut kept = side.clone();
            kept.merge_with(&older, &options).unwrap();
            for (id, digest) in side.current_state_digests() {
                // (an entry dated far in the future is as unknown: the older copy is believed
                // over it, and what it had is then in the history of the entry)
                if side
                    .entries
                    .get(&id)
                    .and_then(|e| e.times.last_modification)
                    .is_some_and(|t| t > believed_until())
                {
                    continue;
                }
                if kept.current_state_digests().get(&id) != Some(&digest) {
                    report(
                        "rollback",
                        format!("{} lost the state of {} to an older copy", name, id),
                    );
                }
            }
            let mut again = kept.clone();
            let second = again.merge_with(&older, &options).unwrap();
            if again != kept || !second.events.is_empty() {
                report(
                    "twice",
                    format!("{}: merging the older copy twice changed it", name),
                );
            }
        }
    }

    // merging twice is the same as once
    for (name, merged_db, source, log) in [("A.merge(B)", &ab, &b, &log_ab), ("B.merge(A)", &ba, &a, &log_ba)] {
        let mut again = merged_db.clone();
        let second = again
            .merge_with(source, &options_for(mode, &base_digests, merged_db, source))
            .unwrap();
        if again != *merged_db || !second.events.is_empty() {
            report(
                "twice",
                format!(
                    "{}: a second merge changed {}, and reported {:?} (the first reported {:?})",
                    name,
                    again != *merged_db,
                    second.events,
                    log.events
                ),
            );
        }
    }
    problems
}

fn run_random_cases(moves: EntryMoves, mode: Mode) {
    let mut failures: Vec<(&'static str, String)> = Vec::new();
    let mut failed_cases = Vec::new();
    for case in 0..300u64 {
        let problems = check_random_case(case, moves, mode);
        if !problems.is_empty() {
            failed_cases.push(case);
        }
        failures.extend(
            problems
                .into_iter()
                .map(|(kind, text)| (kind, format!("case {}: {}", case, text))),
        );
    }
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for (kind, _) in &failures {
        *kinds.entry(kind).or_default() += 1;
    }
    assert!(
        failures.is_empty(),
        "{} of 300 cases failed ({:?}), by kind of problem {:?}; the first problems:\n{}",
        failed_cases.len(),
        failed_cases,
        kinds,
        failures
            .iter()
            .take(3)
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Random edits on two copies of a database (an entry is moved the way this library does it, with
/// a version of the entry filed in its history), then the merges: they do not panic, keep the
/// references consistent, give the same result in both directions, are idempotent, lose nothing
/// that was not deleted, and leave a tree.
#[test]
fn random_changes_on_two_sides_merge_soundly() {
    run_random_cases(EntryMoves::Tracked, Mode::default());
}

/// The same, with entries moved without filing a version (as KeePassXC does).
#[test]
fn random_changes_with_untracked_moves_merge_soundly() {
    run_random_cases(EntryMoves::Untracked, Mode::default());
}

/// The same, where no entry is moved: everything else (edits, moves of groups, new entries and
/// groups, deletions, attachments) merges soundly.
#[test]
fn random_changes_without_entry_moves_merge_soundly() {
    run_random_cases(EntryMoves::Never, Mode::default());
}

/// The same, where side A has times far in the future in places.
#[test]
fn random_changes_with_times_in_the_future_merge_soundly() {
    let mode = Mode {
        future: true,
        base_aware: false,
    };
    run_random_cases(EntryMoves::Tracked, mode);
    run_random_cases(EntryMoves::Untracked, mode);
}

/// The same, where each merge is told which entries its side did not change since the base: the
/// directions still agree, a second merge is no change, and an entry that one side only changed
/// is no conflict.
#[test]
fn random_changes_merge_soundly_with_the_version_both_started_from() {
    let mode = Mode {
        future: false,
        base_aware: true,
    };
    run_random_cases(EntryMoves::Tracked, mode);
    run_random_cases(EntryMoves::Untracked, mode);
    run_random_cases(EntryMoves::Never, mode);
    let mode = Mode {
        future: true,
        base_aware: true,
    };
    run_random_cases(EntryMoves::Tracked, mode);
}

/// A newer side that has no recycle bin (or lost it) does not take the other side's bin away:
/// the bin that exists stays, whichever way the merge goes.
#[test]
fn a_bin_the_newer_side_lacks_is_kept_from_the_other_side() {
    let base = standard();
    let mut a = base.clone();
    let mut b = base;
    a.meta.recyclebin_enabled = Some(true);
    a.meta.recyclebin_uuid = Some(gid(G2).uuid());
    a.meta.recyclebin_changed = Some(at(100));
    b.meta.recyclebin_enabled = Some(true);
    b.meta.recyclebin_uuid = None;
    b.meta.recyclebin_changed = Some(at(200));
    for (dest, source) in [(&a, &b), (&b, &a)] {
        let (m, _) = merged(dest, source);
        assert_eq!(m.meta.recyclebin_uuid, Some(gid(G2).uuid()));
        assert_eq!(m.meta.recyclebin_enabled, Some(true));
        assert_eq!(m.meta.recyclebin_changed, Some(at(200)));
    }
}

/// With equal times and two different bins, the smaller ID is the bin in both directions.
#[test]
fn bins_with_equal_times_are_decided_by_their_ids() {
    let base = standard();
    let mut a = base.clone();
    let mut b = base;
    a.meta.recyclebin_uuid = Some(gid(G2).uuid());
    b.meta.recyclebin_uuid = Some(gid(G1).uuid());
    a.meta.recyclebin_changed = Some(at(100));
    b.meta.recyclebin_changed = Some(at(100));
    for (dest, source) in [(&a, &b), (&b, &a)] {
        let (m, _) = merged(dest, source);
        assert_eq!(m.meta.recyclebin_uuid, Some(gid(G1).uuid()));
    }
}

/// A side that moved an entry and then edited it, against a side that did nothing: the other
/// side's version is nothing but an older version of the same contents, so it is no conflict and
/// no version is filed for it, in both directions.
#[test]
fn a_move_and_an_edit_against_an_untouched_entry_is_no_conflict() {
    let base = standard();
    let mut a = base.clone();
    let b = base;
    move_entry(&mut a, E1, G2, 200);
    edit(&mut a, E1, "edited", 300);
    for (dest, source) in [(&a, &b), (&b, &a)] {
        let (m, log) = merged(dest, source);
        assert_eq!(title(&m, E1), "edited");
        assert!(
            !log.events
                .iter()
                .any(|e| matches!(e.event_type, MergeEventType::Conflict { .. })),
            "{:?}",
            log.events
        );
        assert_eq!(history_titles(&m, E1), history_titles(&a, E1));
    }
}

/// What another program writes for what a file leaves out (the first icon, an enabled Auto-Type
/// block with no sequence) is not a change: no conflict, no version filed, both directions.
#[test]
fn defaults_another_program_writes_are_not_a_change() {
    let base = standard();
    let a = base.clone();
    let mut b = base;
    {
        let e = b.entries.get_mut(&eid(E1)).unwrap();
        e.icon = Some(Icon::BuiltIn(0));
        e.autotype = Some(AutoType {
            enabled: true,
            default_sequence: Some(String::new()),
            ..AutoType::default()
        });
    }
    for (dest, source) in [(&a, &b), (&b, &a)] {
        let (m, log) = merged(dest, source);
        assert!(entry_events(&log, E1).is_empty(), "{:?}", log.events);
        assert!(history_titles(&m, E1).is_empty());
    }
}

/// A custom icon that the other side deleted stays when an entry on either side uses it, in both
/// directions; one nobody uses goes.
#[test]
fn a_deleted_icon_that_an_entry_uses_stays() {
    let id = CustomIconId::from_uuid(Uuid::from_u128(0xa1));
    let unused = CustomIconId::from_uuid(Uuid::from_u128(0xa2));
    let icon = |id: CustomIconId| CustomIcon {
        id,
        entries: HashSet::new(),
        groups: HashSet::new(),
        name: None,
        last_modification_time: Some(at(50)),
        data: vec![1, 2, 3],
    };
    let mut base = standard();
    base.custom_icons.insert(id, icon(id));
    base.custom_icons.insert(unused, icon(unused));
    let mut a = base.clone();
    let mut b = base;
    // b deletes both icons; a makes an entry use one of them
    for icon in [id, unused] {
        b.custom_icons.remove(&icon);
        b.deleted_objects.insert(icon.uuid(), Some(at(100)));
    }
    a.entries.get_mut(&eid(E1)).unwrap().icon = Some(Icon::Custom(id));
    a.entries.get_mut(&eid(E1)).unwrap().times.last_modification = Some(at(200));
    a.rebuild_icon_refs();
    for (dest, source) in [(&a, &b), (&b, &a)] {
        let (m, _) = merged(dest, source);
        assert!(m.custom_icons.contains_key(&id), "the icon in use stays");
        assert!(!m.custom_icons.contains_key(&unused), "the unused one goes");
        assert_eq!(entry(&m, E1).icon, Some(Icon::Custom(id)));
    }
}

// ---- the version that lost is not removed by the limits ---------------------------------------

/// With a count limit, the version that lost (the other side's only edit, the oldest of all)
/// stays and the other versions are trimmed to make room; the same in both directions.
#[test]
fn the_loser_is_kept_when_the_count_limit_would_cut_it() {
    let mut base = standard();
    base.meta.history_max_items = Some(3);
    let mut a = base.clone();
    let mut b = base;
    for (secs, title) in [
        (2002, "pa1"),
        (2004, "pa2"),
        (2006, "pa3"),
        (2008, "pa4"),
        (2010, "pa5"),
    ] {
        edit(&mut a, E1, title, secs);
    }
    edit(&mut b, E1, "pb", 2001);
    let mut results = Vec::new();
    for (dest, source) in [(&a, &b), (&b, &a)] {
        let (m, log) = merged(dest, source);
        assert_eq!(title(&m, E1), "pa5");
        let history = history_titles(&m, E1);
        assert!(history.contains(&"pb".to_string()), "{:?}", history);
        assert_eq!(history.len(), 3, "{history:?}");
        assert!(entry_events(&log, E1)
            .iter()
            .any(|e| matches!(e, MergeEventType::Conflict { .. })));
        results.push(history);
    }
    assert_eq!(results[0], results[1], "the two directions agree");
}

/// A side whose current version has the contents of a version in the winner's history (it
/// restored an old version, so only its times differ) lost nothing, and no conflict is reported,
/// but the history version that stands for it is not trimmed by the limits either.
#[test]
fn a_loser_held_by_content_in_the_winners_history_is_not_trimmed() {
    let mut base = standard();
    base.meta.history_max_items = Some(2);
    let mut a = base.clone();
    let mut b = base;
    for (secs, title) in [(2002, "pa1"), (2004, "pa2"), (2006, "pa3"), (2020, "pa4")] {
        edit(&mut a, E1, title, secs);
    }
    // a's history now: pa2, pa3. b made a version of its own (bx), then took the title of a
    // version that a has (pa2) again
    b.meta.history_max_items = Some(5);
    edit(&mut b, E1, "bx", 2008);
    edit(&mut b, E1, "pa2", 2010);
    b.meta.history_max_items = Some(2);
    assert_eq!(history_titles(&a, E1), vec!["pa2", "pa3"]);
    let mut results = Vec::new();
    for (dest, source) in [(&a, &b), (&b, &a)] {
        let (m, log) = merged(dest, source);
        assert_eq!(title(&m, E1), "pa4");
        let history = history_titles(&m, E1);
        // the version of a's history that has b's contents is still there, though newer ones
        // (b's bx) would have pushed it out
        assert!(history.contains(&"pa2".to_string()), "{:?}", history);
        assert!(
            !entry_events(&log, E1)
                .iter()
                .any(|e| matches!(e, MergeEventType::Conflict { .. })),
            "{:?}",
            entry_events(&log, E1)
        );
        results.push(history);
    }
    assert_eq!(results[0], results[1], "the two directions agree");
}

/// With a size limit that cannot be met without the loser, the loser stays all the same.
#[test]
fn the_loser_is_kept_when_the_size_limit_cannot_be_met() {
    let mut base = standard();
    base.meta.history_max_size = Some(1);
    let mut a = base.clone();
    let mut b = base;
    edit(&mut a, E1, "pa1", 2002);
    edit(&mut a, E1, "pa2", 2004);
    edit(&mut b, E1, "pb", 2001);
    for (dest, source) in [(&a, &b), (&b, &a)] {
        let (m, _) = merged(dest, source);
        assert_eq!(title(&m, E1), "pa2");
        assert_eq!(history_titles(&m, E1), ["pb"]);
    }
}

/// Without a conflict (the other side did not change the entry) nothing is protected: the
/// limits trim as they always do.
#[test]
fn versions_that_lost_nothing_are_trimmed_as_always() {
    let mut base = standard();
    base.meta.history_max_items = Some(2);
    let mut a = base.clone();
    let b = base;
    for (secs, title) in [(2002, "pa1"), (2004, "pa2"), (2006, "pa3"), (2008, "pa4")] {
        edit(&mut a, E1, title, secs);
    }
    let (m, _) = merged(&b, &a);
    assert_eq!(history_titles(&m, E1).len(), 2);
}

// ---- times in the future -----------------------------------------------------------------------

const YEAR_3000: i64 = 32_503_680_000;

/// A deletion record dated in the year 3000 deletes nothing: a deletion is never believed on the
/// strength of a time that is not believed, whatever the entry was edited at, and the record is
/// not kept for an entry that is alive. A real deletion still deletes.
#[test]
fn a_deletion_far_in_the_future_deletes_nothing() {
    for edit_time in [3000, 5000, 7000] {
        let base = standard();
        let mut dest = base.clone();
        edit(&mut dest, E1, "edited", edit_time);
        let mut source = base;
        source.entry_mut(eid(E1)).unwrap().remove();
        source.deleted_objects.insert(eid(E1).uuid(), Some(at(YEAR_3000)));
        let mut m = dest.clone();
        let log = clocked(6000, || m.merge(&source).unwrap());
        assert_eq!(log.implausible_times, 1, "edit at {}", edit_time);
        assert!(m.entries.contains_key(&eid(E1)), "edit at {}", edit_time);
        assert_eq!(title(&m, E1), "edited");
        assert!(!m.deleted_objects.contains_key(&eid(E1).uuid()));
        assert!(log.warnings.iter().any(|w| w.contains("in the future")));
        // merged twice, and the other way round: the same
        let mut again = m.clone();
        let second = clocked(6000, || again.merge(&source).unwrap());
        assert!(second.events.is_empty());
        assert!(again == m);
    }

    // a real deletion (not in the future) still deletes
    let mut source = standard();
    source.entry_mut(eid(E1)).unwrap().remove();
    source.deleted_objects.insert(eid(E1).uuid(), Some(at(5500)));
    let mut m = standard();
    edit(&mut m, E1, "edited", 5000);
    let log = clocked(6000, || m.merge(&source).unwrap());
    assert_eq!(log.implausible_times, 0);
    assert!(!m.entries.contains_key(&eid(E1)));
}

/// The same for an entry whose own time is far in the future: a deletion is not believed against
/// it either, from either side, and so for a group.
#[test]
fn an_entry_or_group_dated_far_in_the_future_is_not_deleted_by_a_real_deletion() {
    let mut alive = standard();
    alive.entries.get_mut(&eid(E1)).unwrap().times.last_modification = Some(at(YEAR_3000));
    alive.groups.get_mut(&gid(G2)).unwrap().times.last_modification = Some(at(YEAR_3000));
    let mut deleted = standard();
    deleted.entry_mut(eid(E1)).unwrap().remove();
    deleted.group_mut(gid(G2)).unwrap().remove();
    deleted.deleted_objects.insert(eid(E1).uuid(), Some(at(5000)));
    deleted.deleted_objects.insert(gid(G2).uuid(), Some(at(5000)));
    let (m, _) = clocked(6000, || merged(&alive, &deleted));
    assert!(m.entries.contains_key(&eid(E1)));
    assert!(m.groups.contains_key(&gid(G2)));
    // the other way round the deletion is not applied and the entry is added back, as alive
    let (m, _) = clocked(6000, || merged(&deleted, &alive));
    assert!(m.entries.contains_key(&eid(E1)));
    assert!(m.groups.contains_key(&gid(G2)));
}

/// A modification far in the future loses to every real edit, in both directions, whatever the
/// time of the real one: the far-future version is the loser, filed in the history, and the entry
/// has the winner's own times. Nothing is rewritten.
#[test]
fn a_modification_far_in_the_future_loses_to_every_real_edit() {
    let base = standard();
    let mut future = base.clone();
    set_current(&mut future, E1, YEAR_3000, "future");
    for real_time in [20, 5000, 7000] {
        let mut real = base.clone();
        edit(&mut real, E1, "real", real_time);
        // the far-future version is the source
        let mut m = real.clone();
        let log = clocked(6000, || m.merge(&future).unwrap());
        assert_eq!(log.implausible_times, 1);
        assert_eq!(title(&m, E1), "real", "real edit at {}", real_time);
        assert_eq!(entry(&m, E1).times.last_modification, Some(at(real_time)));
        assert!(history_titles(&m, E1).contains(&"future".to_string()));
        assert_eq!(
            conflicts_in(&log),
            1,
            "the far-future version is a conflict's loser"
        );
        // ... and the destination
        let mut m = future.clone();
        let log = clocked(6000, || m.merge(&real).unwrap());
        assert_eq!(log.implausible_times, 0, "the source has none: {:?}", log);
        assert_eq!(title(&m, E1), "real", "real edit at {}", real_time);
        assert_eq!(entry(&m, E1).times.last_modification, Some(at(real_time)));
        assert!(history_titles(&m, E1).contains(&"future".to_string()));
        // merged twice: the same
        let mut again = m.clone();
        let second = clocked(6000, || again.merge(&real).unwrap());
        assert!(second.events.is_empty(), "{:?}", second.events);
        assert!(again == m);
    }
    // two far-future times are equal: the destination's stays, and the other is filed
    let mut also_future = base.clone();
    set_current(&mut also_future, E1, YEAR_3000 + 100, "also future");
    let mut m = future.clone();
    let log = clocked(6000, || m.merge(&also_future).unwrap());
    assert_eq!(title(&m, E1), "future");
    assert!(history_titles(&m, E1).contains(&"also future".to_string()));
    assert!(log.warnings.iter().any(|w| w.contains("at the same time")));
}

/// A location change far in the future does not decide the parent: the real move does, in both
/// directions, and the entry keeps the real time of it.
#[test]
fn a_move_far_in_the_future_loses_to_every_real_move() {
    let base = standard();
    let mut real = base.clone();
    move_entry(&mut real, E1, G11, 7000);
    let mut future = base;
    move_entry(&mut future, E1, G2, YEAR_3000);
    for (dest, source) in [(&real, &future), (&future, &real)] {
        let mut m = dest.clone();
        clocked(6000, || m.merge(source).unwrap());
        assert_eq!(entry(&m, E1).parent, gid(G11), "the real move wins");
        assert_eq!(entry(&m, E1).times.location_changed, Some(at(7000)));
    }
}

/// Every time that is compared is believed or not by the same rule: those of the meta data, of
/// groups, of deletion records and of custom data of the meta data are counted when the source
/// has them and the destination does not hold the same (those of history versions and of entries'
/// custom data are not: see `history_versions_and_custom_data_of_the_source_keep_their_times`),
/// and none is believed or changed.
#[test]
fn every_time_that_is_compared_is_believed_or_counted() {
    let mut source = standard();
    let future = Some(at(YEAR_3000));
    source.groups.get_mut(&gid(G2)).unwrap().times.last_modification = future;
    source.groups.get_mut(&gid(G2)).unwrap().times.location_changed = future;
    source.groups.get_mut(&gid(G2)).unwrap().notes = Some("theirs".to_string());
    source.meta.database_name = Some("theirs".to_string());
    source.meta.database_name_changed = future;
    source.meta.settings_changed = future;
    source.meta.recyclebin_changed = future;
    source.deleted_objects.insert(Uuid::from_u128(0x77), future);
    source.meta.custom_data.insert(
        "k".to_string(),
        CustomDataItem {
            value: Some(CustomDataValue::String("v".to_string())),
            last_modification_time: future,
        },
    );
    let dest = standard();
    let mut m = dest.clone();
    let log = clocked(100, || m.merge(&source).unwrap());
    assert_eq!(log.implausible_times, 7);
    // nothing of the source's was believed: the groups, the name and the settings are the
    // destination's, and no time was rewritten
    assert_eq!(m.groups[&gid(G2)], dest.groups[&gid(G2)]);
    assert_eq!(m.meta.database_name, dest.meta.database_name);
    assert_eq!(m.meta.database_name_changed, dest.meta.database_name_changed);
    assert_eq!(m.meta.settings_changed, dest.meta.settings_changed);
    assert_eq!(m.meta.recyclebin_changed, dest.meta.recyclebin_changed);
    // a record and an item that the destination did not have are taken as they are (nothing is
    // rewritten)
    assert_eq!(m.deleted_objects.get(&Uuid::from_u128(0x77)), Some(&future));
    // the source still has the times the destination does not hold; the record and the item are
    // held now, so they are not counted again
    let log = clocked(100, || m.clone().merge(&source).unwrap());
    assert_eq!(log.implausible_times, 5, "{:?}", log.warnings);
    // an identical copy has none
    let log = clocked(100, || m.merge(&m.clone()).unwrap());
    assert_eq!(log.implausible_times, 0);
}

/// The same rule in both directions for the metadata, the custom icons and the deletion records:
/// the plausible time wins over the implausible one, whichever side holds which.
#[test]
fn a_plausible_time_beats_an_implausible_one_in_both_directions() {
    let mut real = standard();
    real.meta.database_name = Some("real".to_string());
    real.meta.database_name_changed = Some(at(500));
    let mut far = standard();
    far.meta.database_name = Some("far".to_string());
    far.meta.database_name_changed = Some(at(YEAR_3000));
    for (dest, source) in [(&real, &far), (&far, &real)] {
        let mut m = dest.clone();
        clocked(1000, || m.merge(source).unwrap());
        assert_eq!(m.meta.database_name.as_deref(), Some("real"));
        assert_eq!(m.meta.database_name_changed, Some(at(500)));
    }
    // two implausible times are equal: the destination's stays, whatever the dates
    let mut also_far = far.clone();
    also_far.meta.database_name = Some("also far".to_string());
    also_far.meta.database_name_changed = Some(at(YEAR_3000 + 5));
    let mut m = far.clone();
    clocked(1000, || m.merge(&also_far).unwrap());
    assert_eq!(m.meta.database_name.as_deref(), Some("far"));
    assert_eq!(m.meta.database_name_changed, Some(at(YEAR_3000)));
}

// ---- stale back-references ---------------------------------------------------------------------

/// A deletion in the merge does not drop pool data that a history version still uses, even when
/// the back-references of the destination were stale (missing) before the merge.
#[test]
fn a_deletion_does_not_drop_what_a_history_version_uses_when_references_are_stale() {
    let mut base = standard();
    add_entry(&mut base, G2, 0x300, "other", 10);
    pool(&mut base, 0, A_BYTES, false);
    // the version of E1 and the entry 0x300 both use the item; the entry is deleted by the source
    file_version(&mut base, E1, 5, "old", &[("f", 0)]);
    attach(&mut base, 0x300, None, "z", 0);
    settle(&mut base);
    let mut dest = base.clone();
    let mut source = base;
    source.entry_mut(eid(0x300)).unwrap().remove();
    source.deleted_objects.insert(eid(0x300).uuid(), Some(at(500)));
    // the destination's back-references forget the version: stale
    for attachment in dest.attachments.values_mut() {
        attachment
            .entries
            .retain(|(id, version)| *id != eid(E1) || version.is_none());
    }
    let (m, _) = merged(&dest, &source);
    assert!(!m.entries.contains_key(&eid(0x300)));
    assert_eq!(version_attachments(&m, E1, 0), [content("f", A_BYTES, false)]);
}

// ---- events and the limits ---------------------------------------------------------------------

/// A union of histories that the limits then undo is no change: no event.
#[test]
fn a_history_union_that_the_limits_undo_is_no_event() {
    let mut base = standard();
    base.meta.history_max_items = Some(2);
    let mut a = base.clone();
    // a has two newer versions; b has older ones only
    edit(&mut a, E1, "a1", 3000);
    edit(&mut a, E1, "a2", 3002);
    edit(&mut a, E1, "a3", 3004);
    let mut b = a.clone();
    // b's history holds an older version that a does not have, which the limit would cut
    file_version(&mut b, E1, 1, "ancient", &[]);
    let (m, log) = merged(&a, &b);
    assert_eq!(history_titles(&m, E1), history_titles(&a, E1));
    assert!(entry_events(&log, E1).is_empty(), "{:?}", log.events);
}

/// A history union that stays is an update.
#[test]
fn a_history_union_that_stays_is_an_update() {
    let base = standard();
    let mut a = base.clone();
    let mut b = base;
    file_version(&mut b, E1, 1, "ancient", &[]);
    let (m, log) = merged(&a, &b);
    assert!(history_titles(&m, E1).contains(&"ancient".to_string()));
    assert!(matches!(
        entry_events(&log, E1).as_slice(),
        [MergeEventType::Updated]
    ));
    a.entries.clear();
}

// ---- the second review: digests, times in the future, the version both started from -----------

fn conflicts_in(log: &MergeLog) -> usize {
    log.events
        .iter()
        .filter(|e| matches!(e.event_type, MergeEventType::Conflict { .. }))
        .count()
}

fn ids(list: &[u128]) -> HashSet<EntryId> {
    list.iter().map(|n| eid(*n)).collect()
}

/// `dest.merge_with(source, options)` on a copy, with the references checked.
fn merged_with(dest: &Database, source: &Database, options: &MergeOptions) -> (Database, MergeLog) {
    let mut db = dest.clone();
    let log = db.merge_with(source, options).unwrap();
    db.assert_refs_consistent();
    (db, log)
}

/// Two entries that differ (one has tags, the other an attachment) once had the same digest, when
/// the lists in it had no element counts: a version was dropped as a duplicate of another.
#[test]
fn versions_that_differ_never_have_the_same_digest() {
    let mut db = standard();
    {
        let mut e = db.entry_mut(eid(E1)).unwrap();
        e.add_attachment("n", Value::unprotected(b"attachments".to_vec()));
    }
    let with_attachment = db.entries[&eid(E1)].clone();
    let mut with_tags = with_attachment.clone();
    with_tags.attachments.clear();
    with_tags.tags = vec!["attachments".into(), "n".into(), "\u{0}".into()];
    assert_ne!(with_tags, with_attachment);
    let digests = Digests::default();
    assert_ne!(
        digests.content(&db, &with_tags),
        digests.content(&db, &with_attachment)
    );
    assert!(digests.differ(&db, &with_tags, &with_attachment));

    // lists of other sizes, split at other places
    let mut a = with_attachment.clone();
    a.attachments.clear();
    a.tags = vec!["x".into(), "y".into()];
    let mut b = a.clone();
    b.tags = vec!["x".into()];
    b.fields
        .insert("y".to_string(), Value::unprotected(String::new()));
    assert_ne!(digests.content(&db, &a), digests.content(&db, &b));

    // histories that hold one each keep both
    let mut log = MergeLog::default();
    let merged = merge_history(
        &digests,
        &db,
        &History {
            entries: vec![with_tags],
        },
        &History {
            entries: vec![with_attachment],
        },
        &mut log,
    );
    assert_eq!(merged.entries.len(), 2);
}

/// What the digest does not tell apart is what the merge takes as the same: the first icon and
/// "no icon", an enabled Auto-Type block and none, the same protection and data under another
/// attachment ID.
#[test]
fn the_digest_ignores_ids_and_what_other_programs_write_for_defaults() {
    let mut db = standard();
    pool(&mut db, 0, A_BYTES, false);
    pool(&mut db, 1, A_BYTES, false);
    attach(&mut db, E1, None, "f", 0);
    let mut other = db.entries[&eid(E1)].clone();
    other.attachments.insert("f".to_string(), AttachmentId::new(1));
    other.icon = Some(Icon::BuiltIn(0));
    let digests = Digests::default();
    assert!(!digests.differ(&db, &db.entries[&eid(E1)], &other));
    other.tags.push("t".to_string());
    assert!(digests.differ(&db, &db.entries[&eid(E1)], &other));
}

/// Merging a database with an identical copy of itself changes nothing, though it holds times
/// that are far in the future in a history version, in the custom data of an entry and of a group,
/// in a current entry, a group and a record of deletion. No time is rewritten; a second merge with
/// another clock is no change either.
#[test]
fn a_merge_with_an_identical_copy_changes_nothing_whatever_times_it_holds() {
    let mut db = standard();
    edit(&mut db, E1, "v1", 20);
    edit(&mut db, E1, "v2", 30);
    let future = at(1000 + 10 * 86_400);
    {
        let entry = db.entries.get_mut(&eid(E1)).unwrap();
        entry.history.as_mut().unwrap().entries[0].times.last_modification = Some(future);
        entry.custom_data.insert(
            "k".into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("v".into())),
                last_modification_time: Some(future),
            },
        );
        entry.history.as_mut().unwrap().entries[1].custom_data.insert(
            "h".into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("v".into())),
                last_modification_time: Some(future),
            },
        );
    }
    db.groups.get_mut(&gid(G2)).unwrap().custom_data.insert(
        "g".into(),
        CustomDataItem {
            value: Some(CustomDataValue::String("v".into())),
            last_modification_time: Some(future),
        },
    );
    db.deleted_objects.insert(Uuid::from_u128(0x77), Some(future));
    let copy = db.clone();
    let before = db.clone();
    for now in [1000, 2000, 3000] {
        let log = clocked(now, || db.merge(&copy).unwrap());
        assert!(db == before, "the database changed at {}", now);
        assert!(log.events.is_empty(), "events at {}: {:?}", now, log.events);
        assert_eq!(conflicts_in(&log), 0);
    }
    // the times of a version and of custom data are not counted, and a record of
    // deletion that the destination has just so is the same record
    let log = clocked(1000, || db.clone().merge(&copy).unwrap());
    assert_eq!(log.implausible_times, 0);
    let mut without_record = copy.clone();
    without_record.deleted_objects.clear();
    let log = clocked(1000, || db.clone().merge(&without_record).unwrap());
    assert_eq!(log.implausible_times, 0);
    let mut elsewhere = standard();
    elsewhere
        .deleted_objects
        .insert(Uuid::from_u128(0x78), Some(future));
    let log = clocked(1000, || db.clone().merge(&elsewhere).unwrap());
    assert_eq!(log.implausible_times, 1);

    // with the current entry, a group and the settings in the future as well
    let mut db = before;
    db.entries.get_mut(&eid(E1)).unwrap().times.last_modification = Some(future);
    db.groups.get_mut(&gid(G2)).unwrap().times.last_modification = Some(future);
    db.meta.settings_changed = Some(future);
    let copy = db.clone();
    let before = db.clone();
    for now in [1000, 2000] {
        let log = clocked(now, || db.merge(&copy).unwrap());
        assert!(db == before, "the database changed at {}", now);
        assert!(log.events.is_empty(), "events at {}: {:?}", now, log.events);
    }
}

/// A source whose history versions and custom data carry times in the future arrives as it is:
/// they are part of what makes a version the same version.
#[test]
fn history_versions_and_custom_data_of_the_source_keep_their_times() {
    let base = standard();
    let mut source = base.clone();
    edit(&mut source, E1, "v1", 20);
    let future = at(1000 + 10 * 86_400);
    {
        let entry = source.entries.get_mut(&eid(E1)).unwrap();
        entry.history.as_mut().unwrap().entries[0].times.last_modification = Some(future);
        entry.custom_data.insert(
            "k".into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("v".into())),
                last_modification_time: Some(future),
            },
        );
    }
    let (m, log) = {
        let mut db = base.clone();
        let log = clocked(1000, || db.merge(&source).unwrap());
        (db, log)
    };
    assert_eq!(log.implausible_times, 0);
    assert_eq!(history_times(&m, E1), vec![Some(future)]);
    assert_eq!(
        entry(&m, E1).custom_data["k"].last_modification_time,
        Some(future)
    );
}

/// A lone big attachment that every version of an entry shares is hashed once, not once per
/// version and pass. (In release, 10 versions of 20 MB: 14 ms; hashing it per version and pass
/// took 339 ms.) The bound is generous: it is only to catch a return of the quadratic cost.
#[test]
fn a_big_attachment_shared_by_all_versions_is_hashed_once() {
    let mut db = standard();
    {
        let mut e = db.entry_mut(eid(E1)).unwrap();
        e.add_attachment("big", Value::unprotected(vec![7u8; 20 * 1024 * 1024]));
    }
    db.meta.history_max_items = Some(20);
    for i in 0..10 {
        edit(&mut db, E1, &format!("v{}", i), 20 + i);
    }
    let copy = db.clone();
    let start = std::time::Instant::now();
    clocked(100, || db.merge(&copy).unwrap());
    let elapsed = start.elapsed();
    eprintln!(
        "a merge of an identical copy with 10 versions sharing 20 MB: {:?}",
        elapsed
    );
    assert!(elapsed < std::time::Duration::from_secs(20), "{:?}", elapsed);
}

// ---- the version both sides started from ---------------------------------------------------------

/// The destination did not change the entry since the base, and the source's version of it
/// is newer: the ordinary "the other program edited it" case. No conflict, the event is an update,
/// and the destination's old version is in the history like any edit would put it. It is
/// protected from this merge's limits like a conflict's loser (it may be a version that the
/// winner never saw, see `a_loser_the_winner_never_saw_is_kept_without_a_conflict`), except
/// with a limit of 0: then nothing is kept.
#[test]
fn a_newer_source_updates_an_entry_the_destination_did_not_change_without_a_conflict() {
    for (limit, kept) in [(0, vec![]), (10, vec!["base"])] {
        let mut base = standard();
        base.meta.history_max_items = Some(limit);
        let mut source = base.clone();
        edit(&mut source, E1, "edited elsewhere", 20);
        let options = MergeOptions::default().unchanged_in_destination(ids(&[E1]));
        let (m, log) = merged_with(&base, &source, &options);
        assert_eq!(title(&m, E1), "edited elsewhere");
        assert_eq!(history_titles(&m, E1), kept, "limit {}", limit);
        assert_eq!(conflicts_in(&log), 0);
        assert!(matches!(
            entry_events(&log, E1).as_slice(),
            [MergeEventType::Updated]
        ));
        assert_stable_with(&m, &source, &options);
    }
    // without the option: a conflict whose loser is kept over the limit of 0
    let mut base = standard();
    base.meta.history_max_items = Some(0);
    let mut source = base.clone();
    edit(&mut source, E1, "edited elsewhere", 20);
    let (m, log) = merged(&base, &source);
    assert_eq!(conflicts_in(&log), 1);
    assert_eq!(history_titles(&m, E1), ["base"]);
}

/// The loser of an update that is no conflict is a version the winner never saw (a stale device
/// that edited an older version several times): it is filed and protected from the limits of the
/// merge, so that it is not lost: the versions of the winner that are not protected make room for
/// it. No conflict is reported. With a limit of 0 nothing is kept.
#[test]
fn a_loser_the_winner_never_saw_is_kept_without_a_conflict() {
    for limit in [1, 2, 3] {
        let mut base = standard();
        base.meta.history_max_items = Some(limit);
        // the destination saved a password-like change that the file does not have
        let mut dest = base.clone();
        edit(&mut dest, E1, "unseen", 15);
        // the source edited the old version limit + 1 times, later
        let mut source = base.clone();
        for k in 0..=limit {
            edit(&mut source, E1, &format!("stale {k}"), 20 + 2 * k as i64);
        }
        let options = MergeOptions::default().unchanged_in_destination(ids(&[E1]));
        let (m, log) = merged_with(&dest, &source, &options);
        assert_eq!(title(&m, E1), format!("stale {limit}"));
        assert!(
            history_titles(&m, E1).contains(&"unseen".to_string()),
            "limit {}: {:?}",
            limit,
            history_titles(&m, E1)
        );
        // (the versions that are not protected make room: the oldest of them goes)
        assert_eq!(history_titles(&m, E1).len(), limit as usize, "limit {}", limit);
        assert_eq!(conflicts_in(&log), 0, "limit {}", limit);
        assert!(matches!(
            entry_events(&log, E1).as_slice(),
            [MergeEventType::Updated]
        ));
        // (the same source merged again would bring back the version of its own that the limit
        // took out, and the limit would then take the oldest, as it always does: a vault
        // merges the file again only when it has changed, and has written this one by then)
        // the next edit applies the limit
        let mut edited = m.clone();
        edit(&mut edited, E1, "next", 90);
        assert_eq!(history_titles(&edited, E1).len(), limit as usize);
    }
    // a limit of 0 keeps nothing
    let mut base = standard();
    base.meta.history_max_items = Some(0);
    let mut dest = base.clone();
    edit(&mut dest, E1, "unseen", 15);
    let mut source = base;
    edit(&mut source, E1, "stale", 20);
    let options = MergeOptions::default().unchanged_in_destination(ids(&[E1]));
    let (m, log) = merged_with(&dest, &source, &options);
    assert_eq!(history_titles(&m, E1), Vec::<String>::new());
    assert_eq!(conflicts_in(&log), 0);
}

/// The destination's version that lost is in `filed_destination_versions` exactly when the merge
/// put it in the history and protected it: not when the winner's history held it, not when the
/// source lost, not with a limit of 0 for an ordinary update.
#[test]
fn the_log_names_the_destination_versions_that_were_filed_and_protected() {
    let mut base = standard();
    base.meta.history_max_items = Some(2);
    let mut dest = base.clone();
    edit(&mut dest, E1, "unseen", 15);
    let mut source = base.clone();
    edit(&mut source, E1, "stale", 20);
    let update = MergeOptions::default().unchanged_in_destination(ids(&[E1]));

    // an ordinary update and a conflict alike
    for options in [update.clone(), MergeOptions::default()] {
        let (m, log) = merged_with(&dest, &source, &options);
        let versions = m.entry_versions(&ids(&[E1]));
        assert_eq!(log.filed_destination_versions.len(), 1);
        let (id, digest) = log.filed_destination_versions[0];
        assert_eq!(id, eid(E1));
        assert!(versions[&eid(E1)].history.contains(&digest));
        // (the version is the destination's: its digest is the one the destination had)
        assert_eq!(dest.entry_versions(&ids(&[E1]))[&eid(E1)].current, digest);
    }
    // the source lost: the destination's version stays, nothing of the destination's is filed
    let (_, log) = merged_with(&source, &dest, &MergeOptions::default());
    assert!(log.filed_destination_versions.is_empty());
    // the winner's history holds the loser (the destination is the base, the source edited it)
    let (_, log) = merged_with(&base, &source, &update);
    assert!(log.filed_destination_versions.is_empty());
    // a limit of 0 keeps nothing of an ordinary update
    let mut zero = dest.clone();
    zero.meta.history_max_items = Some(0);
    let (_, log) = merged_with(&zero, &source, &update);
    assert!(log.filed_destination_versions.is_empty());
}

/// The loser's contents are held by the winner's history only as an OLD version (the destination
/// changed the title and put it back, the file's author edited later): the version that stands
/// for the loser is protected too, or the union of the histories pushes it out and the contents
/// are nowhere.
#[test]
fn the_version_of_the_winners_history_that_holds_the_loser_is_protected() {
    let mut base = standard();
    base.meta.history_max_items = Some(2);
    let mut dest = base.clone();
    edit(&mut dest, E1, "changed", 15);
    edit(&mut dest, E1, "base", 17); // put back
    let mut source = base.clone();
    edit(&mut source, E1, "b1", 20);
    edit(&mut source, E1, "b2", 22);
    for options in [
        MergeOptions::default().unchanged_in_destination(ids(&[E1])),
        MergeOptions::default(),
    ] {
        let (m, log) = merged_with(&dest, &source, &options);
        assert_eq!(title(&m, E1), "b2");
        assert!(
            history_titles(&m, E1).contains(&"base".to_string()),
            "{:?}",
            history_titles(&m, E1)
        );
        // (it is the winner's own version: nothing was filed from the destination)
        assert!(log.filed_destination_versions.is_empty());
        // and the next edit applies the limit
        let mut edited = m.clone();
        edit(&mut edited, E1, "next", 90);
        assert_eq!(history_titles(&edited, E1).len(), 2);
    }
}

/// `protected_versions` keeps a version that an earlier merge filed through a later merge, which
/// would trim it otherwise; a digest that is not in the history does nothing.
#[test]
fn protected_versions_are_not_trimmed_by_a_later_merge() {
    let mut base = standard();
    base.meta.history_max_items = Some(1);
    let mut dest = base.clone();
    edit(&mut dest, E1, "unseen", 15);
    let mut source = base.clone();
    edit(&mut source, E1, "stale 0", 20);
    edit(&mut source, E1, "stale 1", 22);
    let update = MergeOptions::default().unchanged_in_destination(ids(&[E1]));
    let (m, log) = merged_with(&dest, &source, &update);
    assert!(history_titles(&m, E1).contains(&"unseen".to_string()));
    let owed: HashMap<EntryId, HashSet<[u8; 32]>> = log
        .filed_destination_versions
        .iter()
        .map(|(id, digest)| (*id, HashSet::from([*digest])))
        .collect();

    // the file changes again before the version is written anywhere
    let mut source2 = source.clone();
    edit(&mut source2, E1, "stale 2", 30);
    let (plain, _) = merged_with(&m, &source2, &MergeOptions::default());
    assert!(
        !history_titles(&plain, E1).contains(&"unseen".to_string()),
        "{:?}",
        history_titles(&plain, E1)
    );
    let mut protect = MergeOptions::default().protected_versions(owed.clone());
    let (kept, _) = merged_with(&m, &source2, &protect);
    assert!(
        history_titles(&kept, E1).contains(&"unseen".to_string()),
        "{:?}",
        history_titles(&kept, E1)
    );
    // a digest that no version has changes nothing
    protect =
        MergeOptions::default().protected_versions(HashMap::from([(eid(E1), HashSet::from([[7u8; 32]]))]));
    let (same, _) = merged_with(&m, &source2, &protect);
    assert!(same == plain);
}

/// `Debug` of the log, the options and the versions shows counts, never a digest.
#[test]
fn debug_text_holds_no_digest() {
    let digest = [201u8; 32];
    let mut base = standard();
    base.meta.history_max_items = Some(2);
    let mut dest = base.clone();
    edit(&mut dest, E1, "unseen", 15);
    let mut source = base.clone();
    edit(&mut source, E1, "stale", 20);
    let options = MergeOptions::default()
        .unchanged_in_destination(ids(&[E1]))
        .protected_versions(HashMap::from([(eid(E1), HashSet::from([digest]))]));
    let (m, log) = merged_with(&dest, &source, &options);
    assert_eq!(log.filed_destination_versions.len(), 1);
    let mut versions = m.entry_versions(&ids(&[E1]));
    versions.get_mut(&eid(E1)).unwrap().history.insert(digest);
    let own = log.filed_destination_versions[0].1;
    for text in [
        format!("{log:?}"),
        format!("{options:?}"),
        format!("{versions:?}"),
    ] {
        // (a digest would print as a list of its bytes)
        assert!(!text.contains("201"), "{text}");
        let first_bytes = format!("{}", own[0]);
        assert!(!text.contains(&format!("[{first_bytes}, {}", own[1])), "{text}");
    }
    assert!(format!("{options:?}").contains("1 versions of 1 entries"));
    assert!(format!("{log:?}").contains("filed_destination_versions: 1"));
}

/// An entry in `ignore_entry_contents` keeps its contents and history; its place is still merged.
#[test]
fn ignored_entries_keep_their_contents_and_history_but_move() {
    let base = standard();
    let mut dest = base.clone();
    edit(&mut dest, E1, "ours", 15);
    let mut source = base.clone();
    edit(&mut source, E1, "theirs", 20);
    move_entry(&mut source, E1, G2, 25);
    let options = MergeOptions::default().ignore_entry_contents(ids(&[E1]));
    let (m, log) = merged_with(&dest, &source, &options);
    assert_eq!(title(&m, E1), "ours");
    assert_eq!(history_titles(&m, E1), ["base"]);
    assert_eq!(entry(&m, E1).parent, gid(G2));
    assert!(log.filed_destination_versions.is_empty());
    assert_eq!(conflicts_in(&log), 0);
}

/// `entry_versions` and `implausible_entries`.
#[test]
fn entry_versions_name_the_current_version_and_the_history() {
    let mut db = standard();
    edit(&mut db, E1, "one", 15);
    edit(&mut db, E1, "two", 17);
    let versions = db.entry_versions(&ids(&[E1, 0x999]));
    assert_eq!(versions.len(), 1);
    let v = &versions[&eid(E1)];
    assert_eq!(v.history.len(), 2);
    assert!(!v.history.contains(&v.current));
    assert!(db.implausible_entries().is_empty());
    // the current version, once it is a version of the history, has the same digest
    edit(&mut db, E1, "three", 19);
    let later = db.entry_versions(&ids(&[E1]));
    assert!(later[&eid(E1)].history.contains(&v.current));
    // a time more than a day ahead
    clocked(100, || {
        db.entry_mut(eid(E1)).unwrap().times.last_modification = Some(at(YEAR_3000));
    });
    clocked(100, || {
        assert_eq!(db.implausible_entries(), ids(&[E1]));
    });
}

/// A source that is OLDER than the destination's version cannot make the destination lose it,
/// whatever the base says: the destination's version stays. If the source's version is one that
/// the destination's history holds (a copy from before the destination's edit: a stale device, a
/// restored backup) nothing is filed and nothing is reported.
#[test]
fn an_older_source_does_not_roll_back_the_destination() {
    let base = standard();
    let mut dest = base.clone();
    edit(&mut dest, E1, "saved", 20);
    // the file is the base again: older, and in the destination's history
    let options = MergeOptions::default().unchanged_in_destination(ids(&[E1]));
    let (m, log) = merged_with(&dest, &base, &options);
    assert_eq!(title(&m, E1), "saved");
    assert_eq!(history_titles(&m, E1), ["base"]);
    assert_eq!(conflicts_in(&log), 0);
    assert!(entry_events(&log, E1).is_empty(), "{:?}", entry_events(&log, E1));
    assert_stable_with(&m, &base, &options);
    // the same, when the source says it did not change the entry since the base (it is the base)
    let options = MergeOptions::default().unchanged_in_source(ids(&[E1]));
    let (m, log) = merged_with(&dest, &base, &options);
    assert_eq!(title(&m, E1), "saved");
    assert_eq!(conflicts_in(&log), 0);

    // an edit made on a stale device, with an older time than the destination's: a real edit and
    // not a rollback, which cannot be told apart: it loses by time, is filed and reported
    let mut stale = base.clone();
    edit(&mut stale, E1, "stale edit", 15);
    let (m, log) = merged_with(
        &dest,
        &stale,
        &MergeOptions::default().unchanged_in_destination(ids(&[E1])),
    );
    assert_eq!(title(&m, E1), "saved");
    assert_eq!(history_titles(&m, E1), ["base", "stale edit"]);
    assert_eq!(conflicts_in(&log), 1);
}

/// A stale device edits the same entry LATER than the destination did (the destination has not
/// changed it since it saved): the stale edit wins by time, the destination's saved version is in
/// the history, not protected, and no conflict is reported.
#[test]
fn a_stale_edit_of_the_same_entry_leaves_the_other_version_in_the_history() {
    let base = standard();
    let mut dest = base.clone();
    edit(&mut dest, E1, "saved", 20);
    let mut stale = base.clone();
    edit(&mut stale, E1, "stale edit", 30);
    // the destination's base is its saved state; the file is based on the older one
    let options = MergeOptions::default().unchanged_in_destination(ids(&[E1]));
    let (m, log) = merged_with(&dest, &stale, &options);
    assert_eq!(title(&m, E1), "stale edit");
    assert_eq!(history_titles(&m, E1), ["base", "saved"]);
    assert_eq!(conflicts_in(&log), 0);
    assert!(matches!(
        entry_events(&log, E1).as_slice(),
        [MergeEventType::Updated]
    ));
    assert_stable_with(&m, &stale, &options);
    // with a limit of 0 nothing is kept
    let mut dest0 = dest.clone();
    dest0.meta.history_max_items = Some(0);
    let (m, _) = merged_with(&dest0, &stale, &options);
    assert_eq!(title(&m, E1), "stale edit");
    assert_eq!(history_titles(&m, E1), Vec::<String>::new());
}

/// The same the other way round: the source did not change the entry since the base and the
/// destination's version is newer: the destination's stays, nothing is reported, and the version
/// of the source is in the history only if the destination's history lacks it (it does not).
#[test]
fn a_source_that_did_not_change_an_older_entry_leaves_the_destinations_version() {
    let mut base = standard();
    base.meta.history_max_items = Some(0);
    let mut dest = base.clone();
    edit(&mut dest, E1, "edited here", 20);
    let options = MergeOptions::default().unchanged_in_source(ids(&[E1]));
    let (m, log) = merged_with(&dest, &base, &options);
    assert_eq!(title(&m, E1), "edited here");
    assert_eq!(history_titles(&m, E1), Vec::<String>::new());
    assert_eq!(conflicts_in(&log), 0);
    assert!(entry_events(&log, E1).is_empty(), "{:?}", entry_events(&log, E1));
    assert_stable_with(&m, &base, &options);
    // without the option: a conflict
    let (_, log) = merged(&dest, &base);
    assert_eq!(conflicts_in(&log), 1);
}

/// Both sides changed the entry: the rules of a conflict as ever (the options name nothing).
#[test]
fn an_entry_both_sides_changed_is_a_conflict_whose_loser_is_kept() {
    let mut base = standard();
    base.meta.history_max_items = Some(0);
    let mut a = base.clone();
    let mut b = base.clone();
    edit(&mut a, E1, "a", 20);
    edit(&mut b, E1, "b", 30);
    // the base says that neither side has the base's version: nothing is unchanged
    let options = MergeOptions::default();
    let (m, log) = merged_with(&a, &b, &options);
    assert_eq!(title(&m, E1), "b");
    assert_eq!(history_titles(&m, E1), ["a"]);
    assert_eq!(conflicts_in(&log), 1);
}

/// Deletions are decided by the times alone, in both directions, whatever the caller knows of the
/// version both started from: a deletion older than the last touch of the entry (an edit, or a
/// move: an entry that was only moved here after the other side deleted it stays) does not delete
/// it; one at or after it does.
#[test]
fn a_deletion_is_decided_by_the_times_whatever_the_options_say() {
    let base = standard();
    let both = |n: u128| {
        MergeOptions::default()
            .unchanged_in_destination(ids(&[n]))
            .unchanged_in_source(ids(&[n]))
    };
    for (deleted_at, goes) in [(5, false), (10, true), (15, true)] {
        // the source deleted the entry
        let mut source = base.clone();
        source.entry_mut(eid(E1)).unwrap().remove();
        source
            .deleted_objects
            .insert(eid(E1).uuid(), Some(at(deleted_at)));
        for options in [MergeOptions::default(), both(E1)] {
            let (m, _) = merged_with(&base, &source, &options);
            assert_eq!(
                !m.entries.contains_key(&eid(E1)),
                goes,
                "deleted at {}",
                deleted_at
            );
        }
        // the destination deleted it
        let mut dest = base.clone();
        dest.entry_mut(eid(E1)).unwrap().remove();
        dest.deleted_objects.insert(eid(E1).uuid(), Some(at(deleted_at)));
        for options in [MergeOptions::default(), both(E1)] {
            let (m, _) = merged_with(&dest, &base, &options);
            assert_eq!(
                !m.entries.contains_key(&eid(E1)),
                goes,
                "deleted at {}",
                deleted_at
            );
        }
    }
    // an entry that was only moved here, after the other side's deletion, stays
    let mut moved = base.clone();
    move_entry(&mut moved, E1, G2, 40);
    let mut deleted = base.clone();
    deleted.entry_mut(eid(E1)).unwrap().remove();
    deleted.deleted_objects.insert(eid(E1).uuid(), Some(at(20)));
    let options = MergeOptions::default().unchanged_in_destination(ids(&[E1]));
    let (m, _) = merged_with(&moved, &deleted, &options);
    assert!(m.entries.contains_key(&eid(E1)));
    assert_eq!(entry(&m, E1).parent, gid(G2));
}

/// An entry that the destination moved and did not edit, against the source's edit that is older
/// than the move (a move bumps the modification time): by time the destination's version is the
/// entry and the edit is the loser, which cannot be told from a stale device's real edit, so it is
/// filed and reported as a conflict; the place is the newer move's. With the edit newer than the
/// move, the edit is the entry (an update, no conflict) and the place is still the move's.
#[test]
fn an_entry_that_was_only_moved_is_decided_by_time_and_keeps_its_place() {
    let mut base = standard();
    base.meta.history_max_items = Some(10);
    let mut dest = base.clone();
    move_entry(&mut dest, E1, G2, 40);
    // (a program that bumps the modification time with a move, as KeePassXC does)
    dest.entries.get_mut(&eid(E1)).unwrap().times.last_modification = Some(at(40));
    let options = MergeOptions::default().unchanged_in_destination(ids(&[E1]));
    let mut older = base.clone();
    edit(&mut older, E1, "edited", 20);
    let (m, log) = merged_with(&dest, &older, &options);
    assert_eq!(title(&m, E1), "base");
    assert_eq!(entry(&m, E1).parent, gid(G2));
    assert_eq!(history_titles(&m, E1), ["base", "edited"]);
    assert_eq!(conflicts_in(&log), 1);
    let mut newer = base.clone();
    edit(&mut newer, E1, "edited", 50);
    let (m, log) = merged_with(&dest, &newer, &options);
    assert_eq!(title(&m, E1), "edited");
    assert_eq!(entry(&m, E1).parent, gid(G2));
    assert_eq!(conflicts_in(&log), 0);
}

/// The digests of the states of two databases say which entries one has not changed since the
/// other: a move, a look and a changed history are no change; an edit, even to the same title
/// after an edit, is the state it is.
#[test]
fn the_state_digests_tell_the_entries_that_changed() {
    let base = standard();
    let before = base.current_state_digests();
    let mut db = base.clone();
    move_entry(&mut db, E1, G2, 20);
    assert_eq!(db.current_state_digests(), before);
    edit(&mut db, E1, "changed", 30);
    assert_ne!(db.current_state_digests()[&eid(E1)], before[&eid(E1)]);
    edit(&mut db, E1, "base", 40);
    assert_eq!(db.current_state_digests(), before, "an edit that was undone");
}

fn assert_stable_with(merged: &Database, source: &Database, options: &MergeOptions) {
    let mut again = merged.clone();
    let log = again.merge_with(source, options).unwrap();
    assert_eq!(log.events.len(), 0, "a second merge reported {:?}", log.events);
    assert!(again == *merged, "a second merge changed the database");
}

/// The loser of a conflict is in the history of the database right after the merge that filed
/// it, and in the file that is saved then. From then on the limit applies to it like to any
/// version: the winner, which picks the file up, trims it (limit 1, the loser older than the
/// versions the winner has), and so it is gone on both sides. That is what a limit says.
#[test]
fn the_loser_is_in_the_history_after_its_merge_and_the_limit_applies_to_it_afterwards() {
    let base = {
        let mut db = standard();
        db.meta.history_max_items = Some(1);
        db
    };
    let mut a = base.clone();
    let mut b = base;
    edit(&mut b, E1, "B", 20);
    edit(&mut a, E1, "A1", 30);
    edit(&mut a, E1, "A2", 40);
    assert_eq!(history_titles(&a, E1), ["A1"]);
    // B's merging save
    let (file, log) = {
        let mut file = b.clone();
        let log = clocked(50, || file.merge(&a).unwrap());
        (file, log)
    };
    assert_eq!(conflicts_in(&log), 1);
    assert_eq!(history_titles(&file, E1), ["B"]);
    // A picks it up: the limit applies to the version like to any other
    let (a2, _) = {
        let mut a2 = a.clone();
        let log = clocked(60, || a2.merge(&file).unwrap());
        (a2, log)
    };
    assert_eq!(history_titles(&a2, E1), ["A1"]);
}

/// A history that was kept over the limits (by a merge that filed a loser, or after the limits
/// were lowered) gets them applied by a merge that adds nothing to it, whichever side is the
/// destination, so that the directions agree.
#[test]
fn an_over_limit_history_is_trimmed_the_same_in_both_directions() {
    let base = {
        let mut db = standard();
        db.meta.history_max_items = Some(0);
        db
    };
    let mut a = base.clone();
    let mut b = base.clone();
    edit(&mut a, E1, "v1", 20);
    edit(&mut b, E1, "v2", 30);
    let mut file = b.clone();
    clocked(40, || file.merge(&a).unwrap());
    assert_eq!(history_titles(&file, E1), ["v1"]);
    let mut a1 = a.clone();
    clocked(41, || a1.merge(&file).unwrap());
    assert_eq!(history_titles(&a1, E1), ["v1"]);
    // a clean device that starts from the base picks the file up
    let mut c = base.clone();
    clocked(42, || c.merge(&file).unwrap());
    let mut a2 = a1.clone();
    clocked(43, || a2.merge(&c).unwrap());
    let mut x = a1.clone();
    clocked(44, || x.merge(&a2).unwrap());
    let mut y = a2.clone();
    clocked(44, || y.merge(&a1).unwrap());
    assert_eq!(history_titles(&x, E1), history_titles(&y, E1));
}

/// Settings of the file whose time is not known: the destination's own time known and the
/// source's not, the destination's settings stay, also if the destination takes the source's
/// on a tie; the other way round the source's are taken.
#[test]
fn settings_with_an_unknown_time_on_one_side() {
    let mut known = standard();
    known.meta.history_max_items = Some(5);
    known.meta.settings_changed = Some(at(100));
    let mut unknown = standard();
    unknown.meta.history_max_items = Some(9);
    unknown.meta.settings_changed = None;
    let options = MergeOptions::default().prefer_source_settings_on_tie(true);
    let (m, _) = merged_with(&known, &unknown, &options);
    assert_eq!(
        m.meta.history_max_items,
        Some(5),
        "ours are known, the file's are not: ours stay"
    );
    let (m, _) = merged_with(&unknown, &known, &options);
    assert_eq!(
        m.meta.history_max_items,
        Some(5),
        "ours are not known: the file's are taken"
    );
    // both unknown: a tie
    let mut also_unknown = unknown.clone();
    also_unknown.meta.history_max_items = Some(7);
    let (m, _) = merged_with(&also_unknown, &unknown, &options);
    assert_eq!(m.meta.history_max_items, Some(9));
    let (m, _) = merged_with(&also_unknown, &unknown, &MergeOptions::default());
    assert_eq!(m.meta.history_max_items, Some(7));
}

/// A group whose time is far in the future loses to the destination's group, whatever the
/// contents: it is never copied, and nothing changes however often the same file is merged. The
/// other way round the real group wins. A newer group that does not differ, without any future
/// time, only has its time taken over, and nothing is reported.
#[test]
fn a_group_with_a_far_future_time_is_never_taken_in_either_direction() {
    let base = standard();
    let mut future = base.clone();
    {
        let group = future.groups.get_mut(&gid(G2)).unwrap();
        group.notes = Some("theirs".to_string());
        group.times.last_modification = Some(at(YEAR_3000));
    }
    let mut m = base.clone();
    let log = clocked(1000, || m.merge(&future).unwrap());
    assert!(log.events.is_empty(), "{:?}", log.events);
    assert!(m == base);
    for now in [1001, 5000] {
        let before = m.clone();
        let log = clocked(now, || m.merge(&future).unwrap());
        assert!(log.events.is_empty(), "at {}: {:?}", now, log.events);
        assert!(m == before, "the group was changed at {}", now);
    }
    // the real group wins over the one dated far in the future, and keeps its own times
    let mut m = future.clone();
    clocked(1000, || m.merge(&base).unwrap());
    assert_eq!(m.groups[&gid(G2)].notes, base.groups[&gid(G2)].notes);
    assert_eq!(
        m.groups[&gid(G2)].times.last_modification,
        base.groups[&gid(G2)].times.last_modification
    );
    // the same for a newer group that does not differ, without any future time: the time is
    // raised and nothing is reported
    let mut source = base.clone();
    source.groups.get_mut(&gid(G2)).unwrap().times.last_modification = Some(at(500));
    let mut m = base.clone();
    let log = clocked(1000, || m.merge(&source).unwrap());
    assert!(log.events.is_empty(), "{:?}", log.events);
    assert_eq!(m.groups[&gid(G2)].times.last_modification, Some(at(500)));
}

/// A time in the future that the destination holds just so, for the same thing, is not counted: a
/// merge of an identical copy, or of a file another program saved without touching it, is empty and
/// changes nothing, whatever the dates are.
#[test]
fn future_times_the_destination_holds_identically_are_not_counted() {
    let mut base = standard();
    let far = Some(at(YEAR_3000));
    base.entries.get_mut(&eid(E1)).unwrap().times.last_modification = far;
    base.entries.get_mut(&eid(E1)).unwrap().times.location_changed = far;
    base.groups.get_mut(&gid(G2)).unwrap().times.last_modification = far;
    base.deleted_objects.insert(Uuid::from_u128(0x99), far);
    base.meta.database_name_changed = far;
    base.meta.custom_data.insert(
        "k".to_string(),
        CustomDataItem {
            value: Some(CustomDataValue::String("v".to_string())),
            last_modification_time: far,
        },
    );
    let mut m = base.clone();
    let log = clocked(1000, || m.merge(&base.clone()).unwrap());
    assert_eq!(log.implausible_times, 0);
    assert!(log.warnings.is_empty(), "{:?}", log.warnings);
    assert!(log.events.is_empty());
    assert!(m == base);
    // a time that is not the destination's is still counted
    let mut source = base.clone();
    source.entries.get_mut(&eid(E1)).unwrap().times.last_modification = Some(at(YEAR_3000 + 1));
    let log = clocked(1000, || m.merge(&source).unwrap());
    assert_eq!(log.implausible_times, 1);
}
