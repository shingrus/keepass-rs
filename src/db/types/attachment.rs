use std::{
    collections::HashSet,
    ops::{Deref, DerefMut},
};

use thiserror::Error;

use crate::{
    db::{EntryId, EntryMut, EntryRef, Value},
    Database,
};

/// Identifier for an [Attachment]
///
/// IDs are reused: when an attachment is added, the lowest free ID is handed out. An
/// [AttachmentId] that was kept across the removal of an attachment (or across
/// [Database::deduplicate_attachments]) can name different content later, or none, so an ID is
/// valid only until the next removal or deduplication. To find an attachment by what it holds,
/// look it up again with [Database::find_attachment].
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct AttachmentId(usize);

impl AttachmentId {
    pub(crate) fn new(id: usize) -> Self {
        AttachmentId(id)
    }

    /// Get the underlying usize ID of this attachment.
    pub fn id(&self) -> usize {
        self.0
    }

    pub(crate) fn next_free(database: &Database) -> Self {
        let mut id = 0;
        while database.attachments.contains_key(&AttachmentId(id)) {
            id += 1;
        }
        AttachmentId(id)
    }
}

impl std::fmt::Display for AttachmentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Error type for when an [AttachmentId] is provided that does not exist in the database
#[derive(Error, Debug)]
#[error("Attachment {0} not found")]
pub struct AttachmentNotFoundError(pub(crate) AttachmentId);

/// Attachment for an entry.
///
/// Both header attachments (KDBX4-style) and XML attachments (KDBX3-style) will be converted to
/// this format when parsing.
#[derive(Debug, PartialEq, Eq, Clone)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct Attachment {
    pub(crate) id: AttachmentId,

    /// The entries that reference this attachment, along with the history index of the entry
    /// version that references it (if applicable).
    pub(crate) entries: HashSet<(EntryId, Option<usize>)>,

    /// The binary data of the attachment.
    pub data: Value<Vec<u8>>,
}

impl Attachment {
    /// Get the ID of this attachment.
    pub fn id(&self) -> AttachmentId {
        self.id
    }
}

impl Deref for Attachment {
    type Target = Value<Vec<u8>>;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl DerefMut for Attachment {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

/// An immutable reference to an [Attachment]. Implements [Deref] to [&Attachment][Attachment]
pub struct AttachmentRef<'a> {
    database: &'a Database,
    id: AttachmentId,
}

impl AttachmentRef<'_> {
    pub(crate) fn new(database: &Database, id: AttachmentId) -> AttachmentRef<'_> {
        AttachmentRef { database, id }
    }

    /// Get an immutable reference to the database that owns this attachment.
    pub fn database(&self) -> &Database {
        self.database
    }

    /// Get an iterator over the entries that reference this attachment.
    ///
    /// If `include_historical` is false, only returns the current versions of entries that
    /// reference this attachment. If `include_historical` is true, also returns the old versions
    /// in the history of entries that reference this attachment (an entry that no longer
    /// references it is returned only through those).
    pub fn entries(&self, include_historical: bool) -> impl Iterator<Item = EntryRef<'_>> {
        self.entries.iter().filter_map(move |&(id, history_index)| {
            if !include_historical && history_index.is_some() {
                return None;
            }

            Some(EntryRef::new_historical(self.database, id, history_index))
        })
    }
}

impl Deref for AttachmentRef<'_> {
    type Target = Attachment;

    fn deref(&self) -> &Self::Target {
        // UNWRAP safety: AttachmentRef should only be created with valid AttachmentIds
        #[allow(clippy::expect_used)]
        self.database
            .attachments
            .get(&self.id)
            .expect("AttachmentRef points to non-existent attachment")
    }
}

/// A mutable reference to an [Attachment]. Implements [DerefMut] to [&mut Attachment][Attachment]
pub struct AttachmentMut<'a> {
    database: &'a mut Database,
    id: AttachmentId,
}

impl AttachmentMut<'_> {
    pub(crate) fn new(database: &mut Database, id: AttachmentId) -> AttachmentMut<'_> {
        AttachmentMut { database, id }
    }

    /// Get an immutable reference to this attachment.
    pub fn as_ref(&self) -> AttachmentRef<'_> {
        AttachmentRef {
            database: self.database,
            id: self.id,
        }
    }

    /// Edit this attachment with a closure, which is passed a mutable reference to this attachment.
    pub fn edit(&mut self, f: impl FnOnce(&mut AttachmentMut<'_>)) -> &mut Self {
        f(self);
        self
    }

    /// Get a mutable reference to the database that owns this attachment.
    pub fn database_mut(&mut self) -> &mut Database {
        self.database
    }

    /// Get an iterator over the entries that reference this attachment, with mutable access.
    ///
    /// If `include_historical` is false, only passes the current versions of entries that
    /// reference this attachment. If `include_historical` is true, also passes the old versions
    /// in the history of entries that reference this attachment (an entry that no longer
    /// references it is passed only through those).
    pub fn foreach_entry_mut<F>(&mut self, mut f: F, include_historical: bool)
    where
        F: FnMut(EntryMut<'_>),
    {
        let entries: Vec<(EntryId, Option<usize>)> = self.entries.iter().copied().collect();
        for (id, history_index) in entries {
            if !include_historical && history_index.is_some() {
                continue;
            }

            f(EntryMut::new_historical(self.database, id, history_index));
        }
    }

    /// Remove this attachment from the database, and all references to it.
    ///
    /// The item is removed from **every** entry and every history version that uses it, also
    /// when it is shared (see [EntryMut::add_attachment_shared]): the other entries lose it too.
    /// To detach one entry only, use [EntryMut::remove_attachment_by_name] or
    /// [EntryMut::remove_attachment_by_id], which keep the item for whoever else uses it.
    ///
    /// The ID of the attachment can be handed out again by the next attachment that is added.
    pub fn remove(mut self) {
        let id = self.id;

        self.foreach_entry_mut(
            |mut entry| {
                let mut attachments_to_remove = Vec::new();
                for (name, attachment_id) in &entry.attachments {
                    if *attachment_id == id {
                        attachments_to_remove.push(name.clone());
                    }
                }

                for name in attachments_to_remove {
                    entry.attachments.shift_remove(&name);
                }
            },
            true,
        );

        self.database.attachments.remove(&self.id);
    }
}

impl Deref for AttachmentMut<'_> {
    type Target = Attachment;

    fn deref(&self) -> &Self::Target {
        // UNWRAP safety: AttachmentMut should only be created with valid AttachmentIds
        #[allow(clippy::expect_used)]
        self.database
            .attachments
            .get(&self.id)
            .expect("AttachmentMut points to non-existent attachment")
    }
}

impl DerefMut for AttachmentMut<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // UNWRAP safety: AttachmentMut should only be created with valid AttachmentIds
        #[allow(clippy::expect_used)]
        self.database
            .attachments
            .get_mut(&self.id)
            .expect("AttachmentMut points to non-existent attachment")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use crate::db::{fields, AttachmentId, Database, EntryId, Value};

    fn bytes(db: &Database, entry: EntryId, name: &str) -> Option<Vec<u8>> {
        db.entry(entry)
            .unwrap()
            .attachment_by_name(name)
            .map(|a| a.data.get().clone())
    }

    /// A database with two entries that share one attachment, `shared.bin`.
    fn two_entries_sharing() -> (Database, EntryId, EntryId, AttachmentId) {
        let mut db = Database::new();
        let a = db.root_mut().add_entry().id();
        let b = db.root_mut().add_entry().id();
        let shared = db
            .entry_mut(a)
            .unwrap()
            .add_attachment("shared.bin", Value::unprotected(b"shared".to_vec()))
            .id();
        db.entry_mut(b)
            .unwrap()
            .add_attachment_shared("copy.bin", shared)
            .unwrap();
        db.assert_refs_consistent();
        (db, a, b, shared)
    }

    #[test]
    fn sharing_points_two_entries_at_one_pool_item() {
        let (db, a, b, shared) = two_entries_sharing();

        assert_eq!(db.num_attachments(), 1);
        assert_eq!(bytes(&db, a, "shared.bin"), Some(b"shared".to_vec()));
        assert_eq!(bytes(&db, b, "copy.bin"), Some(b"shared".to_vec()));
        let users: Vec<_> = db
            .attachment(shared)
            .unwrap()
            .entries(false)
            .map(|e| e.id())
            .collect();
        assert_eq!(users.len(), 2);
        assert!(users.contains(&a) && users.contains(&b));
    }

    #[test]
    fn sharing_an_unknown_attachment_is_an_error_and_changes_nothing() {
        let (mut db, a, _, shared) = two_entries_sharing();
        let unknown = AttachmentId::new(shared.id() + 41);

        let error = db
            .entry_mut(a)
            .unwrap()
            .add_attachment_shared("x.bin", unknown)
            .err()
            .map(|e| e.to_string());
        assert_eq!(error.as_deref(), Some("Attachment 41 not found"));
        let tracked_error = db
            .entry_mut(a)
            .unwrap()
            .track_changes()
            .add_attachment_shared("shared.bin", unknown)
            .is_err();
        assert!(tracked_error);

        assert_eq!(bytes(&db, a, "x.bin"), None);
        assert_eq!(bytes(&db, a, "shared.bin"), Some(b"shared".to_vec()));
        assert_eq!(db.num_attachments(), 1);
        db.assert_refs_consistent();
    }

    #[test]
    fn removing_a_shared_attachment_from_one_entry_keeps_it_for_the_other() {
        let (mut db, a, b, shared) = two_entries_sharing();

        db.entry_mut(a).unwrap().remove_attachment_by_name("shared.bin");
        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 1);
        assert_eq!(bytes(&db, a, "shared.bin"), None);
        assert_eq!(bytes(&db, b, "copy.bin"), Some(b"shared".to_vec()));

        db.entry_mut(b).unwrap().remove_attachment_by_id(shared);
        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 0);
    }

    #[test]
    fn removing_an_entry_keeps_what_another_entry_shares() {
        let (mut db, a, b, _) = two_entries_sharing();

        db.entry_mut(a).unwrap().remove();
        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 1);
        assert_eq!(bytes(&db, b, "copy.bin"), Some(b"shared".to_vec()));

        db.entry_mut(b).unwrap().remove();
        assert_eq!(db.num_attachments(), 0);
    }

    #[test]
    fn removing_a_group_keeps_what_an_entry_outside_it_shares() {
        let mut db = Database::new();
        let outside = db.root_mut().add_entry().id();
        let (group, inside) = {
            let mut root = db.root_mut();
            let mut group = root.add_group();
            let inside = group.add_entry().id();
            (group.id(), inside)
        };
        let id = db
            .entry_mut(inside)
            .unwrap()
            .add_attachment("f.bin", Value::unprotected(vec![1, 2, 3]))
            .id();
        db.entry_mut(outside)
            .unwrap()
            .add_attachment_shared("f.bin", id)
            .unwrap();

        db.group_mut(group).unwrap().remove();
        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 1);
        assert_eq!(bytes(&db, outside, "f.bin"), Some(vec![1, 2, 3]));

        // and a tracked removal of the group does the same
        let mut db = Database::new();
        let outside = db.root_mut().add_entry().id();
        let (group, inside) = {
            let mut root = db.root_mut();
            let mut group = root.add_group();
            let inside = group.add_entry().id();
            (group.id(), inside)
        };
        let id = db
            .entry_mut(inside)
            .unwrap()
            .add_attachment("f.bin", Value::unprotected(vec![1, 2, 3]))
            .id();
        db.entry_mut(outside)
            .unwrap()
            .add_attachment_shared("f.bin", id)
            .unwrap();
        db.group_mut(group).unwrap().track_changes().remove().unwrap();
        db.assert_refs_consistent();
        assert_eq!(bytes(&db, outside, "f.bin"), Some(vec![1, 2, 3]));
    }

    #[test]
    fn replacing_a_name_drops_the_old_attachment_only_when_nothing_else_uses_it() {
        let (mut db, a, b, shared) = two_entries_sharing();

        // `b` replaces the name that refers to the attachment `a` still has
        db.entry_mut(b)
            .unwrap()
            .add_attachment("copy.bin", Value::unprotected(b"other".to_vec()));
        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 2);
        assert_eq!(bytes(&db, a, "shared.bin"), Some(b"shared".to_vec()));

        // `a` replaces its own, which nothing else uses now
        let other = db.find_attachment(b"other", false).unwrap();
        db.entry_mut(a)
            .unwrap()
            .add_attachment_shared("shared.bin", other)
            .unwrap();
        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 1);
        assert!(db.attachment(shared).is_none());
        assert_eq!(bytes(&db, a, "shared.bin"), Some(b"other".to_vec()));
    }

    #[test]
    fn replacing_one_name_leaves_the_other_names_of_a_shared_attachment() {
        let (mut db, a, _, shared) = two_entries_sharing();
        db.entry_mut(a)
            .unwrap()
            .add_attachment_shared("second.bin", shared)
            .unwrap();

        db.entry_mut(a)
            .unwrap()
            .add_attachment("shared.bin", Value::unprotected(b"new".to_vec()));
        db.assert_refs_consistent();

        assert_eq!(bytes(&db, a, "shared.bin"), Some(b"new".to_vec()));
        assert_eq!(bytes(&db, a, "second.bin"), Some(b"shared".to_vec()));
        assert_eq!(db.num_attachments(), 2);
    }

    #[test]
    fn sharing_the_attachment_a_name_already_has_changes_nothing() {
        let (mut db, a, _, shared) = two_entries_sharing();

        db.entry_mut(a)
            .unwrap()
            .add_attachment_shared("shared.bin", shared)
            .unwrap();

        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 1);
        assert_eq!(bytes(&db, a, "shared.bin"), Some(b"shared".to_vec()));
    }

    #[test]
    fn a_history_version_holds_a_shared_attachment_after_the_entries_let_go() {
        let (mut db, a, b, shared) = two_entries_sharing();

        // `a` files a version that has the attachment, then drops it
        db.entry_mut(a)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::NOTES, "changed"));
        db.entry_mut(a).unwrap().remove_attachment_by_name("shared.bin");
        db.entry_mut(b).unwrap().remove_attachment_by_name("copy.bin");
        db.assert_refs_consistent();

        assert_eq!(
            db.num_attachments(),
            1,
            "the history version of `a` still uses it"
        );
        assert_eq!(
            db.entry(a)
                .unwrap()
                .historical(0)
                .unwrap()
                .attachment_by_name("shared.bin")
                .map(|x| x.id()),
            Some(shared)
        );

        // pruning the history lets go of it
        db.meta.history_max_items = Some(0);
        db.entry_mut(a)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::NOTES, "x"));
        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 0);
    }

    #[test]
    fn pruning_a_history_keeps_what_another_entry_shares() {
        let (mut db, a, b, _) = two_entries_sharing();
        db.entry_mut(a)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::NOTES, "changed"));
        db.entry_mut(a).unwrap().remove_attachment_by_name("shared.bin");

        db.meta.history_max_items = Some(0);
        db.entry_mut(a)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::NOTES, "x"));

        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 1);
        assert_eq!(bytes(&db, b, "copy.bin"), Some(b"shared".to_vec()));
    }

    #[test]
    fn remove_unused_attachments_keeps_shared_attachments_with_a_user() {
        let (mut db, a, b, _) = two_entries_sharing();
        db.entry_mut(a).unwrap().remove_attachment_by_name("shared.bin");
        db.entry_mut(a)
            .unwrap()
            .add_attachment("unused.bin", Value::unprotected(vec![9]));
        db.entry_mut(a).unwrap().attachments.clear();

        // the unused one has no references left only after they are rebuilt
        assert_eq!(db.remove_unused_attachments(), 1);
        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 1);
        assert_eq!(bytes(&db, b, "copy.bin"), Some(b"shared".to_vec()));
    }

    #[test]
    fn removing_the_attachment_itself_removes_it_for_everyone() {
        let (mut db, a, b, shared) = two_entries_sharing();

        db.attachment_mut(shared).unwrap().remove();

        assert_eq!(db.num_attachments(), 0);
        assert_eq!(bytes(&db, a, "shared.bin"), None);
        assert_eq!(bytes(&db, b, "copy.bin"), None);
        db.assert_refs_consistent();
    }

    #[cfg(feature = "_merge")]
    #[test]
    fn a_merge_keeps_what_the_source_shares_shared() {
        use crate::db::GroupId;

        let root = GroupId::new();
        let mut source = Database::new_with_root_id(root);
        let mut destination = Database::new_with_root_id(root);
        let (a, b) = (EntryId::new(), EntryId::new());
        for id in [a, b] {
            source.root_mut().add_entry_with_id(id).unwrap();
        }
        let shared = source
            .entry_mut(a)
            .unwrap()
            .add_attachment("f.bin", Value::unprotected(b"data".to_vec()))
            .id();
        source
            .entry_mut(b)
            .unwrap()
            .add_attachment_shared("g.bin", shared)
            .unwrap();

        destination.merge(&source).unwrap();

        destination.assert_refs_consistent();
        assert_eq!(destination.num_attachments(), 1);
        assert_eq!(bytes(&destination, a, "f.bin"), Some(b"data".to_vec()));
        assert_eq!(bytes(&destination, b, "g.bin"), Some(b"data".to_vec()));

        // and removing one of them leaves the other
        destination.entry_mut(a).unwrap().remove();
        destination.assert_refs_consistent();
        assert_eq!(bytes(&destination, b, "g.bin"), Some(b"data".to_vec()));
    }

    #[test]
    fn find_attachment_compares_protection_and_bytes() {
        let mut db = Database::new();
        let entry = db.root_mut().add_entry().id();
        let (plain, secret, longer) = {
            let mut e = db.entry_mut(entry).unwrap();
            let plain = e.add_attachment("a", Value::unprotected(b"abc".to_vec())).id();
            let secret = e.add_attachment("b", Value::protected(b"abc".to_vec())).id();
            let longer = e.add_attachment("c", Value::unprotected(b"abcd".to_vec())).id();
            (plain, secret, longer)
        };

        assert_eq!(db.find_attachment(b"abc", false), Some(plain));
        assert_eq!(db.find_attachment(b"abc", true), Some(secret));
        assert_eq!(db.find_attachment(b"abcd", false), Some(longer));
        assert_eq!(db.find_attachment(b"abcd", true), None);
        assert_eq!(db.find_attachment(b"abd", false), None);
        assert_eq!(db.find_attachment(b"", false), None);
        assert_eq!(Database::new().find_attachment(b"abc", false), None);
    }

    #[test]
    fn find_attachment_returns_the_lowest_id_of_copies() {
        let mut db = Database::new();
        let entry = db.root_mut().add_entry().id();
        let ids: Vec<_> = (0..4)
            .map(|i| {
                db.entry_mut(entry)
                    .unwrap()
                    .add_attachment(format!("f{i}"), Value::unprotected(b"same".to_vec()))
                    .id()
            })
            .collect();

        assert_eq!(db.find_attachment(b"same", false), Some(ids[0]));
    }

    #[test]
    fn deduplicating_merges_copies_in_entries_and_history() {
        let mut db = Database::new();
        let a = db.root_mut().add_entry().id();
        let b = db.root_mut().add_entry().id();
        for entry in [a, b] {
            db.entry_mut(entry)
                .unwrap()
                .add_attachment("same.bin", Value::unprotected(b"same".to_vec()));
        }
        // a copy in a history version, and a protected one with the same bytes
        db.entry_mut(a).unwrap().edit_tracking(|e| {
            e.add_attachment("again.bin", Value::unprotected(b"same".to_vec()));
            e.add_attachment("secret.bin", Value::protected(b"same".to_vec()));
        });
        db.entry_mut(b)
            .unwrap()
            .add_attachment("different.bin", Value::unprotected(b"different".to_vec()));
        assert_eq!(db.num_attachments(), 5);
        let lowest = db.find_attachment(b"same", false).unwrap();

        assert_eq!(db.deduplicate_attachments(), 2);

        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 3);
        assert_eq!(db.find_attachment(b"same", false), Some(lowest));
        for (entry, name) in [(a, "same.bin"), (a, "again.bin"), (b, "same.bin")] {
            let e = db.entry(entry).unwrap();
            assert_eq!(e.attachment_by_name(name).unwrap().id(), lowest);
        }
        assert_eq!(bytes(&db, a, "secret.bin"), Some(b"same".to_vec()));
        assert!(db
            .entry(a)
            .unwrap()
            .attachment_by_name("secret.bin")
            .unwrap()
            .data
            .is_protected());
        assert_eq!(bytes(&db, b, "different.bin"), Some(b"different".to_vec()));
        let historical = db
            .entry(a)
            .unwrap()
            .historical(0)
            .unwrap()
            .attachment_by_name("same.bin")
            .unwrap()
            .id();
        assert_eq!(historical, lowest);

        // nothing left to merge
        assert_eq!(db.deduplicate_attachments(), 0);
        assert_eq!(Database::new().deduplicate_attachments(), 0);
    }

    #[test]
    fn deduplicating_leaves_a_removed_copy_s_users_with_the_kept_one() {
        let mut db = Database::new();
        let a = db.root_mut().add_entry().id();
        let b = db.root_mut().add_entry().id();
        for entry in [a, b] {
            db.entry_mut(entry)
                .unwrap()
                .add_attachment("same.bin", Value::unprotected(b"same".to_vec()));
        }
        db.deduplicate_attachments();

        // removing it from one entry leaves it with the other
        db.entry_mut(a).unwrap().remove_attachment_by_name("same.bin");
        db.assert_refs_consistent();
        assert_eq!(bytes(&db, b, "same.bin"), Some(b"same".to_vec()));
        db.entry_mut(b).unwrap().remove();
        assert_eq!(db.num_attachments(), 0);
    }
}
