pub(crate) mod attachment;
pub(crate) mod autotype;
pub(crate) mod color;
pub(crate) mod custom_data;
pub(crate) mod entry;
pub(crate) mod group;
pub(crate) mod history;
pub(crate) mod icon;
pub(crate) mod meta;
pub(crate) mod times;
pub(crate) mod value;

use std::{
    collections::{hash_map::DefaultHasher, HashMap, HashSet},
    hash::{Hash, Hasher},
};

pub use attachment::{Attachment, AttachmentId, AttachmentMut, AttachmentNotFoundError, AttachmentRef};
pub use autotype::{AutoType, AutoTypeAssociation, DataTransferObfuscation};
pub use color::{Color, ParseColorError};
pub use custom_data::{CustomDataItem, CustomDataValue};
pub use entry::{DestinationGroupNotFoundError, Entry, EntryId, EntryMut, EntryRef, EntryTrack};
pub use group::{
    DuplicateEntryIdError, DuplicateGroupIdError, Group, GroupId, GroupMut, GroupRef, GroupTrack,
    MoveGroupError,
};
pub use history::History;
pub use icon::{CustomIcon, CustomIconId, CustomIconMut, CustomIconNotFoundError, CustomIconRef, Icon};
pub use meta::{MemoryProtection, Meta};
pub use times::Times;
pub use value::Value;

use crate::config::DatabaseConfig;

use chrono::NaiveDateTime;
use uuid::Uuid;

/// A decrypted KeePass database
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct Database {
    /// Configuration settings of the database such as encryption and compression algorithms
    pub config: DatabaseConfig,

    /// Metadata of the KeePass database
    pub meta: Meta,

    /// Root node of the KeePass database
    pub(crate) root: GroupId,

    /// All attachments in the database, stored in a flat HashMap
    pub(crate) attachments: HashMap<AttachmentId, Attachment>,

    /// All custom icons in the database, stored in a flat HashMap
    pub(crate) custom_icons: HashMap<CustomIconId, CustomIcon>,

    /// All entries in the database, stored in a flat HashMap
    pub(crate) entries: HashMap<EntryId, Entry>,

    /// All groups in the database, stored in a flat HashMap
    pub(crate) groups: HashMap<GroupId, Group>,

    /// References to previously-deleted objects and their deletion times.
    pub deleted_objects: HashMap<Uuid, Option<NaiveDateTime>>,
}

impl Database {
    /// Create a new database with a single root group and no entries, groups, or attachments.
    ///
    /// The root group will be assigned a new random UUID.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self::new_with_root_id(GroupId::new())
    }

    /// Create a new database with the given configuration and a single root group.
    ///
    /// The root group will be assigned a new random UUID.
    pub fn with_config(config: DatabaseConfig) -> Self {
        Self::with_data(config, GroupId::new())
    }

    /// Create a new database with the given group UUID
    pub fn new_with_root_id(root_id: GroupId) -> Self {
        let root = Group::with_id(root_id, None);

        let mut groups = HashMap::new();
        groups.insert(root_id, root);

        Database {
            config: DatabaseConfig::default(),
            meta: Meta::default(),
            root: root_id,
            attachments: HashMap::new(),
            custom_icons: HashMap::new(),
            entries: HashMap::new(),
            groups,
            deleted_objects: HashMap::new(),
        }
    }

    pub(crate) fn with_data(config: DatabaseConfig, root_id: GroupId) -> Self {
        let root = Group::with_id(root_id, None);

        let mut groups = HashMap::new();
        groups.insert(root_id, root);

        Database {
            config,
            meta: Meta::default(),
            root: root_id,
            attachments: HashMap::new(),
            custom_icons: HashMap::new(),
            entries: HashMap::new(),
            groups,
            deleted_objects: HashMap::new(),
        }
    }

    /// Get an immutable reference to the root group of the database.
    pub fn root(&self) -> GroupRef<'_> {
        GroupRef::new(self, self.root)
    }

    /// Get a mutable reference to the root group of the database.
    pub fn root_mut(&mut self) -> GroupMut<'_> {
        GroupMut::new(self, self.root)
    }

    /// Get an immutable reference to the recycle bin group, if it exists
    pub fn recycle_bin(&self) -> Option<GroupRef<'_>> {
        let recyclebin_id = self.meta.recyclebin_uuid.map(GroupId::from_uuid)?;
        self.group(recyclebin_id)
    }

    /// Get a mutable reference to the recycle bin group, if it exists
    pub fn recycle_bin_mut(&mut self) -> Option<GroupMut<'_>> {
        let recyclebin_id = self.meta.recyclebin_uuid.map(GroupId::from_uuid)?;
        self.group_mut(recyclebin_id)
    }

    /// The IDs of every attachment that any version of an entry refers to,
    /// its current version and its history alike.
    pub(crate) fn entry_attachment_ids(&self, entry_id: EntryId) -> Vec<AttachmentId> {
        let Some(entry) = self.entries.get(&entry_id) else {
            return Vec::new();
        };
        let mut ids: Vec<AttachmentId> = entry.attachments.values().copied().collect();
        if let Some(history) = &entry.history {
            for version in &history.entries {
                ids.extend(version.attachments.values().copied());
            }
        }
        ids.sort_by_key(|id| id.id());
        ids.dedup();
        ids
    }

    /// Bring one entry's back-references on the given attachments in line
    /// with what the versions of that entry refer to now, and remove any of
    /// those attachments that nothing refers to any more.
    ///
    /// The references are read from the entry itself rather than adjusted one
    /// by one, so they stay right however the entry's history has shifted.
    pub(crate) fn sync_attachment_refs(
        &mut self,
        entry_id: EntryId,
        attachment_ids: impl IntoIterator<Item = AttachmentId>,
    ) {
        let mut refs: HashSet<(AttachmentId, Option<usize>)> = HashSet::new();
        if let Some(entry) = self.entries.get(&entry_id) {
            refs.extend(entry.attachments.values().map(|&id| (id, None)));
            if let Some(history) = &entry.history {
                for (index, version) in history.entries.iter().enumerate() {
                    refs.extend(version.attachments.values().map(|&id| (id, Some(index))));
                }
            }
        }

        for attachment_id in attachment_ids {
            let Some(attachment) = self.attachments.get_mut(&attachment_id) else {
                continue;
            };
            attachment.entries.retain(|&(id, _)| id != entry_id);
            attachment.entries.extend(
                refs.iter()
                    .filter(|&&(id, _)| id == attachment_id)
                    .map(|&(_, history_index)| (entry_id, history_index)),
            );
            if attachment.entries.is_empty() {
                self.attachments.remove(&attachment_id);
            }
        }
    }

    /// The IDs of every custom icon that any version of an entry (its current
    /// version and its history alike) uses.
    pub(crate) fn entry_icon_ids(&self, entry_id: EntryId) -> Vec<CustomIconId> {
        let Some(entry) = self.entries.get(&entry_id) else {
            return Vec::new();
        };
        let history = entry.history.iter().flat_map(|h| h.entries.iter());
        let mut ids: Vec<CustomIconId> = std::iter::once(entry)
            .chain(history)
            .filter_map(|version| match version.icon {
                Some(Icon::Custom(id)) => Some(id),
                _ => None,
            })
            .collect();
        ids.sort_by_key(|id| id.uuid());
        ids.dedup();
        ids
    }

    /// Bring one entry's back-references on the given custom icons in line
    /// with what the versions of that entry use now.
    ///
    /// Like [Database::sync_attachment_refs], this reads the references from
    /// the entry itself, so they stay right however its history has shifted
    /// (a history version a reference points to may have moved or be gone). An
    /// icon nothing refers to any more stays in the database.
    pub(crate) fn sync_icon_refs(
        &mut self,
        entry_id: EntryId,
        icon_ids: impl IntoIterator<Item = CustomIconId>,
    ) {
        let mut refs: HashSet<(CustomIconId, Option<usize>)> = HashSet::new();
        if let Some(entry) = self.entries.get(&entry_id) {
            if let Some(Icon::Custom(id)) = entry.icon {
                refs.insert((id, None));
            }
            if let Some(history) = &entry.history {
                for (index, version) in history.entries.iter().enumerate() {
                    if let Some(Icon::Custom(id)) = version.icon {
                        refs.insert((id, Some(index)));
                    }
                }
            }
        }

        for icon_id in icon_ids {
            let Some(icon) = self.custom_icons.get_mut(&icon_id) else {
                continue;
            };
            icon.entries.retain(|&(id, _)| id != entry_id);
            icon.entries.extend(
                refs.iter()
                    .filter(|&&(id, _)| id == icon_id)
                    .map(|&(_, history_index)| (entry_id, history_index)),
            );
        }
    }

    /// Rebuild the back-references of every custom icon from scratch, from the
    /// database as it is now: `entries` holds the current version of each entry
    /// that uses the icon, and each history version that does, by its position in
    /// the history; `groups` holds the groups that use it.
    ///
    /// This is what reading a file does after parsing it. It is what to call
    /// after anything that copied an icon from another database (a merge), or
    /// changed the histories of entries without going through the entry API,
    /// which leaves the positions that icons hold stale. A reference to an icon
    /// the database does not have is ignored.
    pub(crate) fn rebuild_icon_refs(&mut self) {
        for icon in self.custom_icons.values_mut() {
            icon.entries.clear();
            icon.groups.clear();
        }

        for (entry_id, entry) in &self.entries {
            let history = entry
                .history
                .iter()
                .flat_map(|h| h.entries.iter().enumerate().map(|(i, v)| (Some(i), v)));
            for (index, version) in std::iter::once((None, entry)).chain(history) {
                if let Some(Icon::Custom(icon_id)) = &version.icon {
                    if let Some(icon) = self.custom_icons.get_mut(icon_id) {
                        icon.entries.insert((*entry_id, index));
                    }
                }
            }
        }

        for (group_id, group) in &self.groups {
            if let Some(Icon::Custom(icon_id)) = &group.icon {
                if let Some(icon) = self.custom_icons.get_mut(icon_id) {
                    icon.groups.insert(*group_id);
                }
            }
        }
    }

    /// The size of one version of an entry, as counted against the database's
    /// `history_max_size` (`Meta::history_max_size`).
    ///
    /// KeePass counts the size an entry has in a file, and clients differ in the
    /// details. This follows KeePassXC 2.7, which was measured. It is the sum of
    /// the lengths in bytes (UTF-8) of
    ///
    /// - the name and the value of every field,
    /// - the name of every attachment and the size of its data (0 when the
    ///   database has no such attachment),
    /// - every tag,
    /// - the window and the sequence of every Auto-Type association,
    /// - the key and the value of every custom data item (the value of a binary
    ///   one is its bytes; a missing value counts 0).
    ///
    /// The URL override and the default Auto-Type sequence are not counted (as
    /// KeePassXC does not), and neither are times, colors, icons and the fixed
    /// overhead KeePass adds per entry. An attachment is counted in every
    /// version that has it, also when several versions share its data (so does
    /// KeePassXC).
    pub(crate) fn history_version_size(&self, version: &Entry) -> usize {
        let fields: usize = version.fields.iter().map(|(k, v)| k.len() + v.get().len()).sum();
        let attachments: usize = version
            .attachments
            .iter()
            .map(|(name, id)| name.len() + self.attachments.get(id).map_or(0, |a| a.data.get().len()))
            .sum();
        let tags: usize = version.tags.iter().map(String::len).sum();
        let autotype = version.autotype.as_ref().map_or(0, |at| {
            at.associations
                .iter()
                .map(|a| a.window.len() + a.sequence.len())
                .sum::<usize>()
        });
        let custom_data: usize = version
            .custom_data
            .iter()
            .map(|(key, item)| {
                key.len()
                    + match &item.value {
                        Some(CustomDataValue::String(s)) => s.len(),
                        Some(CustomDataValue::Binary(b)) => b.len(),
                        None => 0,
                    }
            })
            .sum();
        fields
            .saturating_add(attachments)
            .saturating_add(tags)
            .saturating_add(autotype)
            .saturating_add(custom_data)
    }

    /// Remove the oldest versions from an entry's history until it is within the
    /// limits of the database's metadata, as KeePass does when it adds a version
    /// (`RemoveOldestBackup`):
    ///
    /// 1. while there are more versions than `history_max_items` (when it is
    ///    0 or more), remove the oldest one;
    /// 2. then while the versions are together larger than `history_max_size`
    ///    (when it is 0 or more; see [Database::history_version_size]), remove
    ///    the oldest one.
    ///
    /// The oldest version is the one with the smallest last modification time,
    /// wherever it is in the history: histories that other clients wrote, and
    /// this library before it kept them oldest first, may have the newest
    /// version first. Versions with the same time, and versions without a time
    /// (which count as older than any version with one), are taken in the order
    /// they have in the history, the first one first. The versions that are
    /// left keep their order.
    ///
    /// A limit that is negative or missing is no limit. The back-references of
    /// attachments and custom icons on the entry are brought up to date, and an
    /// attachment that nothing refers to any more is removed. Returns how many
    /// versions were removed.
    pub(crate) fn enforce_history_limits(&mut self, entry_id: EntryId) -> usize {
        self.enforce_history_limits_keeping(entry_id, &|_, _| false)
    }

    /// [`Database::enforce_history_limits`], except that the versions `keep` says yes to are not
    /// removed, whatever the limits are: the oldest versions that are not kept are removed
    /// instead, and if that is not enough the history stays over the limit by the versions kept.
    pub(crate) fn enforce_history_limits_keeping(
        &mut self,
        entry_id: EntryId,
        keep: &dyn Fn(&Database, &Entry) -> bool,
    ) -> usize {
        let max_items = self
            .meta
            .history_max_items
            .filter(|n| *n >= 0)
            .map(|n| n as usize);
        let max_size = self.meta.history_max_size.filter(|n| *n >= 0).map(|n| n as usize);
        if max_items.is_none() && max_size.is_none() {
            return 0;
        }
        let Some(history) = self.entries.get(&entry_id).and_then(|e| e.history.as_ref()) else {
            return 0;
        };

        let kept: Vec<bool> = history
            .entries
            .iter()
            .map(|version| keep(self, version))
            .collect();
        let is_kept = |i: usize| kept.get(i).copied().unwrap_or(false);

        // the positions of the versions, the oldest first: a stable sort, so that for the same
        // time (or none) the one that comes first in the history goes first
        let mut oldest_first: Vec<usize> = (0..history.entries.len()).collect();
        oldest_first.sort_by_key(|&i| history.entries.get(i).and_then(|v| v.times.last_modification));

        // by count: the oldest versions that may go
        let mut removed = vec![false; history.entries.len()];
        let mut to_remove = max_items.map_or(0, |max| history.entries.len().saturating_sub(max));
        for &i in &oldest_first {
            if to_remove == 0 {
                break;
            }
            if !is_kept(i) {
                if let Some(flag) = removed.get_mut(i) {
                    *flag = true;
                }
                to_remove -= 1;
            }
        }
        // by size: what is left must fit, the oldest that may go first
        if let Some(max) = max_size {
            let sizes: Vec<(usize, usize)> = oldest_first
                .iter()
                .copied()
                .filter(|&i| !removed.get(i).copied().unwrap_or(false))
                .filter_map(|i| {
                    history
                        .entries
                        .get(i)
                        .map(|version| (i, self.history_version_size(version)))
                })
                .collect();
            let mut total = sizes
                .iter()
                .fold(0usize, |sum, (_, size)| sum.saturating_add(*size));
            for (i, size) in sizes {
                if total <= max {
                    break;
                }
                if is_kept(i) {
                    continue;
                }
                total -= size;
                if let Some(flag) = removed.get_mut(i) {
                    *flag = true;
                }
            }
        }
        let remove = removed.iter().filter(|flag| **flag).count();
        if remove == 0 {
            return 0;
        }

        // what the entry refers to before, to let go of what it no longer uses
        let attachment_ids = self.entry_attachment_ids(entry_id);
        let icon_ids = self.entry_icon_ids(entry_id);

        if let Some(history) = self.entries.get_mut(&entry_id).and_then(|e| e.history.as_mut()) {
            // the versions that are left move towards the front, in the same order
            let mut index = 0;
            history.entries.retain(|_| {
                let keep = !removed.get(index).copied().unwrap_or(false);
                index += 1;
                keep
            });
        }

        self.sync_attachment_refs(entry_id, attachment_ids);
        self.sync_icon_refs(entry_id, icon_ids);
        remove
    }

    /// Everything a database says about who refers to what is true: each back-reference of an
    /// attachment or a custom icon points at a version that exists and does refer to it, and each
    /// version that refers to one is among its back-references.
    #[cfg(test)]
    #[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    pub(crate) fn assert_refs_consistent(&self) {
        let version_of = |entry_id: &EntryId, index: &Option<usize>| -> &Entry {
            let entry = self
                .entries
                .get(entry_id)
                .expect("the entry of a reference exists");
            match index {
                None => entry,
                Some(i) => entry
                    .history
                    .as_ref()
                    .and_then(|h| h.entries.get(*i))
                    .expect("the history version of a reference exists"),
            }
        };
        for (att_id, attachment) in &self.attachments {
            assert!(
                !attachment.entries.is_empty(),
                "an attachment nothing refers to is kept"
            );
            for (entry_id, index) in &attachment.entries {
                assert!(version_of(entry_id, index)
                    .attachments
                    .values()
                    .any(|a| a == att_id));
            }
        }
        for (icon_id, icon) in &self.custom_icons {
            for (entry_id, index) in &icon.entries {
                assert_eq!(version_of(entry_id, index).icon, Some(Icon::Custom(*icon_id)));
            }
        }
        for (entry_id, entry) in &self.entries {
            let history = entry
                .history
                .iter()
                .flat_map(|h| h.entries.iter().enumerate().map(|(i, v)| (Some(i), v)));
            for (index, version) in std::iter::once((None, entry)).chain(history) {
                for att_id in version.attachments.values() {
                    assert!(self.attachments[att_id].entries.contains(&(*entry_id, index)));
                }
                if let Some(Icon::Custom(icon_id)) = version.icon {
                    assert!(self.custom_icons[&icon_id].entries.contains(&(*entry_id, index)));
                }
            }
        }
    }

    /// True when the attachment IDs are exactly 0..n, as a file stores them.
    #[cfg(feature = "save_kdbx4")]
    pub(crate) fn has_dense_attachment_ids(&self) -> bool {
        (0..self.attachments.len()).all(|i| self.attachments.contains_key(&AttachmentId::new(i)))
    }

    /// A copy of the database whose attachment IDs run 0..n in their current
    /// order, with every reference to them (entries and their history)
    /// updated. Removing an attachment leaves a gap in the IDs, while a file
    /// refers to attachments by their position in the inner header: without
    /// this, every attachment after the gap would be read back as the next
    /// one's data.
    #[cfg(feature = "save_kdbx4")]
    pub(crate) fn with_dense_attachment_ids(&self) -> Database {
        let mut ids: Vec<AttachmentId> = self.attachments.keys().copied().collect();
        ids.sort_by_key(|id| id.id());
        let renumbered: HashMap<AttachmentId, AttachmentId> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| (*id, AttachmentId::new(i)))
            .collect();
        let new_id = |id: &AttachmentId| renumbered.get(id).copied().unwrap_or(*id);

        let mut db = self.clone();
        db.attachments = self
            .attachments
            .values()
            .map(|attachment| {
                let mut attachment = attachment.clone();
                attachment.id = new_id(&attachment.id);
                (attachment.id, attachment)
            })
            .collect();
        for entry in db.entries.values_mut() {
            for id in entry.attachments.values_mut() {
                *id = new_id(id);
            }
            if let Some(history) = entry.history.as_mut() {
                for version in history.entries.iter_mut() {
                    for id in version.attachments.values_mut() {
                        *id = new_id(id);
                    }
                }
            }
        }
        db
    }

    /// Rebuilds each attachment's references, and each custom icon's, from the
    /// entries and their history as they are now, and removes the attachments
    /// that nothing refers to any more. Returns how many were removed. (A
    /// custom icon that nothing uses stays.)
    ///
    /// Replacing an entry's history directly (to trim it, say) leaves the
    /// attachments only the dropped versions used in the database, where
    /// saving would still write them, and leaves references to history
    /// positions that no longer hold the same version, of attachments and of
    /// custom icons. This puts all of that right.
    pub fn remove_unused_attachments(&mut self) -> usize {
        self.rebuild_attachment_refs();
        let before = self.attachments.len();
        self.attachments
            .retain(|_, attachment| !attachment.entries.is_empty());
        before - self.attachments.len()
    }

    /// Rebuilds each attachment's references, and each custom icon's, from the entries and their
    /// history as they are now, and removes nothing. See [Database::remove_unused_attachments].
    pub(crate) fn rebuild_attachment_refs(&mut self) {
        self.rebuild_icon_refs();
        for attachment in self.attachments.values_mut() {
            attachment.entries.clear();
        }
        for entry in self.entries.values() {
            let versions = entry.history.iter().flat_map(|h| h.entries.iter().enumerate());
            let uses = std::iter::once((None, entry))
                .chain(versions.map(|(i, version)| (Some(i), version)))
                .flat_map(|(index, version)| version.attachments.values().map(move |id| (index, *id)));
            for (index, id) in uses {
                if let Some(attachment) = self.attachments.get_mut(&id) {
                    attachment.entries.insert((entry.id, index));
                }
            }
        }
    }

    /// Find an attachment of the database that has exactly this content: the same bytes and the
    /// same protection (see [Value::is_protected]).
    ///
    /// Use it before adding an attachment, to share an item that is in the database already
    /// ([EntryMut::add_attachment_shared]) instead of storing the data again. When several items
    /// have this content (a database may have been written with copies), the one with the lowest
    /// ID is returned.
    pub fn find_attachment(&self, data: &[u8], protected: bool) -> Option<AttachmentId> {
        self.attachments
            .values()
            .filter(|attachment| {
                attachment.data.is_protected() == protected && attachment.data.get().as_slice() == data
            })
            .map(|attachment| attachment.id)
            .min_by_key(|id| id.id())
    }

    /// Merge the attachments of the database that have identical content (the same bytes and the
    /// same protection) into one: every entry, and every version in an entry's history, that used
    /// one of the copies is pointed at the one that is kept (the one with the lowest ID), and the
    /// other copies are removed. Returns how many attachments were removed.
    ///
    /// Saving writes every attachment of the database once, also when another one has the same
    /// content, as the file stores exactly what the database holds. Call this before saving to
    /// make the file smaller after attachments were added more than once (for example by
    /// [EntryMut::add_attachment] on copies of an entry). Opening a file written by another client
    /// that stored copies leaves them alone; this merges them too.
    ///
    /// The IDs of the attachments that are kept do not change; the IDs of the ones that are
    /// removed are no longer valid. The data of attachments that were separate is shared from
    /// here on: changing it through one [AttachmentMut] changes it for all of its users. The
    /// protection flag is never merged: the same bytes, protected and not, stay two attachments.
    pub fn deduplicate_attachments(&mut self) -> usize {
        // the first attachment of each content, by (protected, length, hash of the bytes); the
        // bytes are compared as well, to be sure
        let mut ids: Vec<AttachmentId> = self.attachments.keys().copied().collect();
        ids.sort_by_key(|id| id.id());

        let mut kept: HashMap<(bool, usize, u64), Vec<AttachmentId>> = HashMap::new();
        let mut duplicates: HashMap<AttachmentId, AttachmentId> = HashMap::new();
        for id in ids {
            let Some(attachment) = self.attachments.get(&id) else {
                continue;
            };
            let content = attachment.data.get();
            let mut hasher = DefaultHasher::new();
            content.hash(&mut hasher);
            let candidates = kept
                .entry((attachment.data.is_protected(), content.len(), hasher.finish()))
                .or_default();

            let same = candidates.iter().copied().find(|candidate| {
                self.attachments
                    .get(candidate)
                    .is_some_and(|other| other.data.get() == content)
            });
            match same {
                Some(keeper) => {
                    duplicates.insert(id, keeper);
                }
                None => candidates.push(id),
            }
        }

        if duplicates.is_empty() {
            return 0;
        }

        // the users of a removed copy use the one that is kept
        let repoint = |version: &mut Entry| {
            for id in version.attachments.values_mut() {
                if let Some(keeper) = duplicates.get(id) {
                    *id = *keeper;
                }
            }
        };
        for entry in self.entries.values_mut() {
            repoint(entry);
            if let Some(history) = entry.history.as_mut() {
                history.entries.iter_mut().for_each(repoint);
            }
        }
        for (duplicate, keeper) in &duplicates {
            if let Some(removed) = self.attachments.remove(duplicate) {
                if let Some(attachment) = self.attachments.get_mut(keeper) {
                    attachment.entries.extend(removed.entries);
                }
            }
        }

        duplicates.len()
    }

    /// Get the number of attachments in the database
    pub fn num_attachments(&self) -> usize {
        self.attachments.len()
    }

    /// Get the number of custom icons in the database
    pub fn num_custom_icons(&self) -> usize {
        self.custom_icons.len()
    }

    /// Get the number of entries in the database
    pub fn num_entries(&self) -> usize {
        self.entries.len()
    }

    /// Get the number of groups in the database, including the root group and the recycle bin (if it exists)
    pub fn num_groups(&self) -> usize {
        self.groups.len()
    }

    /// Get how deeply groups are nested in the database: 1 if there are only the root group, 2 if
    /// the root group has a subgroup, and so on
    ///
    /// Opening and saving a database refuse a nesting deeper than
    /// [`OpenLimits::max_group_depth`](crate::limits::OpenLimits::max_group_depth).
    pub fn max_group_depth(&self) -> usize {
        // walk the tree with a stack of our own: the nesting is the thing that must not be
        // followed by recursion
        let mut deepest = 0;
        let mut stack = vec![(self.root, 1usize)];
        let mut visited = 0usize;

        while let Some((id, depth)) = stack.pop() {
            // a tree has no more levels than groups: this stops a malformed one from looping
            visited += 1;
            if visited > self.groups.len() {
                break;
            }

            deepest = deepest.max(depth);
            if let Some(group) = self.groups.get(&id) {
                stack.extend(group.groups.iter().map(|child| (*child, depth + 1)));
            }
        }

        deepest
    }

    /// Iterate over all attachments with immutable access.
    pub fn iter_all_attachments(&self) -> impl Iterator<Item = AttachmentRef<'_>> + '_ {
        self.attachments
            .keys()
            .map(move |id| AttachmentRef::new(self, *id))
    }

    /// Iterate over all attachments with mutable access. The provided closure is
    /// called for each `AttachmentMut` and borrows are limited to the closure body.
    pub fn foreach_attachment_mut<F>(&mut self, mut f: F)
    where
        F: FnMut(AttachmentMut<'_>),
    {
        let ids: Vec<AttachmentId> = self.attachments.keys().copied().collect();
        for id in ids {
            f(AttachmentMut::new(self, id));
        }
    }

    /// Iterate over all entries with immutable access.
    pub fn iter_all_entries(&self) -> impl Iterator<Item = EntryRef<'_>> + '_ {
        self.entries.keys().map(move |id| EntryRef::new(self, *id))
    }

    /// Iterate over all entries with mutable access. The provided closure is
    /// called for each `EntryMut` and borrows are limited to the closure body.
    pub fn foreach_entry_mut<F>(&mut self, mut f: F)
    where
        F: FnMut(EntryMut<'_>),
    {
        let ids: Vec<EntryId> = self.entries.keys().copied().collect();
        for id in ids {
            f(EntryMut::new(self, id));
        }
    }

    /// Iterate over all custom icons with immutable access.
    pub fn iter_all_custom_icons(&self) -> impl Iterator<Item = CustomIconRef<'_>> + '_ {
        self.custom_icons
            .keys()
            .map(move |id| CustomIconRef::new(self, *id))
    }

    /// Iterate over all custom icons with mutable access. The provided closure is
    /// called for each `CustomIconMut` and borrows are limited to the closure body.
    pub fn foreach_custom_icon_mut<F>(&mut self, mut f: F)
    where
        F: FnMut(CustomIconMut<'_>),
    {
        let ids: Vec<CustomIconId> = self.custom_icons.keys().copied().collect();
        for id in ids {
            f(CustomIconMut::new(self, id));
        }
    }

    /// Iterate over all groups with immutable access. This includes the root group and the recycle
    /// bin (if it exists).
    pub fn iter_all_groups(&self) -> impl Iterator<Item = GroupRef<'_>> + '_ {
        self.groups.keys().map(move |id| GroupRef::new(self, *id))
    }

    /// Iterate over all groups with mutable access. The provided closure is
    /// called for each `GroupMut` and borrows are limited to the closure body.
    pub fn foreach_group_mut<F>(&mut self, mut f: F)
    where
        F: FnMut(GroupMut<'_>),
    {
        let ids: Vec<GroupId> = self.groups.keys().copied().collect();
        for id in ids {
            f(GroupMut::new(self, id));
        }
    }

    /// Get an immutable reference to the attachment with the given ID, if it exists
    pub fn attachment(&self, id: AttachmentId) -> Option<AttachmentRef<'_>> {
        self.attachments
            .contains_key(&id)
            .then(move || AttachmentRef::new(self, id))
    }

    /// Get a mutable reference to the attachment with the given ID, if it exists
    pub fn attachment_mut(&mut self, id: AttachmentId) -> Option<AttachmentMut<'_>> {
        self.attachments
            .contains_key(&id)
            .then(move || AttachmentMut::new(self, id))
    }

    /// Get an immutable reference to the custom icon with the given ID, if it exists
    pub fn custom_icon(&self, id: CustomIconId) -> Option<CustomIconRef<'_>> {
        self.custom_icons
            .contains_key(&id)
            .then(move || CustomIconRef::new(self, id))
    }

    /// Get a mutable reference to the custom icon with the given ID, if it exists
    pub fn custom_icon_mut(&mut self, id: CustomIconId) -> Option<CustomIconMut<'_>> {
        self.custom_icons
            .contains_key(&id)
            .then(move || CustomIconMut::new(self, id))
    }

    /// Get an immutable reference to the entry with the given ID, if it exists
    pub fn entry(&self, id: EntryId) -> Option<EntryRef<'_>> {
        self.entries
            .contains_key(&id)
            .then(move || EntryRef::new(self, id))
    }

    /// Get a mutable reference to the entry with the given ID, if it exists
    pub fn entry_mut(&mut self, id: EntryId) -> Option<EntryMut<'_>> {
        self.entries
            .contains_key(&id)
            .then(move || EntryMut::new(self, id))
    }

    /// Get an immutable reference to the group with the given ID, if it exists
    pub fn group(&self, id: GroupId) -> Option<GroupRef<'_>> {
        self.groups
            .contains_key(&id)
            .then(move || GroupRef::new(self, id))
    }

    /// Get a mutable reference to the group with the given ID, if it exists
    pub fn group_mut(&mut self, id: GroupId) -> Option<GroupMut<'_>> {
        self.groups
            .contains_key(&id)
            .then(move || GroupMut::new(self, id))
    }
}
