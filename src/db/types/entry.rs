use std::{
    collections::{HashMap, HashSet},
    ops::{Deref, DerefMut},
};

use indexmap::IndexMap;
use thiserror::Error;
use uuid::Uuid;

use crate::{
    db::{
        attachment::{AttachmentMut, AttachmentRef},
        fields, Attachment, AttachmentId, AttachmentNotFoundError, AutoType, Color, CustomDataItem, CustomIcon,
        CustomIconId, CustomIconMut, CustomIconNotFoundError, CustomIconRef, GroupId, GroupMut, GroupRef,
        History, Icon, Times, Value,
    },
    Database,
};

/// Unique identifier for an [Entry]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct EntryId(Uuid);

impl EntryId {
    /// Generate a new random `EntryId`.
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Build an `EntryId` from an existing [Uuid].
    ///
    /// Useful when an entry's identifier needs to be pinned (e.g. test fixtures or migrations).
    /// Pair with [Group::add_entry_with_id][crate::db::GroupMut::add_entry_with_id] to insert
    /// an entry under a chosen identifier.
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Get the Uuid contained inside
    pub fn uuid(&self) -> Uuid {
        self.0
    }
}

impl From<Uuid> for EntryId {
    fn from(uuid: Uuid) -> Self {
        Self::from_uuid(uuid)
    }
}

/// A database entry containing several key-value fields.
#[derive(Debug, Eq, PartialEq, Clone)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct Entry {
    pub(crate) id: EntryId,
    pub(crate) parent: GroupId,

    /// the key-value fields of this entry, such as username and password.
    ///
    /// Common field names are available in [crate::db::fields].
    ///
    /// Fields keep the order they have in the file, and new fields are added at the end.
    pub fields: IndexMap<String, Value<String>>,

    /// AutoType settings for this entry
    pub autotype: Option<AutoType>,

    /// tags associated with this entry
    pub tags: Vec<String>,

    /// timestamps for this entry
    pub times: Times,

    /// custom data items associated with this entry
    pub custom_data: HashMap<String, CustomDataItem>,

    pub(crate) icon: Option<Icon>,

    /// The built-in icon ID a file stores next to a custom icon. Clients show it when the custom
    /// icon is not available.
    pub(crate) fallback_icon_id: Option<usize>,

    /// foreground color for this entry
    pub foreground_color: Option<Color>,

    /// background color for this entry
    pub background_color: Option<Color>,

    /// URL override for this entry
    pub override_url: Option<String>,

    /// whether to enable password quality check for this entry
    pub quality_check: bool,

    /// attachments associated with this entry, mapped by attachment name to attachment ID, in the
    /// order they have in the file
    pub(crate) attachments: IndexMap<String, AttachmentId>,

    /// Identifier of the group that the Entry was previously contained in
    pub(crate) previous_parent_group: Option<GroupId>,

    /// history of this entry: its old versions, oldest first
    pub history: Option<History>,
}

impl Entry {
    pub(crate) fn new(parent: GroupId) -> Self {
        Entry::with_id(EntryId::new(), parent)
    }

    pub(crate) fn with_id(id: EntryId, parent: GroupId) -> Self {
        Entry {
            id,
            parent,
            fields: IndexMap::new(),
            autotype: None,
            tags: Vec::new(),
            times: Times::new(),
            custom_data: HashMap::new(),
            icon: None,
            fallback_icon_id: None,
            foreground_color: None,
            background_color: None,
            override_url: None,
            quality_check: true,
            attachments: IndexMap::new(),
            history: Some(History::default()),
            previous_parent_group: None,
        }
    }

    /// Get the unique identifier for the [Entry]
    pub fn id(&self) -> EntryId {
        self.id
    }

    /// Get the icon of this entry, if it exists
    pub fn icon(&self) -> Option<&Icon> {
        self.icon.as_ref()
    }

    /// Get the number of the built-in icon this entry has, whether or not it also has a custom
    /// icon.
    ///
    /// A file stores a built-in icon number (`IconID`) for every entry, also for one that has a
    /// custom icon, where clients show it when the custom icon is not available. [Entry::icon]
    /// returns only the custom icon in that case; this returns the stored number:
    ///
    /// - for an entry with a built-in icon, the number of that icon,
    /// - for an entry with a custom icon, the built-in number stored next to it (`None` if the
    ///   file stored none),
    /// - for an entry without an icon, `None`.
    ///
    /// Setting a custom icon ([EntryMut::set_icon_custom], [EntryMut::set_icon_custom_new]) keeps
    /// this number: the built-in icon the entry had becomes the one stored next to the custom one,
    /// and an entry that already had a custom icon keeps the number it had. Removing the icon
    /// ([EntryMut::set_icon_none]) or setting a built-in one ([EntryMut::set_icon_builtin])
    /// replaces it.
    pub fn builtin_icon(&self) -> Option<usize> {
        match self.icon {
            Some(Icon::BuiltIn(icon_id)) => Some(icon_id),
            Some(Icon::Custom(_)) => self.fallback_icon_id,
            None => None,
        }
    }

    /// Get a field by name, taking care of unprotecting Protected values automatically
    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(|v| v.as_str())
    }

    /// Set a field's value by name
    pub fn set(&mut self, key: impl Into<String>, value: Value<String>) {
        self.fields.insert(key.into(), value);
    }

    /// Set a field's unprotected value by name
    pub fn set_unprotected(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.set(key, Value::unprotected(value));
    }

    /// Set a field's protected value by name
    pub fn set_protected(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.set(key, Value::protected(value));
    }

    /// Convenience method for getting the raw value of the 'otp' field
    pub fn get_raw_otp_value(&self) -> Option<&str> {
        self.get(fields::OTP)
    }

    /// Convenience method for getting the value of the 'Title' field
    pub fn get_title(&self) -> Option<&str> {
        self.get(fields::TITLE)
    }

    /// Convenience method for getting the value of the 'UserName' field
    pub fn get_username(&self) -> Option<&str> {
        self.get(fields::USERNAME)
    }

    /// Convenience method for getting the value of the 'Password' field
    pub fn get_password(&self) -> Option<&str> {
        self.get(fields::PASSWORD)
    }

    /// Convenience method for getting the value of the 'URL' field
    pub fn get_url(&self) -> Option<&str> {
        self.get(fields::URL)
    }
}

impl std::fmt::Display for EntryId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// An immutable reference to an [Entry]. Implements [Deref] to [&Entry][Entry].
pub struct EntryRef<'a> {
    database: &'a Database,
    id: EntryId,
    history_index: Option<usize>,
}

impl EntryRef<'_> {
    pub(crate) fn new(database: &Database, id: EntryId) -> EntryRef<'_> {
        EntryRef {
            database,
            id,
            history_index: None,
        }
    }

    pub(crate) fn new_historical(
        database: &Database,
        id: EntryId,
        history_index: Option<usize>,
    ) -> EntryRef<'_> {
        EntryRef {
            database,
            id,
            history_index,
        }
    }

    /// Get a reference to the parent group of this entry.
    pub fn parent(&self) -> GroupRef<'_> {
        #[allow(clippy::unwrap_used, clippy::missing_panics_doc)] // parent always exists
        self.database.group(self.parent).unwrap()
    }

    /// Get a reference to the previous parent group, if any
    pub fn previous_parent(&self) -> Option<GroupRef<'_>> {
        self.previous_parent_group
            .and_then(|id| self.database().group(id))
    }

    /// Gets an [EntryRef] to a historical version of the [Entry], if it exists. The history is
    /// ordered oldest first: index 0 is the oldest version, and the last one the most recent.
    pub fn historical(&self, index: usize) -> Option<EntryRef<'_>> {
        if let Some(h) = &self.history {
            if index < h.entries.len() {
                Some(EntryRef {
                    database: self.database,
                    id: self.id,
                    history_index: Some(index),
                })
            } else {
                None
            }
        } else {
            None
        }
    }

    /// Get a reference to the underlying database
    pub fn database(&self) -> &Database {
        self.database
    }

    /// Get a reference to an attachment by id, if it exists.
    pub fn attachment(&self, id: AttachmentId) -> Option<AttachmentRef<'_>> {
        self.attachments
            .values()
            .find(|&attachment_id| *attachment_id == id)
            .cloned()
            .map(move |attachment_id| AttachmentRef::new(self.database, attachment_id))
    }

    /// Get a reference to an attachment by name, if it exists.
    pub fn attachment_by_name(&self, name: &str) -> Option<AttachmentRef<'_>> {
        self.attachments
            .get(name)
            .cloned()
            .map(move |attachment_id| AttachmentRef::new(self.database, attachment_id))
    }

    /// Get an iterator over the attachments of this entry.
    pub fn attachments(&self) -> impl Iterator<Item = AttachmentRef<'_>> {
        self.attachments
            .values()
            .cloned()
            .map(move |attachment_id| AttachmentRef::new(self.database, attachment_id))
    }

    /// Get an iterator over the (name, attachment) pairs of this entry.
    ///
    /// Useful when callers need both the attachment's filename (the key under
    /// which it is stored on the entry) and its data, since [`AttachmentRef`]
    /// itself does not expose the per-entry name.
    pub fn attachments_named(&self) -> impl Iterator<Item = (&str, AttachmentRef<'_>)> {
        self.attachments.iter().map(move |(name, &attachment_id)| {
            (name.as_str(), AttachmentRef::new(self.database, attachment_id))
        })
    }

    /// Get the custom icon of this entry, if it exists and is a custom icon.
    pub fn custom_icon(&self) -> Option<CustomIconRef<'_>> {
        if let Some(Icon::Custom(custom_icon_id)) = self.icon {
            Some(CustomIconRef::new(self.database, custom_icon_id))
        } else {
            None
        }
    }
}

impl Deref for EntryRef<'_> {
    type Target = Entry;

    #[allow(clippy::expect_used, clippy::missing_panics_doc)] // entry existence is guaranteed
    fn deref(&self) -> &Self::Target {
        // UNWRAP safety: EntryRef can only be constructed with a valid EntryId
        let entry = self.database.entries.get(&self.id).expect("Entry not found");

        if let Some(n) = self.history_index {
            // UNWRAP safety: history existance checked on EntryRef creation
            #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
            &entry.history.as_ref().unwrap().entries[n]
        } else {
            entry
        }
    }
}

/// A mutable reference to an [Entry]. Implements [DerefMut] to [&mut Entry][Entry].
pub struct EntryMut<'a> {
    database: &'a mut Database,
    id: EntryId,
    history_index: Option<usize>,
}

impl EntryMut<'_> {
    pub(crate) fn new(database: &mut Database, id: EntryId) -> EntryMut<'_> {
        EntryMut {
            database,
            id,
            history_index: None,
        }
    }

    pub(crate) fn new_historical(
        database: &mut Database,
        id: EntryId,
        history_index: Option<usize>,
    ) -> EntryMut<'_> {
        EntryMut {
            database,
            id,
            history_index,
        }
    }

    /// Gets an [EntryMut] to a historical version of the [Entry], if it exists
    pub(crate) fn historical(&mut self, index: usize) -> Option<EntryMut<'_>> {
        if index < self.history.as_ref()?.entries.len() {
            Some(EntryMut {
                database: self.database,
                id: self.id,
                history_index: Some(index),
            })
        } else {
            None
        }
    }

    /// Get an immutable reference to the entry.
    pub fn as_ref(&self) -> EntryRef<'_> {
        EntryRef {
            database: self.database,
            id: self.id,
            history_index: self.history_index,
        }
    }

    /// Convenience method to edit the entry in a closure.
    pub fn edit(&mut self, f: impl FnOnce(&mut EntryMut<'_>)) -> &mut Self {
        f(self);
        self
    }

    /// Convenience method to edit the entry in a closure, tracking changes.
    pub fn edit_tracking(&mut self, f: impl FnOnce(&mut EntryTrack<'_>)) -> &mut Self {
        {
            let mut tracked = self.track_changes();
            f(&mut tracked);
        }
        self
    }

    /// Convert this mutable reference into a history-tracking variant: the current state of
    /// the entry is persisted into its history, and the changes made through the returned
    /// [EntryTrack] apply to the entry itself.
    ///
    /// The history version is filed right away, so the attachments it refers to stay in the
    /// database while the entry changes. It is appended to the history, which is ordered oldest
    /// first, as in a file. Then, when the database's [Meta][crate::db::Meta] has
    /// `history_max_items` or `history_max_size` (0 or more), the oldest versions (by their last
    /// modification time, wherever they are in the history) are removed until the history is
    /// within them, with the attachments only they used. The size of a version is, as in
    /// KeePassXC, the length in bytes of its field names and values, attachment names and data,
    /// tags, Auto-Type association strings and custom data keys and values (not the URL override
    /// or the default Auto-Type sequence).
    ///
    /// NOTE: will always operate on the main Entry, not a historical version of it.
    #[allow(clippy::expect_used, clippy::missing_panics_doc)] // entry existence is guaranteed
    pub fn track_changes(&mut self) -> EntryTrack<'_> {
        let id = self.id;
        let entry = self.database.entries.get_mut(&id).expect("Entry not found");

        // add_entry drops the copy's own history, to avoid exponential growth
        let historical = entry.clone();
        entry.history.get_or_insert_default().add_entry(historical);

        // the new version is the last one of the history, and refers to what the entry refers to
        let attachment_ids = self.database.entry_attachment_ids(id);
        self.database.sync_attachment_refs(id, attachment_ids);
        let icon_ids = self.database.entry_icon_ids(id);
        self.database.sync_icon_refs(id, icon_ids);

        // as KeePass does, drop the oldest versions that go over the limits of the database
        self.database.enforce_history_limits(id);

        EntryTrack {
            database: self.database,
            id,
        }
    }

    /// Get a mutable reference to the parent group of this entry.
    pub fn parent_mut(&mut self) -> GroupMut<'_> {
        #[allow(clippy::unwrap_used, clippy::missing_panics_doc)] // parent always exists
        self.database.group_mut(self.parent).unwrap()
    }

    /// Get a mutable reference to the previous parent group, if any
    pub fn previous_parent_mut(&mut self) -> Option<GroupMut<'_>> {
        self.previous_parent_group
            .and_then(move |id| self.database_mut().group_mut(id))
    }

    /// Get a mutable reference to an attachment by id, if it exists.
    pub fn attachment_mut(&mut self, id: AttachmentId) -> Option<AttachmentMut<'_>> {
        self.attachments
            .values()
            .find(|&attachment_id| *attachment_id == id)
            .cloned()
            .map(move |attachment_id| AttachmentMut::new(self.database, attachment_id))
    }

    /// Get a mutable reference to an attachment by name, if it exists.
    pub fn attachment_by_name_mut(&mut self, name: &str) -> Option<AttachmentMut<'_>> {
        self.attachments
            .get(name)
            .cloned()
            .map(move |attachment_id| AttachmentMut::new(self.database, attachment_id))
    }

    /// Apply a closure to each attachment of this entry, with mutable access.
    pub fn foreach_attachment_mut<F>(&mut self, mut f: F)
    where
        F: FnMut(AttachmentMut<'_>),
    {
        let attachments: Vec<AttachmentId> = self.attachments.values().copied().collect();
        for attachment_id in attachments {
            f(AttachmentMut::new(self.database, attachment_id));
        }
    }

    /// Add an attachment to this entry with the given name and data.
    ///
    /// The data is stored as a new item in the database's attachment pool, also when the pool
    /// already holds the same bytes: to share an item between entries instead, find it with
    /// [Database::find_attachment] and use [EntryMut::add_attachment_shared].
    ///
    /// An attachment this entry already has under the name is replaced: if nothing else (no other
    /// name, version or entry) uses it any more, it is removed from the database.
    pub fn add_attachment(&mut self, name: impl Into<String>, data: Value<Vec<u8>>) -> AttachmentMut<'_> {
        let id = AttachmentId::next_free(self.database);

        self.database.attachments.insert(
            id,
            Attachment {
                id,
                entries: HashSet::new(),
                data,
            },
        );
        self.point_at_attachment(name.into(), id);

        AttachmentMut::new(self.database, id)
    }

    /// Add an attachment to this entry with the given name that is an attachment of the database
    /// already: the entry shares the item in the attachment pool with whatever else uses it (other
    /// entries, the history of this one), instead of storing a copy of its data. This is what
    /// makes duplicating an entry, or restoring a version from its history, cost nothing in the
    /// size of the file. Use [Database::find_attachment] to look for an item with the content you
    /// have, and [Attachment::id] of an attachment of another entry to share that one.
    ///
    /// The attachment's back-references are updated, so it stays in the database for as long as
    /// any version of any entry uses it: removing it from one entry with
    /// [EntryMut::remove_attachment_by_name] or [EntryMut::remove_attachment_by_id] (or removing
    /// that entry) does not remove it from the others. [AttachmentMut::remove] does the opposite:
    /// it removes the item from **every** entry and history version that uses it. To detach one
    /// entry only, use the former.
    ///
    /// An attachment this entry already has under the name is replaced, as in
    /// [EntryMut::add_attachment]. The data of a shared attachment is the same for everyone who
    /// uses it: changing it through [AttachmentMut] changes it for all of them.
    ///
    /// Attachment IDs are reused: the lowest free ID is handed out when an attachment is added,
    /// so an [AttachmentId] that was kept across a removal (or across
    /// [Database::deduplicate_attachments]) can name different content later. An ID is valid only
    /// until the next removal or deduplication; to find an item by what it holds, look it up
    /// again with [Database::find_attachment].
    ///
    /// Returns [AttachmentNotFoundError] (and changes nothing) if the database has no attachment
    /// with this ID.
    ///
    /// # Restoring a version from the history
    ///
    /// To restore a version from the history of an entry, share the attachments of that version
    /// with the entry. But [EntryMut::track_changes] files a version of the entry and enforces
    /// the history limits at once, which can prune the very version that is being restored, and
    /// with it an attachment only that version used: the ID is gone by the time
    /// [EntryTrack::add_attachment_shared] runs, and it returns [AttachmentNotFoundError]. Add
    /// the shared references the entry needs to the current entry (with this method) **before**
    /// the tracked edit is started, or clone the data first.
    pub fn add_attachment_shared(
        &mut self,
        name: impl Into<String>,
        id: AttachmentId,
    ) -> Result<AttachmentMut<'_>, AttachmentNotFoundError> {
        if !self.database.attachments.contains_key(&id) {
            return Err(AttachmentNotFoundError(id));
        }
        self.point_at_attachment(name.into(), id);

        Ok(AttachmentMut::new(self.database, id))
    }

    /// Make the attachment `name` of this version of the entry refer to the pool item `id`, which
    /// exists, and bring the back-references in line: that of `id` gets this version, and what the
    /// name referred to before is removed from the database if nothing uses it any more.
    fn point_at_attachment(&mut self, name: String, id: AttachmentId) {
        let entry_id = self.id;
        let history_index = self.history_index;

        if let Some(attachment) = self.database.attachments.get_mut(&id) {
            attachment.entries.insert((entry_id, history_index));
        }

        // Only the name is replaced: the old attachment may be under other names of this entry as
        // well (a shared one can be), and those keep it.
        if let Some(old_id) = self.attachments.insert(name, id) {
            if old_id != id {
                self.database.sync_attachment_refs(entry_id, [old_id]);
            }
        }
    }

    /// Remove an attachment by name from this entry.
    ///
    /// If it was the last reference to the attachment, remove it from the database.
    pub fn remove_attachment_by_name(&mut self, name: &str) {
        let id = self.id;

        // remove the attachment reference from this version; the attachment stays for as
        // long as another version of the entry, or another entry, still refers to it
        if let Some(attachment_id) = self.attachments.shift_remove(name) {
            self.database.sync_attachment_refs(id, [attachment_id]);
        }
    }

    /// Remove an attachment by id from this entry.
    ///
    /// If it was the last reference to the attachment, remove it from the database.
    pub fn remove_attachment_by_id(&mut self, attachment_id: AttachmentId) {
        let id = self.id;

        // remove the attachment reference from this entry
        let mut names_to_remove = Vec::new();
        for (name, &att_id) in &self.attachments {
            if att_id == attachment_id {
                names_to_remove.push(name.clone());
            }
        }

        for name in names_to_remove {
            self.attachments.shift_remove(&name);
        }

        self.database.sync_attachment_refs(id, [attachment_id]);
    }

    /// Remove the icon from this entry, if it exists.
    pub fn set_icon_none(&mut self) {
        let id = self.id;
        let history_index = self.history_index;

        if let Some(Icon::Custom(custom_icon_id)) = self.icon {
            // if this entry had a custom icon, remove this entry from the icon's reference list
            if let Some(mut custom_icon) = self.database.custom_icon_mut(custom_icon_id) {
                custom_icon.entries.retain(|&(entry_id, entry_history_index)| {
                    !(entry_id == id && entry_history_index == history_index)
                });
            }
        }

        self.icon = None;
        self.fallback_icon_id = None;
    }

    /// Set a built-in icon for this entry by its ID, removing any existing icon.
    pub fn set_icon_builtin(&mut self, icon_id: usize) {
        self.set_icon_none();
        self.icon = Some(Icon::BuiltIn(icon_id));
    }

    /// Set a custom icon for this entry by its ID, removing any existing icon.
    ///
    /// The built-in icon number the entry has ([Entry::builtin_icon]) is kept: it is stored next to
    /// the custom icon. If the database has no such custom icon, the entry is left as it was.
    pub fn set_icon_custom(&mut self, custom_icon_id: CustomIconId) -> Result<(), CustomIconNotFoundError> {
        if !self.database.custom_icons.contains_key(&custom_icon_id) {
            return Err(CustomIconNotFoundError(custom_icon_id));
        }
        let fallback = self.builtin_icon();
        self.set_icon_none();

        let id = self.id;
        let history_index = self.history_index;

        // the icon exists (checked above), and letting go of the old icon does not remove it
        if let Some(custom_icon) = self.database.custom_icons.get_mut(&custom_icon_id) {
            custom_icon.entries.insert((id, history_index));
        }

        self.icon = Some(Icon::Custom(custom_icon_id));
        self.fallback_icon_id = fallback;

        Ok(())
    }

    /// Set a custom icon for this entry by providing the raw data, removing any existing icon.
    /// Returns a mutable reference to the newly created custom icon.
    ///
    /// The built-in icon number the entry has ([Entry::builtin_icon]) is kept, as in
    /// [EntryMut::set_icon_custom].
    pub fn set_icon_custom_new(&mut self, data: Vec<u8>) -> CustomIconMut<'_> {
        let fallback = self.builtin_icon();
        self.set_icon_none();

        let custom_icon_id = CustomIconId::new();

        let id = self.id;
        let history_index = self.history_index;

        self.database.custom_icons.insert(
            custom_icon_id,
            CustomIcon {
                id: custom_icon_id,
                entries: vec![(id, history_index)].into_iter().collect(),
                groups: HashSet::new(),
                name: None,
                last_modification_time: Some(Times::now()),
                data,
            },
        );

        self.icon = Some(Icon::Custom(custom_icon_id));
        self.fallback_icon_id = fallback;

        CustomIconMut::new(self.database, custom_icon_id)
    }

    /// Get a mutable reference to the custom icon of this entry, if it exists and is a custom
    /// icon.
    pub fn custom_icon_mut(&mut self) -> Option<CustomIconMut<'_>> {
        if let Some(Icon::Custom(custom_icon_id)) = self.icon {
            Some(CustomIconMut::new(self.database, custom_icon_id))
        } else {
            None
        }
    }

    /// Move this entry to another group.
    ///
    /// NOTE: will always operate on the main Entry, not a historical version of it.
    pub fn move_to(&mut self, group_id: GroupId) -> Result<(), DestinationGroupNotFoundError> {
        if !self.database.groups.contains_key(&group_id) {
            return Err(DestinationGroupNotFoundError(group_id));
        }

        let my_id = self.id;
        let previous_parent = self.parent;

        let mut parent = self.parent_mut();
        parent.entries.shift_remove(&my_id);

        #[allow(clippy::unwrap_used, clippy::missing_panics_doc)] // group existence is checked
        let mut new_parent = self.database.group_mut(group_id).unwrap();
        new_parent.entries.insert(my_id);
        self.parent = group_id;
        self.previous_parent_group = Some(previous_parent);

        Ok(())
    }

    /// Get a mutable reference to the underlying database
    pub fn database_mut(&mut self) -> &mut Database {
        self.database
    }

    /// Remove this entry from the database, including all its attachments.
    #[allow(clippy::expect_used, clippy::missing_panics_doc)] // the entry and parent should always be found
    pub fn remove(mut self) {
        let id = self.id;

        // remove this entry's back-reference from its custom icon (if any)
        self.set_icon_none();

        // also remove back-references for any historical versions that have a custom icon
        let history_len = self.history.as_ref().map_or(0, |h| h.entries.len());
        for i in 0..history_len {
            if let Some(mut hist_entry) = self.historical(i) {
                hist_entry.set_icon_none();
            }
        }

        // remove references to this entry from the attachments of every version of it:
        // a file only an older version used would otherwise stay in the database
        let mut attachment_ids: Vec<AttachmentId> = self.attachments.values().copied().collect();
        if let Some(history) = &self.history {
            for version in &history.entries {
                attachment_ids.extend(version.attachments.values().copied());
            }
        }
        attachment_ids.sort_by_key(|attachment_id| attachment_id.id());
        attachment_ids.dedup();
        for attachment_id in attachment_ids {
            if let Some(mut attachment) = self.database.attachment_mut(attachment_id) {
                attachment.entries.retain(|&(entry_id, _)| entry_id != id);

                // if this was the last entry referencing the attachment, remove it from the database
                if attachment.entries.is_empty() {
                    attachment.remove();
                }
            }
        }

        let entry = self.database.entries.remove(&self.id).expect("Entry not found");

        // Remove from parent group
        let mut parent = self
            .database
            .group_mut(entry.parent)
            .expect("Parent group not found");
        parent.entries.shift_remove(&self.id);

        // Clear any group's last_top_visible_entry that pointed to this entry.
        // This field is a UI hint and should not hold a dangling EntryId.
        let group_ids: Vec<GroupId> = self.database.groups.keys().copied().collect();
        for group_id in group_ids {
            if let Some(group) = self.database.groups.get_mut(&group_id) {
                if group.last_top_visible_entry == Some(id) {
                    group.last_top_visible_entry = None;
                }
            }
        }
    }
}

/// Error type for when a destination [GroupId] is provided that does not exist in the database
#[derive(Error, Debug)]
#[error("Destination group {0} not found")]
pub struct DestinationGroupNotFoundError(pub(crate) GroupId);

impl Deref for EntryMut<'_> {
    type Target = Entry;

    #[allow(clippy::expect_used, clippy::missing_panics_doc)] // entry existence is guaranteed
    fn deref(&self) -> &Self::Target {
        // UNWRAP safety: EntryMut can only be constructed with a valid EntryId
        let entry = self.database.entries.get(&self.id).expect("Entry not found");

        if let Some(n) = self.history_index {
            // UNWRAP safety: history existence checked on EntryMut creation
            #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
            &entry.history.as_ref().unwrap().entries[n]
        } else {
            entry
        }
    }
}

impl DerefMut for EntryMut<'_> {
    #[allow(clippy::expect_used, clippy::missing_panics_doc)] // entry existence is guaranteed
    fn deref_mut(&mut self) -> &mut Self::Target {
        // UNWRAP safety: EntryMut can only be constructed with a valid EntryId
        let entry = self.database.entries.get_mut(&self.id).expect("Entry not found");

        if let Some(n) = self.history_index {
            // UNWRAP safety: history existence checked on EntryMut creation
            #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
            &mut entry.history.as_mut().unwrap().entries[n]
        } else {
            entry
        }
    }
}

/// A variant of [EntryMut] whose changes are tracked: the state of the entry before them is
/// already in its history. See [EntryMut::track_changes].
pub struct EntryTrack<'a> {
    database: &'a mut Database,
    id: EntryId,
}

impl EntryTrack<'_> {
    /// Turn this tracked entry into a normal mutable reference to the entry
    pub fn as_mut(&mut self) -> EntryMut<'_> {
        EntryMut {
            database: self.database,
            id: self.id,
            history_index: None,
        }
    }

    /// Move this entry to another group, tracking the change in history.
    pub fn move_to(&mut self, group_id: GroupId) -> Result<(), DestinationGroupNotFoundError> {
        self.as_mut().move_to(group_id)?;
        self.times.location_changed = Some(Times::now());
        Ok(())
    }

    /// Remove this entry from the database, tracking the change in history.
    pub fn remove(mut self) {
        let this = self.as_mut();
        this.database
            .deleted_objects
            .insert(this.id.uuid(), Some(Times::now()));

        // use EntryMut::remove to handle actual removal
        this.remove();
    }

    /// Convenience method to edit the entry in a closure, tracking changes.
    pub fn edit(&mut self, f: impl FnOnce(&mut EntryTrack<'_>)) -> &mut Self {
        f(self);
        self.times.last_modification = Some(Times::now());
        self
    }

    /// Set a field value, tracking changes. See [crate::db::fields] for common field names.
    pub fn set(&mut self, key: impl Into<String>, value: Value<String>) {
        let mut this = self.as_mut();
        this.set(key, value);
        this.times.last_modification = Some(Times::now());
    }

    /// Set a protected field value, tracking changes. See [crate::db::fields] for common field names.
    pub fn set_protected(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let mut this = self.as_mut();
        this.set_protected(key, value);
        this.times.last_modification = Some(Times::now());
    }

    /// Set an unprotected field value, tracking changes. See [crate::db::fields] for common field names.
    pub fn set_unprotected(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let mut this = self.as_mut();
        this.set_unprotected(key, value);
        this.times.last_modification = Some(Times::now());
    }

    /// Add an attachment, tracking changes.
    pub fn add_attachment(&mut self, name: impl Into<String>, data: Value<Vec<u8>>) -> AttachmentMut<'_> {
        self.times.last_modification = Some(Times::now());
        let mut this = self.as_mut();
        let id = this.add_attachment(name, data).id;

        AttachmentMut::new(self.database, id)
    }

    /// Add an attachment that is an attachment of the database already, tracking changes. See
    /// [EntryMut::add_attachment_shared], also for what an [AttachmentId] is valid for.
    ///
    /// Beware when the ID comes from a version in the history of this entry (restoring it): the
    /// tracked edit this belongs to was started with [EntryMut::track_changes], which files a
    /// version and enforces the history limits at once, and can have pruned that version together
    /// with an attachment only it used. The ID is then gone and this returns
    /// [AttachmentNotFoundError]. Add the shared references to the current entry before starting
    /// the tracked edit, or clone the data first.
    pub fn add_attachment_shared(
        &mut self,
        name: impl Into<String>,
        id: AttachmentId,
    ) -> Result<AttachmentMut<'_>, AttachmentNotFoundError> {
        if !self.database.attachments.contains_key(&id) {
            return Err(AttachmentNotFoundError(id));
        }
        self.times.last_modification = Some(Times::now());
        let mut this = self.as_mut();
        this.add_attachment_shared(name, id)?;

        Ok(AttachmentMut::new(self.database, id))
    }

    /// Remove the entry's icon, tracking changes.
    pub fn set_icon_none(&mut self) {
        let mut this = self.as_mut();
        this.set_icon_none();
        this.times.last_modification = Some(Times::now());
    }

    /// Set a built-in icon for this entry by its ID, tracking changes.
    pub fn set_icon_builtin(&mut self, icon_id: usize) {
        let mut this = self.as_mut();
        this.set_icon_builtin(icon_id);
        this.times.last_modification = Some(Times::now());
    }

    /// Set a custom icon for this entry by its ID, tracking changes.
    pub fn set_icon_custom(&mut self, custom_icon_id: CustomIconId) -> Result<(), CustomIconNotFoundError> {
        let mut this = self.as_mut();
        this.set_icon_custom(custom_icon_id)?;
        this.times.last_modification = Some(Times::now());
        Ok(())
    }

    /// Set a custom icon for this entry by providing the raw data, tracking changes. Returns a mutable reference to the newly created custom icon.
    ///
    /// The built-in icon number the entry has ([Entry::builtin_icon]) is kept, as in
    /// [EntryMut::set_icon_custom].
    pub fn set_icon_custom_new(&mut self, data: Vec<u8>) -> CustomIconMut<'_> {
        let fallback = self.builtin_icon();
        self.set_icon_none();

        let custom_icon_id = CustomIconId::new();

        let id = self.id;
        let history_index = self.as_mut().history_index;

        self.database.custom_icons.insert(
            custom_icon_id,
            CustomIcon {
                id: custom_icon_id,
                entries: vec![(id, history_index)].into_iter().collect(),
                groups: HashSet::new(),
                name: None,
                last_modification_time: Some(Times::now()),
                data,
            },
        );

        self.icon = Some(Icon::Custom(custom_icon_id));
        self.fallback_icon_id = fallback;
        self.times.last_modification = Some(Times::now());

        CustomIconMut::new(self.database, custom_icon_id)
    }
}

impl Deref for EntryTrack<'_> {
    type Target = Entry;

    #[allow(clippy::expect_used, clippy::missing_panics_doc)] // entry existence is guaranteed
    fn deref(&self) -> &Self::Target {
        self.database.entries.get(&self.id).expect("Entry not found")
    }
}

impl DerefMut for EntryTrack<'_> {
    #[allow(clippy::expect_used, clippy::missing_panics_doc)] // entry existence is guaranteed
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.database.entries.get_mut(&self.id).expect("Entry not found")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {

    use super::EntryId;
    use crate::{
        db::{fields, Value},
        Database,
    };

    #[test]
    fn entry_id_new_generates_distinct_ids() {
        assert_ne!(EntryId::new(), EntryId::new());
    }

    #[test]
    fn test_entry() {
        let mut db = Database::new();

        let entry_id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected(fields::TITLE, "Entry 1");
                e.set(
                    fields::USERNAME,
                    crate::db::Value::unprotected("user".to_string()),
                );
                e.set_protected(fields::PASSWORD, "asdf");

                e.set_icon_custom_new(vec![1, 2, 3]);
            })
            .id();

        assert_eq!(db.num_attachments(), 0);
        assert_eq!(db.num_entries(), 1);

        assert_eq!(
            db.entry(entry_id).unwrap().history.clone().unwrap().entries.len(),
            0
        );

        assert_eq!(db.entry(entry_id).unwrap().get(fields::TITLE).unwrap(), "Entry 1");

        db.entry_mut(entry_id).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::TITLE, "Modified Entry 1");
            e.set(
                fields::USERNAME,
                crate::db::Value::unprotected(format!("modified_{}", e.get(fields::USERNAME).unwrap())),
            );

            e.add_attachment("Attachment 1", Value::protected(b"Attachment data".to_vec()));
        });

        assert_eq!(db.num_attachments(), 1);
        assert_eq!(db.num_entries(), 1);
        assert_eq!(
            db.entry(entry_id).unwrap().history.clone().unwrap().entries.len(),
            1
        );

        assert!(db
            .entry(entry_id)
            .unwrap()
            .attachments
            .contains_key("Attachment 1"));

        assert_eq!(
            db.entry(entry_id).unwrap().get(fields::TITLE).unwrap(),
            "Modified Entry 1"
        );

        // test moving to a non-existent group returns an error and does not modify the entry
        assert!(db
            .entry_mut(entry_id)
            .unwrap()
            .move_to(crate::db::GroupId::new())
            .is_err());

        db.entry_mut(entry_id).unwrap().edit(|e| {
            let mut att = e.attachment_by_name_mut("Attachment 1").unwrap();

            att.data = Value::unprotected(b"Modified attachment data".to_vec());
        });

        db.entry_mut(entry_id).unwrap().remove();

        assert_eq!(db.num_entries(), 0);
        assert_eq!(db.num_attachments(), 0);
    }

    #[test]
    fn builtin_icon_is_the_number_stored_with_or_without_a_custom_icon() {
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        assert_eq!(db.entry(id).unwrap().builtin_icon(), None);

        db.entry_mut(id).unwrap().set_icon_builtin(7);
        assert_eq!(db.entry(id).unwrap().builtin_icon(), Some(7));

        // the number stays when a custom icon takes the place of the built-in one
        let icon = db.entry_mut(id).unwrap().set_icon_custom_new(vec![1, 2, 3]).id();
        let entry = db.entry(id).unwrap();
        assert_eq!(entry.icon(), Some(&crate::db::Icon::Custom(icon)));
        assert_eq!(entry.builtin_icon(), Some(7));

        // and when another custom icon replaces that one
        db.entry_mut(id).unwrap().set_icon_custom_new(vec![4]);
        assert_eq!(db.entry(id).unwrap().builtin_icon(), Some(7));
        db.entry_mut(id).unwrap().set_icon_custom(icon).unwrap();
        assert_eq!(db.entry(id).unwrap().builtin_icon(), Some(7));

        // also when it is the tracked variant that does it
        db.entry_mut(id)
            .unwrap()
            .track_changes()
            .set_icon_custom_new(vec![5]);
        assert_eq!(db.entry(id).unwrap().builtin_icon(), Some(7));

        // a built-in icon, or none, replaces it
        db.entry_mut(id).unwrap().set_icon_builtin(3);
        assert_eq!(db.entry(id).unwrap().builtin_icon(), Some(3));
        db.entry_mut(id).unwrap().set_icon_custom_new(vec![6]);
        db.entry_mut(id).unwrap().set_icon_none();
        assert_eq!(db.entry(id).unwrap().builtin_icon(), None);

        // a custom icon on an entry without an icon has no number
        db.entry_mut(id).unwrap().set_icon_custom_new(vec![8]);
        assert_eq!(db.entry(id).unwrap().builtin_icon(), None);
    }

    #[test]
    fn every_tracked_icon_setter_updates_the_last_modification_time() {
        let long_ago = chrono::NaiveDate::from_ymd_opt(2000, 1, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        let icon = db.entry_mut(id).unwrap().set_icon_custom_new(vec![1]).id();

        macro_rules! updates_time {
            ($set:expr) => {{
                db.entry_mut(id).unwrap().times.last_modification = Some(long_ago);
                $set(&mut db.entry_mut(id).unwrap().track_changes());
                let time = db.entry(id).unwrap().times.last_modification;
                assert!(time > Some(long_ago), "{:?}", time);
            }};
        }
        updates_time!(|e: &mut super::EntryTrack<'_>| e.set_icon_none());
        updates_time!(|e: &mut super::EntryTrack<'_>| e.set_icon_builtin(3));
        updates_time!(|e: &mut super::EntryTrack<'_>| e.set_icon_custom(icon).unwrap());
        updates_time!(|e: &mut super::EntryTrack<'_>| {
            e.set_icon_custom_new(vec![2]);
        });
    }

    #[test]
    fn a_missing_custom_icon_leaves_the_icon_of_the_entry_alone() {
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        db.entry_mut(id).unwrap().set_icon_builtin(7);
        let missing = {
            let mut other = Database::new();
            let other_id = other.root_mut().add_entry().id();
            other
                .entry_mut(other_id)
                .unwrap()
                .set_icon_custom_new(vec![1])
                .id()
        };

        assert!(db.entry_mut(id).unwrap().set_icon_custom(missing).is_err());

        let entry = db.entry(id).unwrap();
        assert_eq!(entry.icon(), Some(&crate::db::Icon::BuiltIn(7)));
        assert_eq!(entry.builtin_icon(), Some(7));
    }
}
