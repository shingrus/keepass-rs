//! Merging two versions of the same database.
//!
//! See [`Database::merge`][crate::Database::merge] for the entry point and for the rules it
//! follows. The types in this module describe what a merge changed, via the returned
//! [`MergeLog`].

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::NaiveDateTime;
use thiserror::Error;
use uuid::Uuid;

use crate::{
    db::{
        Attachment, AttachmentId, AutoType, CustomIcon, CustomIconId, Entry, EntryId, Group, GroupId, History,
        Icon, Times,
    },
    Database,
};

/// The kind of change a merge applied to an object.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum MergeEventType {
    /// The object existed only in the source and was created in the destination.
    Created,
    /// The object was deleted as a result of the merge.
    Deleted,
    /// The object was moved to a different location (parent group).
    LocationUpdated,
    /// The object's contents were updated from the source.
    Updated,
    /// An entry was changed on both sides. The version with the newer modification time is the
    /// entry now, and the other version was filed in its history.
    Conflict {
        /// `true` if the destination's version was kept (the source's was filed in the history),
        /// `false` if the source's version replaced it (the destination's was filed).
        kept_destination: bool,
    },
}

/// The object a [`MergeEvent`] applies to.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum MergeEventTarget {
    /// An entry, identified by its UUID.
    Entry(EntryId),
    /// A group, identified by its UUID.
    Group(GroupId),
    /// A custom icon, identified by its UUID.
    Icon(CustomIconId),
    /// A piece of database metadata.
    Meta(MetaField),
    /// The record of a deleted object, identified by the UUID of the deleted object.
    DeletedObject(Uuid),
}

/// A piece of database metadata that a merge can change, see [`MergeEventTarget::Meta`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MetaField {
    /// The database name.
    DatabaseName,
    /// The database description.
    DatabaseDescription,
    /// The default username for new entries.
    DefaultUsername,
    /// The database color.
    Color,
    /// The recycle bin group and whether the recycle bin is enabled.
    RecycleBin,
    /// The group containing entry templates.
    EntryTemplatesGroup,
    /// The settings that have no time of their own: history limits, memory protection,
    /// maintenance history days, the master key change recommendation and requirement.
    Settings,
    /// A database-wide custom data item, identified by its key.
    CustomData(String),
}

/// A single change applied to the destination database during a merge.
#[derive(Debug, Clone)]
pub struct MergeEvent {
    /// The object that was changed.
    pub target: MergeEventTarget,
    /// The kind of change that was applied.
    pub event_type: MergeEventType,
}

/// Errors while merge two databases
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum MergeError {
    /// An entry has two history items sharing the same timestamp, so their order is ambiguous.
    #[error("Found history entries with the same timestamp ({0}) for entry {1}.")]
    DuplicateHistoryEntries(NaiveDateTime, EntryId),

    /// A group could not be moved to its merged location.
    #[error(transparent)]
    MoveGroupError(#[from] crate::db::MoveGroupError),

    /// The two databases do not have the same root group, so they are not versions of one
    /// database. Nothing was changed.
    #[error(
        "the two databases have different root groups ({0} and {1}): they are not versions of one database"
    )]
    DifferentRoots(GroupId, GroupId),
}

/// Record of everything a merge changed, returned by [`Database::merge`]. `Debug` shows the
/// number of filed versions, not their digests.
#[derive(Default, Clone)]
pub struct MergeLog {
    /// Non-fatal issues encountered during the merge.
    pub warnings: Vec<String>,
    /// The changes that were applied to the destination database.
    pub events: Vec<MergeEvent>,
    /// Entries and groups that the merge could not put where the newer side has them, or at all,
    /// because the place does not exist in the destination (an entry of the source whose group is
    /// not there and cannot be brought, a move to a group that is not there). They stay where
    /// they are, or are not added: **a caller that must not lose anything should treat a
    /// non-empty list as a failure** and drop the destination. The merge brings back the groups
    /// that surviving objects need, so this is not expected.
    pub unplaced: Vec<MergeEventTarget>,
    /// How many times of the source were later than 24 hours from now (implausible) and are not
    /// the destination's own: such a time is not trusted in any comparison and never rewritten
    /// (see [`Database::merge`]). Every source time that took part in a comparison and that the
    /// destination does not hold identically is counted, whether it was the loser of that
    /// comparison or not.
    pub implausible_times: usize,
    /// The versions of the destination that lost against the source's, were put in the history
    /// (the source's file has not got them in its history) and are protected from the limits of
    /// this merge: the entry and the digest of the version (see [`Database::entry_versions`]).
    /// A caller that writes the merged database somewhere has something to write because of
    /// each of them, and may want to pass them to its later merges
    /// ([`MergeOptions::protected_versions`]) until it has.
    pub filed_destination_versions: Vec<(EntryId, [u8; 32])>,
}

impl std::fmt::Debug for MergeLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MergeLog")
            .field("warnings", &self.warnings)
            .field("events", &self.events)
            .field("unplaced", &self.unplaced)
            .field("implausible_times", &self.implausible_times)
            .field(
                "filed_destination_versions",
                &self.filed_destination_versions.len(),
            )
            .finish()
    }
}

/// The versions of one entry, by digest: see [`Database::entry_versions`]. `Debug` shows the
/// number of versions, not their digests.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EntryVersions {
    /// The digest of the entry as it is now, as a version of its history would be.
    pub current: [u8; 32],
    /// The digests of the versions in its history.
    pub history: HashSet<[u8; 32]>,
}

impl std::fmt::Debug for EntryVersions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryVersions")
            .field("history", &self.history.len())
            .finish_non_exhaustive()
    }
}

/// What a merge is asked to do beyond the rules that apply always. `Debug` shows the number of
/// protected versions, not their digests.
#[derive(Default, Clone)]
#[non_exhaustive]
pub struct MergeOptions {
    /// For the settings that have no time of their own (see [`Database::merge`]), take the
    /// source's also when its settings time is equal to the destination's (two unknown times are
    /// equal). If only the source's time is unknown, the destination's settings stay; if only
    /// the destination's is unknown, the source's are taken, with or without this. A destination
    /// that has no changes of its own sets this, so that it ends up as the source has it.
    pub prefer_source_settings_on_tie: bool,

    /// Entries of the destination that are known to be unchanged since the common ancestor of
    /// the two databases (the version both started from), which the caller knows because it
    /// keeps what it read or wrote last (see [`Database::current_state_digests`]: what counts as
    /// a change is a change of the contents or of the expiry, not of the times, the place or the
    /// history).
    ///
    /// **This never decides which version is the entry**: that is always decided by the times
    /// (the newer modification time wins; with equal times and different contents the
    /// destination's stays). It decides only how the *loser* is treated, and only in one case:
    /// the source's version is strictly newer and differs, and the destination did not change the
    /// entry since the ancestor. That is the ordinary case of another program having edited the
    /// entry: it is no conflict, the event is an update, the destination's old version is put in
    /// the history like an ordinary edit puts it (unless the winner's history holds it), and it
    /// is protected from this merge's history limits like a conflict's loser (when the winner's
    /// history holds it as some version, that version is protected; with a limit of 0 versions it
    /// is not kept). In every other case the options change nothing.
    ///
    /// Deletions ignore the options: they are decided by the times alone.
    pub unchanged_in_destination: HashSet<EntryId>,

    /// Entries of the source that are known to be unchanged since the common ancestor. It is the
    /// same, seen from the source: when the destination's version is strictly newer and differs
    /// and the source did not change the entry since the ancestor, the destination's version
    /// stays, the source's is not filed as the loser of a conflict (it is in the history only if
    /// the destination's history lacks it and is not protected from the limits), and no conflict
    /// is reported. This is what keeps the two directions of a merge agreeing when the options
    /// are given on both sides: the loser is the destination's version in one direction and the
    /// source's in the other. A source that is OLDER than the destination's version, say a stale
    /// copy, a restored backup, a sync conflict resolved the wrong way round, can never take an
    /// entry from the destination, whatever the options say.
    pub unchanged_in_source: HashSet<EntryId>,

    /// Versions in the histories of the destination that this merge must not trim, by entry (the
    /// digests of [`Database::entry_versions`], or of [`MergeLog::filed_destination_versions`]):
    /// a caller that filed a version in an earlier merge and has not yet written it anywhere
    /// passes it here, so that the limits of a later merge do not take it away before it is
    /// written. Like the version that this merge itself filed as a loser, it can make the history
    /// longer than the limit; a digest that no version of the history has is ignored. Only the
    /// entries whose history this merge changes (or finds over the limits) have the limits
    /// applied at all.
    pub protected_versions: HashMap<EntryId, HashSet<[u8; 32]>>,

    /// **FOR PROBES ONLY: never use this in a merge whose result is kept.** Entries of which
    /// this merge leaves the contents and the history exactly as the destination has them,
    /// whatever the source has (their place is still merged): what the source has of them is
    /// thrown away. For a caller that merges into a throw-away copy to ask "would the source
    /// change anything?" and knows that, for these entries, nothing that the source has is
    /// worth writing.
    pub ignore_entry_contents: HashSet<EntryId>,
}

impl std::fmt::Debug for MergeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MergeOptions")
            .field(
                "prefer_source_settings_on_tie",
                &self.prefer_source_settings_on_tie,
            )
            .field("unchanged_in_destination", &self.unchanged_in_destination)
            .field("unchanged_in_source", &self.unchanged_in_source)
            .field(
                "protected_versions",
                &format_args!(
                    "{} versions of {} entries",
                    self.protected_versions.values().map(HashSet::len).sum::<usize>(),
                    self.protected_versions.len()
                ),
            )
            .field("ignore_entry_contents", &self.ignore_entry_contents)
            .finish()
    }
}

impl MergeOptions {
    /// Set [`MergeOptions::prefer_source_settings_on_tie`].
    #[must_use]
    pub fn prefer_source_settings_on_tie(mut self, prefer: bool) -> Self {
        self.prefer_source_settings_on_tie = prefer;
        self
    }

    /// Set [`MergeOptions::unchanged_in_destination`].
    #[must_use]
    pub fn unchanged_in_destination(mut self, entries: HashSet<EntryId>) -> Self {
        self.unchanged_in_destination = entries;
        self
    }

    /// Set [`MergeOptions::unchanged_in_source`].
    #[must_use]
    pub fn unchanged_in_source(mut self, entries: HashSet<EntryId>) -> Self {
        self.unchanged_in_source = entries;
        self
    }

    /// Set [`MergeOptions::protected_versions`].
    #[must_use]
    pub fn protected_versions(mut self, versions: HashMap<EntryId, HashSet<[u8; 32]>>) -> Self {
        self.protected_versions = versions;
        self
    }

    /// Set [`MergeOptions::ignore_entry_contents`].
    #[must_use]
    pub fn ignore_entry_contents(mut self, entries: HashSet<EntryId>) -> Self {
        self.ignore_entry_contents = entries;
        self
    }
}

/// What is collected while the entries are merged, for what is done after all of them are.
#[derive(Default)]
struct Touched {
    /// The entries whose history or contents changed, in the order they were met: the history
    /// limits are applied to them.
    ids: Vec<EntryId>,
    /// The versions that were filed because they lost against the other side's version (digests,
    /// see [Digests::version]): the limits do not remove these.
    protected: HashMap<EntryId, Vec<[u8; 32]>>,
    /// Entries whose history changed and nothing else, with their history before: whether that is
    /// a change is known only after the limits are applied.
    history_only: Vec<(EntryId, History)>,
    /// Entries that this merge added: they are as the source has them.
    created: HashSet<EntryId>,
    /// The digests of the data of attachments, made once.
    digests: Digests,
    /// What the merge believes of times.
    horizon: Option<Horizon>,
}

impl Touched {
    fn horizon(&self) -> Horizon {
        // (always set by `merge_with`)
        self.horizon.unwrap_or(Horizon(NaiveDateTime::MAX))
    }

    fn push(&mut self, id: EntryId) {
        self.ids.push(id);
    }
}

impl Database {
    /// Merge a database with another version of the same database, applying the changes to self.
    ///
    /// `self` is the destination ("ours"), `other` the source ("theirs"). Objects are matched by
    /// their UUIDs. The two databases are taken as two descendants of one database; nothing about
    /// their common ancestor is known, so everything is decided from modification times, location
    /// times and the records of deleted objects. The rules:
    ///
    /// * **Entries on both sides.** The version with the newer last modification time is the entry
    ///   now. The other side's current version, if it differs in content, is filed in the entry's
    ///   history, and the two histories are united (oldest first, no version twice). The history
    ///   limits of the destination's [Meta][crate::db::Meta] are then applied to every entry whose
    ///   history changed, as for any edit, except that **a version this merge filed as the loser
    ///   of a conflict is not trimmed by this merge**: older versions are trimmed to make room
    ///   for it, and when the limit leaves no room (a limit of 0 versions, or a size limit the
    ///   version alone exceeds) the history is over the limit after the merge. That is all the
    ///   protection there is: **the loser is in the destination's history right after the merge**
    ///   (and so in a file saved then); from then on the limits apply to it like to any version,
    ///   so a later merge or edit, on this database or on another that has it, can remove it
    ///   (a later writer whose own history fills the limit, a stale database with at least as
    ///   many later edits of the entry as the limit allows versions, trims it like any version:
    ///   accepted). A
    ///   history that is over the limits when a merge adds nothing to it has them applied too
    ///   (without any protection), so that the two directions of a merge agree. With equal
    ///   modification times and different content the destination's version stays and the
    ///   source's is filed. The merge works per entry, not per field.
    ///
    ///   **What the caller knows of the version both sides started from changes only how the
    ///   loser is treated, never who wins.** A caller that keeps the state of every entry in
    ///   the file it read or wrote last can name the entries that a side has not changed since
    ///   ([`MergeOptions::unchanged_in_destination`] and [`MergeOptions::unchanged_in_source`],
    ///   [`Database::current_state_digests`]). When the winner is strictly newer and the loser's
    ///   side did not change the entry since, that is the ordinary case of another program
    ///   having edited it: no conflict is reported, the event is an update, the loser's version
    ///   is put in the history like an ordinary edit puts it (unless the winner's history holds
    ///   it) **and is protected from this merge's limits exactly like a conflict's loser** (when
    ///   the winner's history holds it as some version, that version is the one protected): it
    ///   may be a version that the winner never saw (a stale device that edited an older version
    ///   several times), and a version that nobody has seen must not be trimmed on the spot. The
    ///   one exception is a history limit of 0 versions: then it is not kept. In every other
    ///   case the rules above apply, as they do without the options: a conflict, with a
    ///   protected loser. So the two differ only in whether a conflict is reported and in the
    ///   limit of 0. In particular a file that is **older** than what the
    ///   destination holds (a stale device, a restored backup, a sync conflict resolved the wrong
    ///   way round) cannot roll an entry back, whatever is known of the base: the newer version
    ///   stays, and the older one is only filed (as a conflict) if the history does not hold it
    ///   already.
    ///
    ///   A version of the other side that the winner's history already holds is no conflict (that
    ///   side just did not get the later edits): it is an [`MergeEventType::Updated`] when the
    ///   source's version replaces ours, and no event at all when ours stays.
    /// * **Objects on one side only** are kept, unless the other side's records of deleted objects
    ///   hold the object, with a deletion time not earlier than the object's last modification
    ///   and location change: then it is deleted. An object changed or moved after its deletion
    ///   survives. Deletions are decided by these times alone, in both directions; what the
    ///   caller knows of the base plays no part.
    ///   A group is deleted only when nothing is left in it. A group that a surviving object
    ///   needs, because it is in it, is brought back; but a group that was brought back only as
    ///   the place of something that, in the end, is not there (a move undone in a cycle) goes
    ///   again if it is empty. So a group that one side deleted goes if and only if it is empty
    ///   in the tree that is left, whichever side is the destination. The records are united
    ///   (the earlier time of two records of one object is kept).
    /// * **Location.** The side with the newer location change time decides an object's parent; a
    ///   parent that does not exist, or a move that would put a group inside itself, falls back
    ///   to the other side's place (of the moves in a cycle, the oldest one is undone, whichever
    ///   side it came from). The order within a group is the destination's, followed by what is
    ///   new from the source, in the source's order.
    /// * **Groups** take name, notes, icon, tags and settings from the side with the newer last
    ///   modification time (the destination's when equal). A newer group that does not differ in
    ///   any of these copies nothing and reports nothing; only its time is raised, so that merging
    ///   the same file again is no change.
    /// * **Metadata** values with their own "changed" time (name, description, default user
    ///   name, recycle bin, entry templates group) are taken from the source when that is newer;
    ///   custom data items are merged by key, by their own modification time where they have
    ///   one. The settings without a time of their own (history limits, memory protection,
    ///   maintenance history days, master key change recommendation and requirement, colour)
    ///   follow the time of the settings (`settings_changed`): the source's are taken when that
    ///   is newer, also when the destination's time is not known and the source's is, and also
    ///   when the two are equal (both unknown count as equal) if
    ///   [`MergeOptions::prefer_source_settings_on_tie`] is set. When only the source's time is
    ///   not known, the destination's settings stay. **The master key and the
    ///   configuration (key derivation, cipher, compression) are not touched**; a caller that
    ///   wants the source's configuration copies `config` itself. Which group was last selected
    ///   and the like are cleared if the group is gone. Custom icons are united; one that an
    ///   entry, a version or a group uses is not deleted.
    /// * **Implausible times.** A time that is later than 24 hours from now is not believed,
    ///   **on either side**, and **no time is ever rewritten by a merge**. In every comparison
    ///   (the modification and location times of entries and groups, the times of the metadata
    ///   and of its custom data, of custom icons) an implausible time counts as older than every
    ///   plausible time, like an unknown one, and two implausible times are equal (the
    ///   destination's version stays, with the same-time warning if the contents differ). So a
    ///   plausible edit beats a far-future version in both directions, and the far-future
    ///   version is the loser, filed and protected like any loser; the merged entry or group has
    ///   the winner's own times. A deletion is never believed against an object, or an object
    ///   against a deletion, when either time is implausible: the object stays (and the record is
    ///   not kept for it). Every implausible time of the source, among the times that a merge
    ///   compares, that the destination does not hold identically is counted in
    ///   [`MergeLog::implausible_times`] (whether or not the comparison went against it), with a
    ///   warning; merging an identical copy, or a file re-saved without a change, gives an empty
    ///   log whatever the dates are. The times of history versions and of the custom data of
    ///   entries and groups are not compared: they are what makes a version the same version.
    ///
    ///   **Consequences that are accepted, not rules to change.** A version dated in the future
    ///   that later becomes plausible wins over the edits made in between (they are in the
    ///   history); a database whose clock is far ahead has its edits distrusted by every other
    ///   one until the date passes; and a third database that last read an older version keeps
    ///   that older version as the entry against the unbelieved one (the believable newer edit
    ///   is in the history of the other, not the entry), and a caller that writes it back
    ///   writes that older version as the entry, with the newer one in its history.
    /// * **Attachments** are matched by their content: every version of every entry keeps exactly
    ///   the data it had, with its protection flag, and the pool of the result holds no item that
    ///   nothing refers to.
    ///
    /// Merging a database with itself changes nothing, and merging twice is the same as merging
    /// once. Two merges in opposite directions give the same entries, groups and histories,
    /// unless an entry or group was changed on both sides within the same second (the file format
    /// has no finer times): there the destination's version stays, or a group had to be taken out
    /// of more than one cycle of moves (both directions then give a valid tree, not always the
    /// same one).
    ///
    /// Anything that could not be put where it belongs (a parent that is not there) is listed in
    /// [`MergeLog::unplaced`]: a caller that may not lose anything refuses the merge then.
    ///
    /// Everything is checked before anything is changed only as far as the roots go: the
    /// databases must have the same root group ([`MergeError::DifferentRoots`]). Merge into a
    /// copy if the destination must stay as it is when the merge fails.
    pub fn merge(&mut self, other: &Database) -> Result<MergeLog, MergeError> {
        self.merge_with(other, &MergeOptions::default())
    }

    /// The digest of the state of every entry: a value that is the same for two versions of an
    /// entry exactly when they hold the same contents (fields with their protection, tags,
    /// attachments by name and data, custom data, icon, Auto-Type, colours, override URL, quality
    /// check) and expire the same way, whatever the IDs of their attachments are. Not the
    /// history, the place, the times of modification, creation and location change, the last
    /// access time and the usage count. A caller that keeps the digests of what it read or wrote
    /// last can tell later which entries it has not changed since, by comparing: see
    /// [`MergeOptions::unchanged_in_destination`]. The values are only good for comparing with
    /// ones made by the same version of this library.
    pub fn current_state_digests(&self) -> HashMap<EntryId, [u8; 32]> {
        let digests = Digests::default();
        self.entries
            .iter()
            .map(|(id, entry)| (*id, digests.state(self, entry)))
            .collect()
    }

    /// The identity of the current version and of every version in the history of each entry in
    /// `ids` (the others are not looked at, which is what makes this cheap when only a few matter):
    /// digests that are the same for two versions exactly when they hold the same contents and
    /// the same times a file stores for a version (see [`MergeOptions::protected_versions`] and
    /// [`MergeLog::filed_destination_versions`]). The values are only good for comparing with
    /// ones made by the same version of this library.
    pub fn entry_versions(&self, ids: &HashSet<EntryId>) -> HashMap<EntryId, EntryVersions> {
        let digests = Digests::default();
        ids.iter()
            .filter_map(|id| self.entries.get(id).map(|entry| (*id, entry)))
            .map(|(id, entry)| {
                let history = entry
                    .history
                    .iter()
                    .flat_map(|history| history.entries.iter())
                    .map(|version| digests.version(self, version))
                    .collect();
                let versions = EntryVersions {
                    current: digests.version(self, entry),
                    history,
                };
                (id, versions)
            })
            .collect()
    }

    /// The entries whose modification time lies more than 24 hours in the future (see
    /// [`Database::merge`]).
    pub fn implausible_entries(&self) -> HashSet<EntryId> {
        let horizon = Horizon::new(Times::now());
        self.entries
            .iter()
            .filter(|(_, entry)| horizon.is_implausible(entry.times.last_modification))
            .map(|(id, _)| *id)
            .collect()
    }

    /// [`Database::merge`] with options.
    pub fn merge_with(&mut self, other: &Database, options: &MergeOptions) -> Result<MergeLog, MergeError> {
        if self.root != other.root {
            return Err(MergeError::DifferentRoots(self.root, other.root));
        }
        let mut log = MergeLog::default();

        // a time that lies in the future, on either side (a clock that is wrong, or a file made to
        // win every comparison), is not believed in any comparison; nothing is rewritten
        let horizon = Horizon::new(Times::now());
        count_implausible_times(self, other, horizon, &mut log);

        // Who refers to which attachment and icon must be true before anything is removed: a
        // back-reference that is missing would let a deletion take data that a history version
        // still uses.
        self.rebuild_attachment_refs();

        let mut touched = Touched {
            horizon: Some(horizon),
            ..Touched::default()
        };
        merge_icons(self, other, horizon, &mut log)?;
        merge_tree(self, other, options, &mut log, &mut touched);
        merge_meta(self, other, horizon, options, &mut log);
        merge_deleted_objects(self, other, &mut log);

        // the pool, the custom icons and the references to them were copied around: bring the
        // references up to date before anything reads them, and let nothing be removed before
        // that, so that an attachment ID stays what it was during the whole merge
        self.rebuild_attachment_refs();

        // As for any edit, apply the history limits to what was changed. A version that this
        // merge filed because it lost against the other side's is not removed by them: if the
        // limit leaves no room, the history is over the limit until a later merge or edit of
        // the entry applies the limits to it.
        let mut seen = HashSet::new();
        for id in std::mem::take(&mut touched.ids) {
            if !seen.insert(id) {
                continue;
            }
            let mut keep: HashSet<[u8; 32]> = touched
                .protected
                .get(&id)
                .map(|versions| versions.iter().copied().collect())
                .unwrap_or_default();
            if let Some(owed) = options.protected_versions.get(&id) {
                keep.extend(owed.iter().copied());
            }
            let digests = &touched.digests;
            self.enforce_history_limits_keeping(id, &|db, version| {
                !keep.is_empty() && keep.contains(&digests.version(db, version))
            });
        }
        // a union of histories that the limits then undid is no change
        for (id, before) in std::mem::take(&mut touched.history_only) {
            let changed = self
                .entries
                .get(&id)
                .is_some_and(|entry| entry.history.as_ref().is_none_or(|history| *history != before));
            if changed {
                log.events.push(MergeEvent {
                    target: MergeEventTarget::Entry(id),
                    event_type: MergeEventType::Updated,
                });
            }
        }
        self.remove_unused_attachments();

        // what the metadata points to must exist
        let existing_group = |db: &Database, uuid: Uuid| db.groups.contains_key(&GroupId::from_uuid(uuid));
        if self
            .meta
            .recyclebin_uuid
            .is_some_and(|uuid| !existing_group(self, uuid))
        {
            self.meta.recyclebin_uuid = None;
        }
        if self
            .meta
            .entry_templates_group
            .is_some_and(|uuid| !existing_group(self, uuid))
        {
            self.meta.entry_templates_group = None;
        }
        if self
            .meta
            .last_selected_group
            .is_some_and(|uuid| !existing_group(self, uuid))
        {
            self.meta.last_selected_group = None;
        }
        if self
            .meta
            .last_top_visible_group
            .is_some_and(|uuid| !existing_group(self, uuid))
        {
            self.meta.last_top_visible_group = None;
        }
        let entries: HashSet<EntryId> = self.entries.keys().copied().collect();
        for group in self.groups.values_mut() {
            if group
                .last_top_visible_entry
                .is_some_and(|id| !entries.contains(&id))
            {
                group.last_top_visible_entry = None;
            }
        }

        Ok(log)
    }
}

// ---- times in the future -----------------------------------------------------------------------

/// A time that is later than this long from now is not believed (it is *implausible*).
const FUTURE_LIMIT_HOURS: i64 = 24;

/// What a merge believes: a time later than the horizon (24 hours from now) is implausible, on
/// either side. **Times are never rewritten by a merge**; an implausible time only compares
/// differently: as older than every plausible time, like an unknown time, and equal to every
/// other implausible or unknown one. A plausible edit therefore beats a far-future one in both
/// directions, and a deletion is never believed against an object, or an object against a
/// deletion, when one of the two times is implausible.
#[derive(Clone, Copy, Debug)]
struct Horizon(NaiveDateTime);

impl Horizon {
    fn new(now: NaiveDateTime) -> Self {
        Horizon(now + chrono::Duration::hours(FUTURE_LIMIT_HOURS))
    }

    fn is_implausible(self, time: Option<NaiveDateTime>) -> bool {
        time.is_some_and(|time| time > self.0)
    }

    /// The time as it counts in a comparison: an implausible one is as unknown.
    fn trust(self, time: Option<NaiveDateTime>) -> Option<NaiveDateTime> {
        time.filter(|time| *time <= self.0)
    }

    /// Whether `a` is a believed time that is later than `b` (an unknown or implausible `b` is
    /// older than any believed time, and two such times are equal).
    fn newer(self, a: Option<NaiveDateTime>, b: Option<NaiveDateTime>) -> bool {
        self.trust(a) > self.trust(b)
    }

    /// The later of our time and theirs, ours when they count as equal: what a merge keeps as
    /// the time of an object that has the one from each side. An implausible time is not taken
    /// over a believed one.
    fn later(self, ours: Option<NaiveDateTime>, theirs: Option<NaiveDateTime>) -> Option<NaiveDateTime> {
        if self.newer(theirs, ours) {
            theirs
        } else {
            ours
        }
    }

    /// A modification time as the entries and groups compare it: an unknown or implausible one
    /// is the epoch.
    fn modified(self, time: Option<NaiveDateTime>) -> NaiveDateTime {
        self.trust(time).unwrap_or_else(Times::epoch)
    }
}

/// Calls `f` with each time of `db` that a merge compares, and the time that `dest` has for the
/// same thing (`None` if it has none): the modification and location change times of the current
/// entries and groups, the times of the records of deleted objects, of the metadata, of custom
/// icons and of the custom data items of the metadata. **Not the times of history versions and of
/// the custom data items of entries and groups**: they are part of what makes two versions the
/// same version.
fn visit_times(
    db: &Database,
    dest: &Database,
    f: &mut dyn FnMut(Option<NaiveDateTime>, Option<NaiveDateTime>),
) {
    for (id, entry) in &db.entries {
        let there = dest.entries.get(id).map(|e| &e.times);
        f(
            entry.times.last_modification,
            there.and_then(|t| t.last_modification),
        );
        f(
            entry.times.location_changed,
            there.and_then(|t| t.location_changed),
        );
    }
    for (id, group) in &db.groups {
        let there = dest.groups.get(id).map(|g| &g.times);
        f(
            group.times.last_modification,
            there.and_then(|t| t.last_modification),
        );
        f(
            group.times.location_changed,
            there.and_then(|t| t.location_changed),
        );
    }
    for (uuid, time) in &db.deleted_objects {
        f(*time, dest.deleted_objects.get(uuid).copied().flatten());
    }
    for (id, icon) in &db.custom_icons {
        let there = dest.custom_icons.get(id).and_then(|i| i.last_modification_time);
        f(icon.last_modification_time, there);
    }
    let (meta, there) = (&db.meta, &dest.meta);
    for (time, there) in [
        (meta.database_name_changed, there.database_name_changed),
        (
            meta.database_description_changed,
            there.database_description_changed,
        ),
        (meta.default_username_changed, there.default_username_changed),
        (meta.recyclebin_changed, there.recyclebin_changed),
        (
            meta.entry_templates_group_changed,
            there.entry_templates_group_changed,
        ),
        (meta.settings_changed, there.settings_changed),
    ] {
        f(time, there);
    }
    for (key, item) in &meta.custom_data {
        let there = there.custom_data.get(key).and_then(|i| i.last_modification_time);
        f(item.last_modification_time, there);
    }
}

/// How many implausible times the source has that the destination does not hold just so (merging
/// a file with itself, or with an identical copy, reports none however far in the future its
/// times are), with a warning in the log if there are any.
fn count_implausible_times(dest: &Database, source: &Database, horizon: Horizon, log: &mut MergeLog) {
    let mut count = 0;
    visit_times(source, dest, &mut |time, there| {
        if horizon.is_implausible(time) && time != there {
            count += 1;
        }
    });
    if count > 0 {
        log.implausible_times = count;
        log.warnings.push(format!(
            "{count} time(s) of the source are more than {FUTURE_LIMIT_HOURS} hours in the future and were not trusted."
        ));
    }
}

// ---- helpers ---------------------------------------------------------------------------------

/// The last time anything happened to an object: its modification or its location change.
fn last_touch(times: &Times) -> Option<NaiveDateTime> {
    times.last_modification.max(times.location_changed)
}

/// Whether a record of deletion at `deleted` beats an object last touched at `touched`: it does
/// unless the object was touched after the deletion. A deletion with an unknown time loses to an
/// object with a known time (the deletion is probably older); an object with an unknown time
/// loses to a deletion with a known time, and when neither is known the object goes. **When
/// either time is implausible the object stays**: a deletion is never believed on the strength
/// of, or against, a time that is not believed.
fn deletion_wins(horizon: Horizon, deleted: Option<NaiveDateTime>, touched: Option<NaiveDateTime>) -> bool {
    if horizon.is_implausible(deleted) || horizon.is_implausible(touched) {
        return false;
    }
    match (deleted, touched) {
        (Some(deleted), Some(touched)) => deleted >= touched,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => true,
    }
}

/// Whether `records` say that `uuid` was deleted, at a time that wins over `touched`.
fn is_deleted_by(
    horizon: Horizon,
    records: &HashMap<Uuid, Option<NaiveDateTime>>,
    uuid: Uuid,
    touched: Option<NaiveDateTime>,
) -> bool {
    records
        .get(&uuid)
        .is_some_and(|deleted| deletion_wins(horizon, *deleted, touched))
}

/// The groups of a database, parents before their children, in the order of the tree.
fn groups_in_order(db: &Database) -> Vec<GroupId> {
    let mut order = Vec::with_capacity(db.groups.len());
    let mut stack = vec![db.root];
    while let Some(id) = stack.pop() {
        // a tree has no more groups than the database: this stops a malformed one from looping
        if order.len() >= db.groups.len() {
            break;
        }
        let Some(group) = db.groups.get(&id) else {
            continue;
        };
        order.push(id);
        stack.extend(group.groups.iter().rev().copied());
    }
    order
}

/// The entries of a database in the order of the tree.
fn entries_in_order(db: &Database) -> Vec<EntryId> {
    groups_in_order(db)
        .into_iter()
        .filter_map(|id| db.groups.get(&id))
        .flat_map(|group| group.entries.iter().copied())
        .collect()
}

/// Move a group to a new parent, at the end of it. No check: the caller knows that this makes no
/// cycle.
fn reparent_group(db: &mut Database, id: GroupId, new_parent: GroupId) {
    let Some(old_parent) = db.groups.get(&id).and_then(|group| group.parent) else {
        return;
    };
    if old_parent == new_parent {
        return;
    }
    if let Some(parent) = db.groups.get_mut(&old_parent) {
        parent.groups.shift_remove(&id);
    }
    if let Some(parent) = db.groups.get_mut(&new_parent) {
        parent.groups.insert(id);
    }
    if let Some(group) = db.groups.get_mut(&id) {
        group.parent = Some(new_parent);
        group.previous_parent_group = Some(old_parent);
    }
}

// ---- the tree --------------------------------------------------------------------------------

/// Merge the groups and entries of `source` into `dest`.
///
/// The order matters. Deletions of entries come first: removing an entry takes its attachments out
/// of the pool when nobody else uses them, and nothing may be imported before that. Then what is
/// new is added, the entries on both sides are merged, the groups on both sides are merged and
/// placed, and last the groups that are deleted and empty go.
fn merge_tree(
    dest: &mut Database,
    source: &Database,
    options: &MergeOptions,
    log: &mut MergeLog,
    touched: &mut Touched,
) {
    let source_groups = groups_in_order(source);
    let source_entries = entries_in_order(source);
    let horizon = touched.horizon();

    // entries that only the destination has, and the source deleted
    for id in entries_in_order(dest) {
        if source.entries.contains_key(&id) {
            continue;
        }
        let Some(&deleted) = source.deleted_objects.get(&id.uuid()) else {
            continue;
        };
        let Some(entry) = dest.entries.get(&id) else {
            continue;
        };
        if !deletion_wins(horizon, deleted, last_touch(&entry.times)) {
            // touched after it was deleted, or a time is not believed: it stays
            continue;
        }
        if let Some(entry) = dest.entry_mut(id) {
            entry.remove();
        }
        dest.deleted_objects.insert(id.uuid(), deleted);
        log.events.push(MergeEvent {
            target: MergeEventTarget::Entry(id),
            event_type: MergeEventType::Deleted,
        });
    }

    // what only the source has, and the destination did not delete (or changed since)
    let alive_entries: Vec<EntryId> = source_entries
        .iter()
        .copied()
        .filter(|id| !dest.entries.contains_key(id))
        .filter(|id| {
            source.entries.get(id).is_some_and(|entry| {
                !is_deleted_by(
                    horizon,
                    &dest.deleted_objects,
                    id.uuid(),
                    last_touch(&entry.times),
                )
            })
        })
        .collect();
    let mut add_groups: HashSet<GroupId> = source_groups
        .iter()
        .copied()
        .filter(|id| !dest.groups.contains_key(id))
        .filter(|id| {
            source.groups.get(id).is_some_and(|group| {
                !is_deleted_by(
                    horizon,
                    &dest.deleted_objects,
                    id.uuid(),
                    last_touch(&group.times),
                )
            })
        })
        .collect();
    // a group that something that stays is in comes back too, with the groups above it, however
    // it was deleted: nothing may be lost for want of a place to put it
    let mut needed_places: Vec<GroupId> = alive_entries
        .iter()
        .filter_map(|id| source.entries.get(id).map(|entry| entry.parent))
        .chain(add_groups.iter().copied().collect::<Vec<_>>())
        .collect();
    // ... and so does the group that an object both sides have was moved into on the source's
    // side, later than the destination placed it, when the destination deleted that group
    for id in &source_entries {
        if let (Some(theirs), Some(ours)) = (source.entries.get(id), dest.entries.get(id)) {
            if theirs.parent != ours.parent
                && !dest.groups.contains_key(&theirs.parent)
                && horizon.newer(theirs.times.location_changed, ours.times.location_changed)
            {
                needed_places.push(theirs.parent);
            }
        }
    }
    for id in &source_groups {
        if let (Some(theirs), Some(ours)) = (source.groups.get(id), dest.groups.get(id)) {
            if let Some(parent) = theirs.parent {
                if theirs.parent != ours.parent
                    && !dest.groups.contains_key(&parent)
                    && horizon.newer(theirs.times.location_changed, ours.times.location_changed)
                {
                    needed_places.push(parent);
                }
            }
        }
    }
    for start in needed_places {
        let mut current = Some(start);
        let mut steps = 0;
        while let Some(id) = current {
            steps += 1;
            if dest.groups.contains_key(&id) || steps > source.groups.len() + 1 {
                break;
            }
            add_groups.insert(id);
            current = source.groups.get(&id).and_then(|group| group.parent);
        }
    }

    // groups first (parents before their children, as the source has them), then the entries
    for id in &source_groups {
        if add_groups.contains(id) {
            if let Some(group) = source.groups.get(id) {
                add_group(dest, group, log);
            }
        }
    }
    let mut attachments = AttachmentImport::new(source);
    for id in alive_entries {
        let Some(entry) = source.entries.get(&id) else {
            continue;
        };
        let imported = attachments.import_entry(dest, entry);
        let Some(mut parent) = dest.group_mut(imported.parent) else {
            log.warnings.push(format!(
                "Cannot add entry {} because its parent group {} does not exist in the destination database.",
                id, imported.parent,
            ));
            log.unplaced.push(MergeEventTarget::Entry(id));
            continue;
        };
        if let Ok(mut added) = parent.add_entry_with_id(id) {
            *added = imported;
            touched.push(id);
            touched.created.insert(id);
            log.events.push(MergeEvent {
                target: MergeEventTarget::Entry(id),
                event_type: MergeEventType::Created,
            });
        }
    }

    // the entries on both sides
    for id in &source_entries {
        let Some(entry) = source.entries.get(id) else {
            continue;
        };
        // what this merge added is as the source has it
        if !dest.entries.contains_key(id) || touched.created.contains(id) {
            continue;
        }
        let imported = attachments.import_entry(dest, entry);
        merge_entry(dest, imported, options, log, touched);
    }

    // the groups on both sides
    merge_groups(dest, source, &source_groups, horizon, log);

    // The deletion of a group is decided on the tree that is left, the same way from both sides:
    // a group that one side deleted goes if it is empty now, the ones furthest down first, so
    // that a group whose subgroups went can go too. Two kinds: groups that only the destination
    // has and the source deleted, and groups that this merge brought back (as the place of
    // something) and the destination had deleted, when that something was put elsewhere in the
    // end (a move undone to break a cycle) and nothing else is in them.
    for id in groups_in_order(dest).into_iter().rev() {
        let (deleted, brought_back) = match (source.groups.contains_key(&id), add_groups.contains(&id)) {
            (false, _) => match source.deleted_objects.get(&id.uuid()) {
                Some(&deleted) => (deleted, false),
                None => continue,
            },
            (true, true) => match dest.deleted_objects.get(&id.uuid()) {
                Some(&deleted) => (deleted, true),
                None => continue,
            },
            (true, false) => continue,
        };
        let Some(group) = dest.groups.get(&id) else {
            continue;
        };
        if group.parent.is_none()
            || !group.entries.is_empty()
            || !group.groups.is_empty()
            || !deletion_wins(horizon, deleted, last_touch(&group.times))
        {
            continue;
        }
        if let Some(group) = dest.group_mut(id) {
            group.remove();
        }
        dest.deleted_objects.insert(id.uuid(), deleted);
        if brought_back {
            // it was never there for the caller: no event for it
            log.events.retain(|event| {
                !(matches!(event.target, MergeEventTarget::Group(group) if group == id)
                    && matches!(event.event_type, MergeEventType::Created))
            });
        } else {
            log.events.push(MergeEvent {
                target: MergeEventTarget::Group(id),
                event_type: MergeEventType::Deleted,
            });
        }
    }
}

/// Copy what a group is (not where it is) from `from` to `to`.
fn copy_group_settings(to: &mut Group, from: &Group) {
    to.name = from.name.clone();
    to.notes = from.notes.clone();
    to.tags = from.tags.clone();
    to.icon = from.icon.clone();
    to.fallback_icon_id = from.fallback_icon_id;
    to.custom_data = from.custom_data.clone();
    to.is_expanded = from.is_expanded;
    to.default_autotype_sequence = from.default_autotype_sequence.clone();
    to.enable_autotype = from.enable_autotype;
    to.enable_searching = from.enable_searching;
    to.last_top_visible_entry = from.last_top_visible_entry;
}

/// Add a copy of a group of the source under the parent it has there, which exists already.
fn add_group(dest: &mut Database, source: &Group, log: &mut MergeLog) {
    let Some(parent_id) = source.parent else {
        return;
    };
    let Some(mut parent) = dest.group_mut(parent_id) else {
        log.unplaced.push(MergeEventTarget::Group(source.id));
        return;
    };
    let Ok(mut group) = parent.add_group_with_id(source.id) else {
        log.unplaced.push(MergeEventTarget::Group(source.id));
        return;
    };
    group.times = source.times.clone();
    copy_group_settings(&mut group, source);
    log.events.push(MergeEvent {
        target: MergeEventTarget::Group(source.id),
        event_type: MergeEventType::Created,
    });
}

/// Merge the groups the two databases have in common: their settings, and where they are.
fn merge_groups(
    dest: &mut Database,
    source: &Database,
    source_groups: &[GroupId],
    horizon: Horizon,
    log: &mut MergeLog,
) {
    // where the groups go: a group has the parent that the side with the newer location change
    // says; the other side's parent is the second choice
    struct Place {
        id: GroupId,
        /// The parents to try, best first: the winning side's, the other side's, where it is now.
        choices: [GroupId; 3],
        /// Which choice is taken.
        taken: usize,
        /// When the group was last moved on the side that won.
        moved_at: Option<NaiveDateTime>,
    }

    let mut places: Vec<Place> = Vec::new();
    for &id in source_groups {
        let (Some(here), Some(there)) = (dest.groups.get(&id), source.groups.get(&id)) else {
            continue;
        };
        let (Some(here_parent), Some(there_parent)) = (here.parent, there.parent) else {
            continue; // the root
        };
        if here_parent == there_parent {
            continue;
        }
        let there_wins = horizon.newer(there.times.location_changed, here.times.location_changed);
        let there_exists = dest.groups.contains_key(&there_parent);
        if there_wins && !there_exists {
            log.warnings.push(format!(
                "Cannot move group {} to group {} because the group does not exist in the destination database.",
                id, there_parent,
            ));
            log.unplaced.push(MergeEventTarget::Group(id));
        }
        let choices = if there_wins && there_exists {
            [there_parent, here_parent, here_parent]
        } else if there_exists {
            [here_parent, there_parent, here_parent]
        } else {
            [here_parent, here_parent, here_parent]
        };
        places.push(Place {
            id,
            choices,
            taken: 0,
            moved_at: horizon
                .trust(here.times.location_changed)
                .max(horizon.trust(there.times.location_changed)),
        });
    }

    // no group may end up inside itself: of the moves that make a cycle, the oldest is undone
    // (which one it is does not depend on which side is the destination)
    let place_of: HashMap<GroupId, usize> = places
        .iter()
        .enumerate()
        .map(|(i, place)| (place.id, i))
        .collect();
    let parent_after = |dest: &Database, places: &[Place], id: GroupId| -> Option<GroupId> {
        match place_of.get(&id).and_then(|&i| places.get(i)) {
            Some(place) => place.choices.get(place.taken).copied(),
            None => dest.groups.get(&id).and_then(|group| group.parent),
        }
    };
    loop {
        let mut cycle: Option<Vec<GroupId>> = None;
        for place in &places {
            let mut path = vec![place.id];
            let mut current = parent_after(dest, &places, place.id);
            while let Some(id) = current {
                if id == place.id {
                    cycle = Some(path);
                    break;
                }
                if path.len() > dest.groups.len() {
                    break;
                }
                path.push(id);
                current = parent_after(dest, &places, id);
            }
            if cycle.is_some() {
                break;
            }
        }
        let Some(cycle) = cycle else {
            break;
        };
        let victim = places
            .iter_mut()
            .filter(|place| place.taken < 2 && cycle.contains(&place.id))
            .min_by_key(|place| (place.moved_at, place.id.uuid()));
        match victim {
            Some(place) => {
                place.taken += 1;
                log.warnings.push(format!(
                    "Group {} was not moved to its new place: that would have put a group inside itself.",
                    place.id
                ));
            }
            // cannot happen: the places where the groups are now have no cycle
            None => break,
        }
    }
    for place in &places {
        let Some(&parent) = place.choices.get(place.taken) else {
            continue;
        };
        let moved = dest
            .groups
            .get(&place.id)
            .is_some_and(|group| group.parent != Some(parent));
        if moved {
            reparent_group(dest, place.id, parent);
            log.events.push(MergeEvent {
                target: MergeEventTarget::Group(place.id),
                event_type: MergeEventType::LocationUpdated,
            });
        }
    }

    // what the groups are
    for &id in source_groups {
        let (Some(there), Some(here)) = (source.groups.get(&id), dest.groups.get_mut(&id)) else {
            continue;
        };
        here.times.location_changed = horizon.later(here.times.location_changed, there.times.location_changed);

        if there.times.last_modification.is_none() {
            log.warnings.push(format!(
                "Source group {} did not have a last modification timestamp",
                id
            ));
        }
        if here.times.last_modification.is_none() {
            log.warnings.push(format!(
                "Destination group {} did not have a last modification timestamp",
                id
            ));
        }
        // (an implausible time is as unknown: the epoch, older than every believed one)
        let here_modified = horizon.modified(here.times.last_modification);
        let there_modified = horizon.modified(there.times.last_modification);

        match here_modified.cmp(&there_modified) {
            Ordering::Greater => {}
            Ordering::Equal => {
                if have_groups_diverged(here, there) {
                    // Both sides changed the group within the same second (timestamps have no
                    // finer resolution), or one side changed it without updating the timestamp,
                    // or neither time is believed. There is no telling which change is newer:
                    // keep the destination's.
                    log.warnings.push(format!(
                        "Group {} was changed on both sides at the same time {}; kept the destination's version.",
                        id, here_modified,
                    ));
                }
            }
            Ordering::Less if !have_groups_diverged(here, there) && has_the_same_expiry(here, there) => {
                // newer by time and the same in everything else: nothing to copy and nothing
                // happened; only the time is raised (a merge of the same file changes nothing)
                here.times.last_modification = there.times.last_modification;
            }
            Ordering::Less => {
                copy_group_settings(here, there);
                here.times.last_modification = there.times.last_modification.or(here.times.last_modification);
                here.times.expiry = there.times.expiry;
                here.times.expires = there.times.expires;
                log.events.push(MergeEvent {
                    target: MergeEventTarget::Group(id),
                    event_type: MergeEventType::Updated,
                });
            }
        }
    }
}

// ---- attachments -----------------------------------------------------------------------------

/// Attachment IDs belong to one database, so an entry taken from the source database has to
/// be pointed at attachments in the destination before it goes there.
///
/// Each source attachment is brought over once per merge: to an attachment in the destination
/// that holds the same data (the one with the lowest ID, if several do), or else to a copy of it.
/// Data several source entries share stays shared. Nothing is removed from the destination's pool
/// while this is used, so that an ID that was handed out stays what it was; the merge removes the
/// items nothing refers to at the end.
struct AttachmentImport<'a> {
    source_db: &'a Database,
    imported: HashMap<AttachmentId, AttachmentId>,
}

impl<'a> AttachmentImport<'a> {
    fn new(source_db: &'a Database) -> Self {
        AttachmentImport {
            source_db,
            imported: HashMap::new(),
        }
    }

    fn import_id(&mut self, dest_db: &mut Database, source_id: AttachmentId) -> Option<AttachmentId> {
        if let Some(&dest_id) = self.imported.get(&source_id) {
            return Some(dest_id);
        }
        let source = self.source_db.attachments.get(&source_id)?;
        let existing = dest_db
            .attachments
            .values()
            .filter(|a| a.data == source.data)
            .map(|a| a.id)
            .min_by_key(|id| id.id());
        let dest_id = match existing {
            Some(id) => id,
            None => {
                let id = AttachmentId::next_free(dest_db);
                dest_db.attachments.insert(
                    id,
                    Attachment {
                        id,
                        entries: HashSet::new(),
                        data: source.data.clone(),
                    },
                );
                id
            }
        };
        self.imported.insert(source_id, dest_id);
        Some(dest_id)
    }

    /// A copy of a source entry, and of its history, pointing at attachments in the destination.
    fn import_entry(&mut self, dest_db: &mut Database, source: &Entry) -> Entry {
        let mut entry = source.clone();
        self.import_attachments(dest_db, &mut entry);
        if let Some(history) = entry.history.as_mut() {
            for version in &mut history.entries {
                self.import_attachments(dest_db, version);
            }
        }
        entry
    }

    fn import_attachments(&mut self, dest_db: &mut Database, entry: &mut Entry) {
        let names: Vec<(String, AttachmentId)> = entry.attachments.drain(..).collect();
        for (name, source_id) in names {
            // an attachment missing from the source database has no data to bring over
            if let Some(dest_id) = self.import_id(dest_db, source_id) {
                entry.attachments.insert(name, dest_id);
            }
        }
    }
}

// ---- entries ---------------------------------------------------------------------------------

/// Copy what an entry holds (not where it is, and not its history) from `from` to `to`.
fn copy_entry_content(to: &mut Entry, from: &Entry) {
    to.times.last_modification = from.times.last_modification;
    to.times.expiry = from.times.expiry;
    to.times.expires = from.times.expires;
    to.fields = from.fields.clone();
    to.autotype = from.autotype.clone();
    to.tags = from.tags.clone();
    to.custom_data = from.custom_data.clone();
    to.icon = from.icon.clone();
    to.fallback_icon_id = from.fallback_icon_id;
    to.foreground_color = from.foreground_color.clone();
    to.background_color = from.background_color.clone();
    to.override_url = from.override_url.clone();
    to.quality_check = from.quality_check;
    to.attachments = from.attachments.clone();
}

/// Merge the source's version of an entry (already pointing at attachments of the destination)
/// into the destination's entry.
fn merge_entry(
    dest: &mut Database,
    source: Entry,
    options: &MergeOptions,
    log: &mut MergeLog,
    touched: &mut Touched,
) {
    let id = source.id;
    let Some(here) = dest.entries.get(&id) else {
        return;
    };

    // the destination's version as it is before anything is merged: its location change time is
    // part of what makes it the same version as one in a history, and the merge raises it below
    let before = {
        let mut before = here.clone();
        before.history = None;
        before
    };

    // where it is: the newer move decides
    let here_parent = here.parent;
    let here_moved = here.times.location_changed;
    let horizon = touched.horizon();
    if here_parent != source.parent && horizon.newer(source.times.location_changed, here_moved) {
        let moved = dest
            .entry_mut(id)
            .is_some_and(|mut entry| entry.move_to(source.parent).is_ok());
        if moved {
            log.events.push(MergeEvent {
                target: MergeEventTarget::Entry(id),
                event_type: MergeEventType::LocationUpdated,
            });
        } else {
            log.warnings.push(format!(
                "Cannot move entry {} to group {} because the group does not exist in the destination database.",
                id, source.parent,
            ));
            log.unplaced.push(MergeEventTarget::Entry(id));
        }
    }
    if let Some(entry) = dest.entries.get_mut(&id) {
        entry.times.location_changed =
            horizon.later(entry.times.location_changed, source.times.location_changed);
    }

    // what it is (not for an entry the caller has no use for the source's contents of)
    if options.ignore_entry_contents.contains(&id) {
        return;
    }
    let Some(here) = dest.entries.get(&id) else {
        return;
    };
    if here.times.last_modification.is_none() {
        log.warnings.push(format!(
            "Destination entry {} did not have a last modification timestamp",
            id
        ));
    }
    if source.times.last_modification.is_none() {
        log.warnings.push(format!(
            "Source entry {} did not have a last modification timestamp",
            id
        ));
    }
    // (an implausible time is as unknown: the epoch, older than every believed one)
    let here_modified = horizon.modified(here.times.last_modification);
    let there_modified = horizon.modified(source.times.last_modification);
    let here_history = here.history.clone().unwrap_or_default();
    let there_history = source.history.clone().unwrap_or_default();
    let differ = touched.digests.states_differ(dest, &before, &source);
    // The times decide who wins, always. What the caller knows of the version both started from
    // only decides how the loser is treated: if the loser's side has not changed the entry since,
    // and the winner is strictly newer, the loser is just the version that the winner was
    // edited from (or one that was edited since), and no conflict.
    let source_wins = there_modified > here_modified;
    let loser_unchanged = if source_wins {
        options.unchanged_in_destination.contains(&id)
    } else {
        options.unchanged_in_source.contains(&id)
    };
    let plain_update = differ && loser_unchanged && there_modified != here_modified;

    if there_modified == here_modified && differ {
        // Both sides changed the entry within the same second (timestamps have no finer
        // resolution), or one side changed it without updating the timestamp. There is no
        // telling which change is newer: keep the destination's, and file the source's in the
        // history below so it is not lost.
        log.warnings.push(format!(
            "Entry {} was changed on both sides at the same time {}; kept the destination's version.",
            id, here_modified,
        ));
    }

    // the version that loses, and what the winner's history has of it
    let (loser, winner_history): (Entry, &History) = if source_wins {
        (before, &there_history)
    } else {
        let mut loser = source.clone();
        loser.history = None;
        (loser, &here_history)
    };
    // a loser whose contents the winner's history holds (the very version, or one that only
    // differs in its times: a move, or a change that was undone) is no conflict: that side just
    // lacks later edits, and nothing is lost, so there is nothing to file
    let loser_digest = touched.digests.version(dest, &loser);
    let loser_content = touched.digests.content(dest, &loser);
    let held_as = winner_history.entries.iter().find_map(|version| {
        let content = touched.digests.content(dest, version);
        let digest = version_digest_with(content, version);
        (digest == loser_digest
            || (content == loser_content
                && version.times.expiry == loser.times.expiry
                && version.times.expires == loser.times.expires))
            .then_some(digest)
    });
    let in_history = held_as.is_some();
    let loser_differs = differ && !in_history;
    // The loser is protected from the limits of this merge, a conflict or not (the ordinary reload
    // of a file that another program edited is no conflict, but its loser may be a version that
    // the winner never saw). When the winner's history holds the loser as some version, that
    // version is protected (it may be the only place the loser's contents are, and the union of
    // the histories may push it out). Not with a history limit of 0 versions for the ordinary
    // reload (there is no room for any version and it leaves nothing over the limit).
    let limit_zero = dest.meta.history_max_items == Some(0);
    if differ && !(plain_update && limit_zero) {
        if source_wins && loser_differs {
            log.filed_destination_versions.push((id, loser_digest));
        }
        // the limits of the history do not take away the version that lost, nor the one of the
        // winner's history that stands for it
        let protected = touched.protected.entry(id).or_default();
        protected.push(loser_digest);
        protected.extend(held_as);
    }
    let represented = !differ || in_history || plain_update;

    // the history: both united, with the loser filed
    let mut history = if source_wins || !history_covers(&touched.digests, dest, &here_history, &there_history) {
        merge_history(&touched.digests, dest, &here_history, &there_history, log)
    } else {
        here_history.clone()
    };
    if loser_differs {
        insert_into_history(&touched.digests, dest, &mut history, &loser, log);
    }
    let history_changed = history != here_history;

    if source_wins {
        if let Some(entry) = dest.entries.get_mut(&id) {
            copy_entry_content(entry, &source);
        }
        log.events.push(MergeEvent {
            target: MergeEventTarget::Entry(id),
            event_type: if represented {
                MergeEventType::Updated
            } else {
                MergeEventType::Conflict {
                    kept_destination: false,
                }
            },
        });
    } else if !represented {
        log.events.push(MergeEvent {
            target: MergeEventTarget::Entry(id),
            event_type: MergeEventType::Conflict {
                kept_destination: true,
            },
        });
    } else if history_changed {
        // an event only if the history is still different once the limits are applied
        touched.history_only.push((id, here_history.clone()));
    }
    if history_changed {
        if let Some(entry) = dest.entries.get_mut(&id) {
            entry.history = Some(history);
        }
        touched.push(id);
    } else if history_over_limits(dest, &here_history) {
        // The history was over the limits before and nothing was added to it (an earlier merge
        // kept a version over the limit, or the limits were lowered): the limits apply now, to
        // every version alike, so that the result does not depend on which side is the
        // destination. The version that a conflict of this merge filed is protected, and is not
        // in a history that was not changed.
        touched.push(id);
        if !source_wins && represented {
            touched.history_only.push((id, here_history.clone()));
        }
    }
}

/// Whether a history is longer or larger than the limits of the database allow.
fn history_over_limits(db: &Database, history: &History) -> bool {
    if let Some(max) = db.meta.history_max_items.filter(|n| *n >= 0) {
        if history.entries.len() > max as usize {
            return true;
        }
    }
    if let Some(max) = db.meta.history_max_size.filter(|n| *n >= 0) {
        let size = history.entries.iter().fold(0usize, |sum, version| {
            sum.saturating_add(db.history_version_size(version))
        });
        if size > max as usize {
            return true;
        }
    }
    false
}

/// Whether every version of `other` is in `history` already (identical, see
/// [Digests::version]).
fn history_covers(digests: &Digests, db: &Database, history: &History, other: &History) -> bool {
    let have: HashSet<[u8; 32]> = history
        .entries
        .iter()
        .map(|version| digests.version(db, version))
        .collect();
    other
        .entries
        .iter()
        .all(|version| have.contains(&digests.version(db, version)))
}

/// Insert `entry` into `history` in modification-time order unless the history already has this
/// very version (see [Digests::version]). Returns `true` if the entry was added.
fn insert_into_history(
    digests: &Digests,
    db: &Database,
    history: &mut History,
    entry: &Entry,
    log: &mut MergeLog,
) -> bool {
    let wanted = digests.version(db, entry);
    let already_present = history
        .entries
        .iter()
        .any(|existing| digests.version(db, existing) == wanted);
    if already_present {
        return false;
    }

    let mut snapshot = entry.clone();
    snapshot.history = None;

    let len_before = history.entries.len();
    *history = merge_history(
        digests,
        db,
        history,
        &History {
            entries: vec![snapshot],
        },
        log,
    );
    history.entries.len() > len_before
}

/// Merge two histories together, returning the merged history: oldest first, ordered by last
/// modification time, with each version once.
///
/// Neither history has to be in order to begin with. A version without a modification time is
/// taken as the oldest possible (it gets the epoch as its time, with a warning). Two versions are the same, and the
/// second one is dropped, only when they are identical in everything a file stores for a version
/// except the last access time and the usage count (see [Digests::version]): the same
/// modification time and contents, and also the same creation, expiry and location change
/// times and expiry flag. That holds for two versions of one history as well as for versions of
/// the two histories: a version is never dropped for being like another that differs in one of
/// those.
///
/// Versions that have the same modification time but are not identical are all kept. Where only
/// one of the histories has such versions they keep their order; where both have versions the
/// other lacks, they are put in an order that depends on the versions only, so that merging in
/// either direction gives the same history.
///
/// The work is linear in the number of versions: they are compared by their digests.
fn merge_history(
    digests: &Digests,
    db: &Database,
    dest: &History,
    source: &History,
    log: &mut MergeLog,
) -> History {
    // the versions by time, each with the ones from the destination and the ones from the source
    type Bucket = (Vec<([u8; 32], Entry)>, Vec<([u8; 32], Entry)>);
    let mut buckets: BTreeMap<Option<NaiveDateTime>, Bucket> = BTreeMap::new();

    for (entries, from_source, which) in [
        (&dest.entries, false, "Destination"),
        (&source.entries, true, "Source"),
    ] {
        for version in entries {
            let mut version = version.clone();
            if version.times.last_modification.is_none() {
                log.warnings.push(format!(
                    "{} history entry {} did not have a last modification timestamp",
                    which,
                    version.id()
                ));
                version.times.last_modification = Some(Times::epoch());
            }
            let digest = digests.version(db, &version);
            let bucket = buckets.entry(version.times.last_modification).or_default();
            if from_source {
                bucket.1.push((digest, version));
            } else {
                bucket.0.push((digest, version));
            }
        }
    }

    let mut entries: Vec<Entry> = Vec::new();
    for (time, (from_dest, from_source)) in buckets {
        let in_dest: HashSet<[u8; 32]> = from_dest.iter().map(|(digest, _)| *digest).collect();
        let in_source: HashSet<[u8; 32]> = from_source.iter().map(|(digest, _)| *digest).collect();
        let only_dest = from_dest.iter().any(|(digest, _)| !in_source.contains(digest));
        let only_source = from_source.iter().any(|(digest, _)| !in_dest.contains(digest));

        let mut all: Vec<([u8; 32], Entry)> = from_dest;
        all.extend(
            from_source
                .into_iter()
                .filter(|(digest, _)| !in_dest.contains(digest)),
        );
        let diverged = only_dest && only_source;
        if diverged {
            // both sides have versions of this time that the other lacks: an order that does not
            // depend on which side is the destination
            all.sort_by_cached_key(|(digest, version)| (canonical_key(digests, db, version), *digest));
        }

        let mut seen: HashSet<[u8; 32]> = HashSet::with_capacity(all.len());
        let mut contents: HashSet<[u8; 32]> = HashSet::new();
        let mut first_id = None;
        for (digest, version) in all {
            if !seen.insert(digest) {
                continue;
            }
            if diverged {
                contents.insert(digests.content(db, &version));
                first_id.get_or_insert(version.id());
            }
            entries.push(version);
        }
        if let (true, Some(id)) = (contents.len() > 1, first_id) {
            log.warnings.push(format!(
                "History entries for {} have the same modification timestamp {} but have diverged.",
                id,
                time.map_or_else(|| "(none)".to_string(), |t| t.to_string()),
            ));
        }
    }

    History { entries }
}

/// A byte string that is the same for two versions with the same content, and differs when they
/// differ in content or in the times a file stores, for putting versions in an order that does
/// not depend on which database they came from.
fn canonical_key(digests: &Digests, db: &Database, entry: &Entry) -> Vec<u8> {
    let mut out = Vec::new();
    let mut put = |bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(bytes);
    };
    for (name, value) in &entry.fields {
        put(name.as_bytes());
        put(&[u8::from(value.is_protected())]);
        put(value.get().as_bytes());
    }
    put(b"tags");
    for tag in &entry.tags {
        put(tag.as_bytes());
    }
    put(b"attachments");
    for (name, id) in &entry.attachments {
        put(name.as_bytes());
        match digests.attachment(db, id) {
            Some(digest) => put(&digest),
            None => put(b"missing"),
        }
    }
    put(b"custom data");
    let mut keys: Vec<&String> = entry.custom_data.keys().collect();
    keys.sort();
    for key in keys {
        put(key.as_bytes());
        put(format!("{:?}", entry.custom_data.get(key)).as_bytes());
    }
    put(format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        entry.autotype,
        entry.icon,
        entry.fallback_icon_id,
        entry.foreground_color,
        entry.background_color,
        entry.override_url,
        entry.quality_check,
        entry.times.creation,
        entry.times.expiry,
        entry.times.expires,
        entry.times.location_changed,
    )
    .as_bytes());
    out
}

/// A copy of a custom icon without its back-references: those are positions in the entries and
/// groups of the database it comes from, and `Database::merge` rebuilds them for the destination.
fn icon_without_refs(icon: &CustomIcon) -> CustomIcon {
    let mut icon = icon.clone();
    icon.entries.clear();
    icon.groups.clear();
    icon
}

/// Whether an entry (or one of its versions) or a group of the database has the custom icon.
fn icon_is_used(db: &Database, id: CustomIconId) -> bool {
    let wanted = Some(Icon::Custom(id));
    db.groups.values().any(|group| group.icon == wanted)
        || db.entries.values().any(|entry| {
            entry.icon == wanted
                || entry
                    .history
                    .as_ref()
                    .is_some_and(|history| history.entries.iter().any(|version| version.icon == wanted))
        })
}

/// Merge custom icons: add the ones the destination does not have, remove the ones the source
/// deleted and update the older ones
fn merge_icons(
    dest_db: &mut Database,
    source_db: &Database,
    horizon: Horizon,
    log: &mut MergeLog,
) -> Result<(), MergeError> {
    let dest_icons = dest_db.custom_icons.keys().cloned().collect::<HashSet<_>>();
    let source_icons = source_db.custom_icons.keys().cloned().collect::<HashSet<_>>();

    // Handle icons that exist only in source and might need to be added.
    for &id in source_icons.difference(&dest_icons) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let source_icon = source_db.custom_icons.get(&id).unwrap();

        // an icon that something still uses is never left out: nothing may point at a missing icon
        let used = icon_is_used(source_db, id);
        if let Some(deletion_time) = dest_db.deleted_objects.get(&id.uuid()).filter(|_| !used) {
            let source_last_modification = source_icon.last_modification_time;

            if let (Some(deletion_time), Some(source_last_modification)) =
                (deletion_time, source_last_modification)
            {
                // if the icon was deleted after its last modification time in source,
                // do not re-add it
                // (an implausible time of either: the icon is not left out)
                if !horizon.is_implausible(Some(*deletion_time))
                    && !horizon.is_implausible(Some(source_last_modification))
                    && *deletion_time >= source_last_modification
                {
                    continue;
                }
            } else if deletion_time.is_some() && source_last_modification.is_none() {
                // blank last modification time in source - do not re-add the icon
                continue;
            } else if deletion_time.is_none() && source_last_modification.is_some() {
                // blank deletion time is probably older than concrete update time - re-add the icon
            } else {
                // both times are blank - do not re-add the icon
                continue;
            }
        }

        dest_db.custom_icons.insert(id, icon_without_refs(source_icon));

        log.events.push(MergeEvent {
            target: MergeEventTarget::Icon(id),
            event_type: MergeEventType::Created,
        });
    }

    // Handle icons that exist only in destination. These icons might need to be deleted.
    for &id in dest_icons.difference(&source_icons) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist
        let dest_icon = dest_db.custom_icons.get(&id).unwrap();

        if let Some(deletion_time) = source_db
            .deleted_objects
            .get(&id.uuid())
            .filter(|_| !icon_is_used(dest_db, id))
        {
            let dest_last_modification = dest_icon.last_modification_time;

            if let (Some(deletion_time), Some(dest_last_modification)) = (deletion_time, dest_last_modification)
            {
                // if the icon was deleted and then later modified in dest, do not delete it
                if horizon.is_implausible(Some(*deletion_time))
                    || horizon.is_implausible(Some(dest_last_modification))
                    || *deletion_time < dest_last_modification
                {
                    continue;
                }
            }

            dest_db.custom_icons.remove(&id);
            dest_db.deleted_objects.insert(id.uuid(), *deletion_time);

            log.events.push(MergeEvent {
                target: MergeEventTarget::Icon(id),
                event_type: MergeEventType::Deleted,
            });
        }
    }

    for &id in dest_icons.intersection(&source_icons) {
        #[allow(clippy::unwrap_used)] // id is guaranteed to exist in both dest and source
        let dest_icon = dest_db.custom_icons.get(&id).unwrap();

        #[allow(clippy::unwrap_used)] // id is guaranteed to exist in both dest and source
        let source_icon = source_db.custom_icons.get(&id).unwrap();

        if dest_icon.last_modification_time.is_none() {
            log.warnings.push(format!(
                "Destination custom icon {} did not have a last modification timestamp",
                id
            ));
        }
        if source_icon.last_modification_time.is_none() {
            log.warnings.push(format!(
                "Source custom icon {} did not have a last modification timestamp",
                id
            ));
        }
        // (an implausible time is as unknown: the epoch)
        let dest_last_modification = horizon.modified(dest_icon.last_modification_time);
        let source_last_modification = horizon.modified(source_icon.last_modification_time);

        if dest_last_modification == source_last_modification {
            if icon_without_refs(dest_icon) != icon_without_refs(source_icon) {
                log.warnings.push(format!(
                    "Custom icons with UUID {} have the same modification time but have diverged.",
                    id,
                ));
            }
            continue;
        }

        if dest_last_modification > source_last_modification {
            // The destination icon is more recent than the source icon. Nothing to do.
            continue;
        }

        // The source icon is more recent than the destination icon. Update dest with source.
        dest_db.custom_icons.insert(id, icon_without_refs(source_icon));

        log.events.push(MergeEvent {
            target: MergeEventTarget::Icon(id),
            event_type: MergeEventType::Updated,
        });
    }

    Ok(())
}

/// Merge the database metadata from `source` into `dest`.
///
/// Every value that has its own change timestamp is taken from `source` when that timestamp is
/// newer. The color only has the settings timestamp. Custom data items are merged one by one, by
/// their own modification times where available. Custom icons are handled by `merge_icons`.
fn merge_meta(
    dest_db: &mut Database,
    source_db: &Database,
    horizon: Horizon,
    options: &MergeOptions,
    log: &mut MergeLog,
) {
    let source = &source_db.meta;
    let mut updated = Vec::new();

    let dest = &mut dest_db.meta;
    // The settings that have no time of their own go with the time of the settings: the source's
    // are taken when that is newer (an unknown time is older than any known one), and, when the
    // times are equal (two unknown ones are), if the options say so (a destination without
    // changes of its own). Where the destination's time is newer or only the source's is
    // unknown, its settings stay.
    let take_settings = horizon.newer(source.settings_changed, dest.settings_changed)
        || (!horizon.newer(dest.settings_changed, source.settings_changed)
            && options.prefer_source_settings_on_tie);

    if take_settings {
        if dest.color != source.color {
            dest.color = source.color.clone();
            updated.push(MetaField::Color);
        }
        let changed = dest.maintenance_history_days != source.maintenance_history_days
            || dest.master_key_change_rec != source.master_key_change_rec
            || dest.master_key_change_force != source.master_key_change_force
            || dest.memory_protection != source.memory_protection
            || dest.history_max_items != source.history_max_items
            || dest.history_max_size != source.history_max_size;
        if changed {
            dest.maintenance_history_days = source.maintenance_history_days;
            dest.master_key_change_rec = source.master_key_change_rec;
            dest.master_key_change_force = source.master_key_change_force;
            dest.memory_protection = source.memory_protection.clone();
            dest.history_max_items = source.history_max_items;
            dest.history_max_size = source.history_max_size;
            updated.push(MetaField::Settings);
        }
        dest.settings_changed = horizon.later(dest.settings_changed, source.settings_changed);
    }

    if horizon.newer(source.database_name_changed, dest.database_name_changed) {
        if dest.database_name != source.database_name {
            dest.database_name = source.database_name.clone();
            updated.push(MetaField::DatabaseName);
        }
        dest.database_name_changed = source.database_name_changed;
    }

    if horizon.newer(
        source.database_description_changed,
        dest.database_description_changed,
    ) {
        if dest.database_description != source.database_description {
            dest.database_description = source.database_description.clone();
            updated.push(MetaField::DatabaseDescription);
        }
        dest.database_description_changed = source.database_description_changed;
    }

    if horizon.newer(source.default_username_changed, dest.default_username_changed) {
        if dest.default_username != source.default_username {
            dest.default_username = source.default_username.clone();
            updated.push(MetaField::DefaultUsername);
        }
        dest.default_username_changed = source.default_username_changed;
    }

    // Only point at a group that exists after the merge, preferring the newer side's choice.
    let dest_groups = &dest_db.groups;
    let exists =
        |uuid: Option<Uuid>| uuid.is_some_and(|uuid| dest_groups.contains_key(&GroupId::from_uuid(uuid)));
    let pick_group = |preferred: Option<Uuid>, alternative: Option<Uuid>| {
        if !exists(preferred) && exists(alternative) {
            alternative
        } else {
            preferred
        }
    };

    // The recycle bin: the newer side's setting, and its group if that is still there. When it
    // is not (the newer side has none, or deleted it), the other side's group stays the bin, so
    // that what was put into it is still in the bin and the two directions of a merge agree. When
    // both have a group and the times are equal, the smaller ID is the bin, whichever way it goes.
    let source_newer = horizon.newer(source.recyclebin_changed, dest.recyclebin_changed);
    let (newer_uuid, older_uuid) = if source_newer {
        (source.recyclebin_uuid, dest.recyclebin_uuid)
    } else {
        (dest.recyclebin_uuid, source.recyclebin_uuid)
    };
    let mut recyclebin_uuid = pick_group(newer_uuid, older_uuid);
    if horizon.trust(source.recyclebin_changed) == horizon.trust(dest.recyclebin_changed)
        && exists(dest.recyclebin_uuid)
        && exists(source.recyclebin_uuid)
    {
        recyclebin_uuid = dest.recyclebin_uuid.min(source.recyclebin_uuid);
    }
    let recyclebin_enabled = if source_newer {
        source.recyclebin_enabled
    } else {
        dest.recyclebin_enabled
    };
    if dest.recyclebin_uuid != recyclebin_uuid || dest.recyclebin_enabled != recyclebin_enabled {
        dest.recyclebin_uuid = recyclebin_uuid;
        dest.recyclebin_enabled = recyclebin_enabled;
        updated.push(MetaField::RecycleBin);
    }
    dest.recyclebin_changed = horizon.later(dest.recyclebin_changed, source.recyclebin_changed);

    // the same for the group of entry templates: the newer side's, if it is still there
    let source_templates_newer = horizon.newer(
        source.entry_templates_group_changed,
        dest.entry_templates_group_changed,
    );
    let (newer_templates, older_templates) = if source_templates_newer {
        (source.entry_templates_group, dest.entry_templates_group)
    } else {
        (dest.entry_templates_group, source.entry_templates_group)
    };
    let mut entry_templates_group = pick_group(newer_templates, older_templates);
    if horizon.trust(source.entry_templates_group_changed) == horizon.trust(dest.entry_templates_group_changed)
        && exists(dest.entry_templates_group)
        && exists(source.entry_templates_group)
    {
        entry_templates_group = dest.entry_templates_group.min(source.entry_templates_group);
    }
    if dest.entry_templates_group != entry_templates_group {
        dest.entry_templates_group = entry_templates_group;
        updated.push(MetaField::EntryTemplatesGroup);
    }
    dest.entry_templates_group_changed = horizon.later(
        dest.entry_templates_group_changed,
        source.entry_templates_group_changed,
    );

    let mut keys: Vec<&String> = source.custom_data.keys().collect();
    keys.sort();
    for key in keys {
        #[allow(clippy::unwrap_used)] // key was taken from source.custom_data
        let source_item = source.custom_data.get(key).unwrap();

        let take_source = match dest.custom_data.get(key) {
            None => true,
            Some(dest_item) if dest_item == source_item => false,
            Some(dest_item) => {
                let (dest_raw, source_raw) = (
                    dest_item.last_modification_time,
                    source_item.last_modification_time,
                );
                match (horizon.trust(dest_raw), horizon.trust(source_raw)) {
                    (Some(dest_time), Some(source_time)) => source_time > dest_time,
                    // a destination item with a timestamp was written by a newer program - keep it
                    (Some(_), None) => false,
                    (None, Some(_)) => true,
                    // two unknown times are a tie; two that are not believed are not
                    (None, None) => dest_raw.is_none() && source_raw.is_none() && take_settings,
                }
            }
        };

        if take_source {
            dest.custom_data.insert(key.clone(), source_item.clone());
            updated.push(MetaField::CustomData(key.clone()));
        }
    }

    log.events.extend(updated.into_iter().map(|field| MergeEvent {
        target: MergeEventTarget::Meta(field),
        event_type: MergeEventType::Updated,
    }));
}

/// Merge the records of deleted objects from `source` into `dest`.
///
/// This runs after everything else was merged. Records are kept for objects that are not in the
/// merged database, so that a later merge with a third copy still knows about the deletion. For an
/// object deleted on both sides, the earlier deletion time is kept, like KeePassXC does. Records for
/// objects that are still in the merged database, because they were changed after being deleted,
/// are dropped.
fn merge_deleted_objects(dest_db: &mut Database, source_db: &Database, log: &mut MergeLog) {
    let present: HashSet<Uuid> = dest_db
        .entries
        .keys()
        .map(|id| id.uuid())
        .chain(dest_db.groups.keys().map(|id| id.uuid()))
        .chain(dest_db.custom_icons.keys().map(|id| id.uuid()))
        .collect();

    let mut dropped: Vec<Uuid> = dest_db
        .deleted_objects
        .keys()
        .filter(|uuid| present.contains(uuid))
        .copied()
        .collect();
    dropped.sort();
    for uuid in dropped {
        dest_db.deleted_objects.remove(&uuid);
        log.events.push(MergeEvent {
            target: MergeEventTarget::DeletedObject(uuid),
            event_type: MergeEventType::Deleted,
        });
    }

    let mut uuids: Vec<&Uuid> = source_db.deleted_objects.keys().collect();
    uuids.sort();
    for uuid in uuids {
        if present.contains(uuid) {
            continue;
        }

        #[allow(clippy::unwrap_used)] // uuid was taken from source_db.deleted_objects
        let source_time = *source_db.deleted_objects.get(uuid).unwrap();

        let event_type = match dest_db.deleted_objects.get(uuid) {
            None => MergeEventType::Created,
            Some(dest_time) if is_earlier(source_time, *dest_time) => MergeEventType::Updated,
            Some(_) => continue,
        };

        dest_db.deleted_objects.insert(*uuid, source_time);
        log.events.push(MergeEvent {
            target: MergeEventTarget::DeletedObject(*uuid),
            event_type,
        });
    }
}

/// Whether deletion time `a` is known and earlier than `b`, or `b` is unknown.
fn is_earlier(a: Option<NaiveDateTime>, b: Option<NaiveDateTime>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a < b,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

fn has_the_same_expiry(a: &Group, b: &Group) -> bool {
    a.times.expiry == b.times.expiry && a.times.expires == b.times.expires
}

fn have_groups_diverged(a: &Group, b: &Group) -> bool {
    let new_times = Times::default();

    let mut a = a.clone();
    a.times = new_times.clone();
    a.entries.clear();
    a.groups.clear();
    a.parent = None;

    let mut b = b.clone();
    b.times = new_times.clone();
    b.entries.clear();
    b.groups.clear();
    b.parent = None;

    !a.eq(&b)
}

/// What a digest is made of: every piece is put in with its length, so that two different
/// sequences of pieces never give the same bytes. A list is put in with the number of its
/// elements first, and every section of a digest starts with a byte of its own, so that no two
/// different entries give the same input.
struct DigestInput(sha2::Sha256);

impl DigestInput {
    fn new() -> Self {
        use sha2::Digest;
        Self(sha2::Sha256::new())
    }

    fn put(&mut self, bytes: &[u8]) {
        use sha2::Digest;
        self.0.update((bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
    }

    /// The start of a section, and how many elements it has.
    fn section(&mut self, tag: u8, count: usize) {
        use sha2::Digest;
        self.0.update([tag]);
        self.0.update((count as u64).to_le_bytes());
    }

    fn put_time(&mut self, time: Option<NaiveDateTime>) {
        match time {
            Some(time) => {
                self.put(&[1]);
                self.put(&time.and_utc().timestamp().to_le_bytes());
                self.put(&time.and_utc().timestamp_subsec_nanos().to_le_bytes());
            }
            None => self.put(&[0]),
        }
    }

    fn finish(self) -> [u8; 32] {
        use sha2::Digest;
        self.0.finalize().into()
    }
}

/// The digests of what is attached, made once for as long as this lives: the data of an
/// attachment is hashed one time however many versions of however many entries share it. It
/// belongs to one database whose pool does not change data under an ID (a merge adds items, and
/// takes away only at its very end).
#[derive(Default)]
struct Digests {
    attachments: std::cell::RefCell<HashMap<AttachmentId, [u8; 32]>>,
}

impl Digests {
    /// The digest of an attachment's protection flag and data, `None` if the pool has no such item.
    fn attachment(&self, db: &Database, id: &AttachmentId) -> Option<[u8; 32]> {
        if let Some(digest) = self.attachments.borrow().get(id) {
            return Some(*digest);
        }
        let attachment = db.attachments.get(id)?;
        let mut input = DigestInput::new();
        input.put(&[u8::from(attachment.data.is_protected())]);
        input.put(attachment.data.get());
        let digest = input.finish();
        self.attachments.borrow_mut().insert(*id, digest);
        Some(digest)
    }

    /// A digest of everything an entry holds that is not a time, not where it is and not its
    /// history: two entries have the same digest exactly when [Digests::differ] says they do not
    /// differ. Attachments count by name and by what they hold (and whether it is protected), not
    /// by their IDs. The fields are written out one by one, so that a field added to `Entry` is a
    /// compile error here until it is decided whether it is part of an entry's contents.
    fn content(&self, db: &Database, entry: &Entry) -> [u8; 32] {
        let Entry {
            id: _,
            parent: _,
            fields,
            autotype,
            tags,
            times: _,
            custom_data,
            icon,
            fallback_icon_id,
            foreground_color,
            background_color,
            override_url,
            quality_check,
            attachments,
            previous_parent_group: _,
            history: _,
        } = entry;
        let mut input = DigestInput::new();

        // the order of the fields does not matter to the equality of the maps, so not here either
        let mut names: Vec<&String> = fields.keys().collect();
        names.sort();
        input.section(b'F', names.len());
        for name in names {
            input.put(name.as_bytes());
            match fields.get(name) {
                Some(value) => {
                    input.put(&[u8::from(value.is_protected())]);
                    input.put(value.get().as_bytes());
                }
                None => input.put(&[]),
            }
        }
        input.section(b'T', tags.len());
        for tag in tags {
            input.put(tag.as_bytes());
        }
        input.section(b'A', attachments.len());
        for (name, id) in attachments {
            input.put(name.as_bytes());
            match self.attachment(db, id) {
                Some(digest) => {
                    input.put(&[1]);
                    input.put(&digest);
                }
                None => {
                    input.put(&[0]);
                    input.put(id.to_string().as_bytes());
                }
            }
        }
        let mut keys: Vec<&String> = custom_data.keys().collect();
        keys.sort();
        input.section(b'C', keys.len());
        for key in keys {
            input.put(key.as_bytes());
            input.put(format!("{:?}", custom_data.get(key)).as_bytes());
        }

        // What other programs write for what a file leaves out (KeePassXC saves every entry with
        // the first icon and an enabled Auto-Type block): the same entry, not a change.
        let icon = icon.clone().unwrap_or(Icon::BuiltIn(0));
        let mut autotype = autotype.clone().unwrap_or(AutoType {
            enabled: true,
            ..AutoType::default()
        });
        if autotype.default_sequence.as_deref() == Some("") {
            autotype.default_sequence = None;
        }
        input.section(b'M', 7);
        input.put(format!("{autotype:?}").as_bytes());
        input.put(format!("{icon:?}").as_bytes());
        input.put(format!("{fallback_icon_id:?}").as_bytes());
        input.put(format!("{foreground_color:?}").as_bytes());
        input.put(format!("{background_color:?}").as_bytes());
        input.put(format!("{override_url:?}").as_bytes());
        input.put(format!("{quality_check:?}").as_bytes());
        input.finish()
    }

    /// A digest of a history version: its contents (see [Digests::content]) and the times a file
    /// stores for a version, which are the last modification time, the creation time, the expiry
    /// time and flag, and the time of the last location change (not the last access time and the
    /// usage count, which change when an entry is only looked at). Two versions are the same
    /// version when their digests are equal.
    fn version(&self, db: &Database, entry: &Entry) -> [u8; 32] {
        version_digest_with(self.content(db, entry), entry)
    }

    /// A digest of the state of an entry: its contents ([Digests::content]) and when it expires,
    /// which is what [Digests::states_differ] compares. A move, a look at the entry and an edit
    /// that was undone do not change it.
    fn state(&self, db: &Database, entry: &Entry) -> [u8; 32] {
        let mut input = DigestInput::new();
        input.put(&self.content(db, entry));
        input.put_time(Some(entry.times.expiry));
        input.put(format!("{:?}", entry.times.expires).as_bytes());
        input.finish()
    }

    /// Whether two entries hold different contents: everything but their times (the expiry too is
    /// left out here, see [Digests::states_differ]), their location and their history.
    fn differ(&self, db: &Database, a: &Entry, b: &Entry) -> bool {
        self.content(db, a) != self.content(db, b)
    }

    /// Whether two current versions of an entry are different: they hold different contents, or
    /// expire differently.
    fn states_differ(&self, db: &Database, a: &Entry, b: &Entry) -> bool {
        self.differ(db, a, b) || a.times.expiry != b.times.expiry || a.times.expires != b.times.expires
    }
}

/// [Digests::version] for an entry whose [Digests::content] is known.
fn version_digest_with(content: [u8; 32], entry: &Entry) -> [u8; 32] {
    let mut input = DigestInput::new();
    input.put(&content);
    input.put_time(entry.times.last_modification);
    input.put_time(entry.times.creation);
    input.put_time(Some(entry.times.expiry));
    input.put(format!("{:?}", entry.times.expires).as_bytes());
    input.put_time(entry.times.location_changed);
    input.finish()
}

/// Check if two entries hold different contents, ignoring their timestamps and location. (Attachments
/// are compared by their IDs.)
#[cfg(test)]
fn have_entry_contents_diverged(a: &Entry, b: &Entry) -> bool {
    let strip = |entry: &Entry| {
        let mut entry = entry.clone();
        entry.times = Times::default();
        entry.history = None;
        entry.parent = a.parent;
        entry.previous_parent_group = a.previous_parent_group;
        entry
    };
    strip(a) != strip(b)
}

#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
#[cfg(test)]
mod merge_tests {
    use uuid::uuid;

    use std::collections::HashSet;

    use super::{have_entry_contents_diverged, MergeEventTarget, MergeEventType, MergeLog, MetaField};
    use crate::db::{
        fields, CustomDataItem, CustomDataValue, CustomIcon, CustomIconId, Entry, EntryId, GroupId, History,
        Icon, Times,
    };
    use crate::Database;

    const ROOT_GROUP_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000001"));
    const GROUP1_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000002"));
    const GROUP2_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000003"));
    const SUBGROUP1_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000004"));
    const SUBGROUP2_ID: GroupId = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-000000000005"));
    const ENTRY1_ID: EntryId = EntryId::from_uuid(uuid!("00000000-0000-0000-0000-000000000006"));
    const ENTRY2_ID: EntryId = EntryId::from_uuid(uuid!("00000000-0000-0000-0000-000000000007"));

    /// Build up an example database for testing
    ///
    /// The database structure is as follows:
    ///
    /// root (ROOT_GROUP_ID)
    /// ├── entry1 (ENTRY1_ID)
    /// ├── group1 (GROUP1_ID)
    /// │   └── subgroup1 (SUBGROUP1_ID)
    /// │       └── entry2 (ENTRY2_ID)
    /// └── group2 (GROUP2_ID)
    ///    └── subgroup2 (SUBGROUP2_ID)
    ///
    fn create_test_database() -> Database {
        let mut db = Database::new_with_root_id(ROOT_GROUP_ID);

        // build up root -> group1 -> subgroup1 -> entry2
        db.root_mut()
            .add_group_with_id(GROUP1_ID)
            .unwrap()
            .edit(|g| g.name = "group1".to_string())
            .add_group_with_id(SUBGROUP1_ID)
            .unwrap()
            .edit(|sg| sg.name = "subgroup1".to_string())
            .add_entry_with_id(ENTRY2_ID)
            .unwrap()
            .edit(|e| e.set_unprotected("Title", "entry2"));

        // build up root -> group2 -> subgroup2
        db.root_mut()
            .add_group_with_id(GROUP2_ID)
            .unwrap()
            .edit(|g| g.name = "group2".to_string())
            .add_group_with_id(SUBGROUP2_ID)
            .unwrap()
            .edit(|sg| sg.name = "subgroup2".to_string());

        // Placing the first entry in the root group
        db.root_mut()
            .add_entry_with_id(ENTRY1_ID)
            .unwrap()
            .edit(|e| e.set_unprotected("Title", "entry1"));

        db
    }

    /// sleep for 1 second to ensure different timestamps
    fn sleep() {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }

    /// A history is ordered oldest first: the modification times never decrease.
    fn assert_history_ordered(history: &History) {
        let times: Vec<_> = history
            .entries
            .iter()
            .map(|e| e.times.last_modification)
            .collect();
        assert!(
            times.windows(2).all(|pair| pair[0] <= pair[1]),
            "History entries are not ordered oldest first by last modification time: {:?}",
            times
        );
    }

    /// Test that merging a database with itself results in no changes.
    #[test]
    fn test_idempotence() {
        let mut destination_db = create_test_database();
        let source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 0, "{:?}", merge_result.events);
        assert_eq!(merge_result.events.len(), 0);
        assert_eq!(destination_db.root().entries().count(), 1);
        assert_eq!(destination_db.root().groups().count(), 2);

        assert_eq!(destination_db.entries.len(), entry_count_before);
        assert_eq!(destination_db.groups.len(), group_count_before);

        // The two groups should be exactly the same after merging, since
        // nothing was performed during the merge.
        assert_eq!(destination_db, source_db);

        sleep();

        // Now modify an entry in the destination database, and merge again.
        destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected("Title", "entry1_updated"));

        // Merging should ignore the change, since destination is more recent.
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0, "{:?}", merge_result.warnings);
        assert_eq!(
            merge_result.events.len(),
            0,
            "{:?} {:?}",
            merge_result.events,
            merge_result.warnings
        );
        let destination_db_just_after_merge = destination_db.clone();

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        // Merging twice in a row, even if the first merge updated the destination group,
        // should not create more changes.
        assert_eq!(destination_db_just_after_merge, destination_db);
    }

    /// Test that a new entry in source is added to destination when merging.
    #[test]
    fn test_add_new_entry() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // create a new entry in source_db and retain its id
        let new_entry_id = source_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| e.set_unprotected("Title", "new_entry"))
            .id();

        // merge source_db into destination_db -- this should add the new entry
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before);

        let root_entries_count = destination_db.root().entries().count();
        assert_eq!(root_entries_count, 2);

        let new_entry = destination_db
            .entry(new_entry_id)
            .expect("New entry should exist");
        assert_eq!(new_entry.get(fields::TITLE), Some("new_entry"));

        // Merging the same group again should not create a duplicate entry.
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before);

        let root_entries_count = destination_db.root().entries().count();
        assert_eq!(root_entries_count, 2);
    }

    /// Test that an entry that is marked as deleted in the destination database is not re-added
    /// when merging from source
    #[test]
    fn test_deleted_entry_in_destination() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // add a new entry in source_db that will be marked as deleted in destination_db
        let deleted_entry_id = source_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "deleted_entry");
            })
            .id();

        // mark the entry as deleted in destination_db
        destination_db
            .deleted_objects
            .insert(deleted_entry_id.uuid(), Some(Times::now()));

        // merge source_db into destination_db -- the entry should not be added
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(deleted_entry_id).is_none());
    }

    /// Test that an entry that is updated and moved to a group in source but that group is deleted
    /// later in dest should cause the group to be re-added and the entry to be moved there.
    #[test]
    fn test_updated_entry_under_deleted_group() {
        let mut destination_db = create_test_database();

        let modified_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit(|e| e.set_unprotected("Title", "original_title"))
            .id();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        sleep();

        // perform the update of the entry in source_db and move it to the group that will be
        // deleted
        source_db
            .entry_mut(modified_entry_id)
            .unwrap()
            .track_changes()
            .edit(|e| {
                e.set_unprotected("Title", "modified_title");
            })
            .move_to(deleted_group_id)
            .unwrap();

        sleep();

        // delete the group in destination_db
        destination_db.group_mut(deleted_group_id).unwrap().remove();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the group should be re-added and the entry moved there
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3); // recreate group, move entry, update entry

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before + 1);

        assert!(destination_db.group(deleted_group_id).is_some());
        assert!(destination_db.entry(modified_entry_id).is_some());
    }

    /// Test that a group that is marked as deleted in the destination database is not re-added
    /// when merging from source
    #[test]
    fn test_deleted_group_in_destination() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // add a new group in source_db
        let deleted_group_id = source_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        // mark the group as deleted in destination_db
        destination_db
            .deleted_objects
            .insert(deleted_group_id.uuid(), Some(Times::now()));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(deleted_group_id).is_none());
    }

    /// Test that an entry that is marked as deleted in the source database is deleted from destination
    #[test]
    fn test_deleted_entry_in_source() {
        let mut destination_db = create_test_database();

        let deleted_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| e.set_unprotected("Title", "deleted_entry"))
            .id();

        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // mark the entry as deleted in source_db
        source_db
            .entry_mut(deleted_entry_id)
            .unwrap()
            .track_changes()
            .remove();

        // perform the merge - the entry should be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        // verify that the entry was deleted
        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before - 1);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(deleted_entry_id).is_none());
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
    }

    /// Test that a group that is marked as deleted in the source database is deleted from destination
    #[test]
    fn test_deleted_group_in_source() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // mark the entry as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        // perform the merge - the entry should be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        // verify that the entry was deleted
        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before - 1);

        assert!(destination_db.group(deleted_group_id).is_none());
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that an entry that is marked as deleted in the source database but modified in
    /// destination is not deleted
    #[test]
    fn test_deleted_entry_in_source_modified_in_destination() {
        let mut destination_db = create_test_database();

        let deleted_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit_tracking(|e| e.set_unprotected("Title", "deleted_entry"))
            .id();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let mut source_db = destination_db.clone();

        // mark the entry as deleted in source_db
        source_db
            .entry_mut(deleted_entry_id)
            .unwrap()
            .track_changes()
            .remove();

        sleep();

        // modify the entry in destination_db
        destination_db
            .entry_mut(deleted_entry_id)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected("Title", "modified_in_destination"));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(deleted_entry_id).is_some());
        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
    }

    /// Test that a group subtree that is marked as deleted in the source database is deleted from
    /// destination
    #[test]
    fn test_group_subtree_deletion() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| {
                g.name = "deleted_group".to_string();
            })
            .id();

        let deleted_subgroup_id = destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .add_group()
            .edit(|g| {
                g.name = "deleted_subgroup".to_string();
            })
            .id();

        let deleted_entry_id = destination_db
            .group_mut(deleted_subgroup_id)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "deleted_entry");
            })
            .id();

        let mut source_db = destination_db.clone();

        // mark the entire group subtree as deleted in source_db
        source_db
            .root_mut()
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the entire subtree should be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before - 1);
        assert_eq!(group_count_after, group_count_before - 2);

        assert!(destination_db.entry(deleted_entry_id).is_none());
        assert!(destination_db.group(deleted_subgroup_id).is_none());
        assert!(destination_db.group(deleted_group_id).is_none());

        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_subgroup_id.uuid()));
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that a tree that was deleted in source, but contains a group that is newer in
    /// destination is only partially deleted.
    #[test]
    fn test_group_subtree_partial_deletion() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| {
                g.name = "deleted_group".to_string();
            })
            .id();

        let deleted_subgroup_id = destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .add_group()
            .edit(|g| {
                g.name = "deleted_subgroup".to_string();
            })
            .id();

        let deleted_entry_id = destination_db
            .group_mut(deleted_subgroup_id)
            .unwrap()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Title", "deleted_entry");
            })
            .id();

        let mut source_db = destination_db.clone();

        sleep();

        // mark the entire group subtree as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        sleep();

        // modify the deleted subgroup in destination_db to be newer than the deletion time
        destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .edit(|g| {
                g.notes = Some("modified in destination".to_string());
            });

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the entry and subgroup should be deleted, but the group should
        // remain
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 2);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before - 1);
        assert_eq!(group_count_after, group_count_before - 1);

        assert!(destination_db.entry(deleted_entry_id).is_none());
        assert!(destination_db.group(deleted_subgroup_id).is_none());
        assert!(destination_db.group(deleted_group_id).is_some());

        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_entry_id.uuid()));
        assert!(destination_db
            .deleted_objects
            .contains_key(&deleted_subgroup_id.uuid()));
        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that a group that is marked as deleted in the source database but modified in
    /// destination is not deleted
    #[test]
    fn test_deleted_group_in_source_modified_in_destination() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        // mark the group as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        sleep();

        // modify the group in destination_db
        destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .edit(|g| g.notes = Some("modified_in_destination".to_string()));

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the group should not be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(deleted_group_id).is_some());

        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
    }

    /// Test that a group that is marked as deleted in the source database but has new entries
    /// added in destination is not deleted
    #[test]
    fn test_deleted_group_has_new_entries() {
        let mut destination_db = create_test_database();

        let deleted_group_id = destination_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "deleted_group".to_string())
            .id();

        let mut source_db = destination_db.clone();

        // mark the group as deleted in source_db
        source_db
            .group_mut(deleted_group_id)
            .unwrap()
            .track_changes()
            .remove()
            .unwrap();

        sleep();

        // add a new entry to the deleted group in destination_db
        let new_entry_id = destination_db
            .group_mut(deleted_group_id)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "new_entry_in_deleted_group");
            })
            .id();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        // perform the merge - the group should not be deleted
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(deleted_group_id).is_some());
        assert!(destination_db.entry(new_entry_id).is_some());

        assert!(!destination_db
            .deleted_objects
            .contains_key(&deleted_group_id.uuid()));
        assert!(!destination_db.deleted_objects.contains_key(&new_entry_id.uuid()));
    }

    /// Test that a new entry in a non-root group in source is added to destination when merging.
    #[test]
    fn test_add_new_non_root_entry() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let new_entry_id = source_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "new_entry");
            })
            .id();

        // perform the merge - this should add the new entry
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.entry(new_entry_id).is_some());
    }

    // Test that a new entry in source under a new group/subgroup is added to destination when
    // merging.
    #[test]
    fn test_add_new_entry_new_group() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let new_group_id = source_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "new_group".to_string())
            .id();

        let new_subgroup_id = source_db
            .group_mut(new_group_id)
            .unwrap()
            .add_group()
            .edit(|g| g.name = "new_subgroup".to_string())
            .id();

        let new_entry_id = source_db
            .group_mut(new_subgroup_id)
            .unwrap()
            .add_entry()
            .edit_tracking(|e| {
                e.set_unprotected("Title", "new_entry");
            })
            .id();

        // perform the merge - this should add the new entry along with the new group and subgroup
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before + 1);
        assert_eq!(group_count_after, group_count_before + 2);

        assert!(destination_db.group(new_group_id).is_some());
        assert!(destination_db.group(new_subgroup_id).is_some());
        assert!(destination_db.entry(new_entry_id).is_some());
    }

    /// Test that an entry is relocated from one group to another in source and the relocation
    /// is reflected in destination when merging.
    #[test]
    fn test_entry_relocation_existing_group() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // before
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // │   └── subgroup1 (SUBGROUP1_ID)
        // │       └── entry2 (ENTRY2_ID)   <-- this entry
        // └── group2 (GROUP2_ID)
        //    └── subgroup2 (SUBGROUP2_ID)
        //
        // after
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // │   └── subgroup1 (SUBGROUP1_ID)
        // └── group2 (GROUP2_ID)
        //     ├── entry2 (ENTRY2_ID)   <-- moved here
        //     └── subgroup2 (SUBGROUP2_ID)
        //
        source_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = source_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should relocate the entry in destination_db
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        // the entry is moved, and the version the tracked move filed in the source is united
        assert_eq!(merge_result.events.len(), 2);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(group_count_after, group_count_before);
        assert_eq!(entry_count_after, entry_count_before);

        assert!(destination_db.entry(ENTRY2_ID).is_some());

        let entry = destination_db.entry(ENTRY2_ID).unwrap();
        assert_eq!(entry.parent().id(), GROUP2_ID);
        assert_eq!(entry.times.location_changed, Some(location_changed_timestamp));
    }

    /// Test that an entry is relocated in source and modified in both source and destination
    /// and the correct content is kept after merging.
    #[test]
    fn test_entry_relocation_and_update() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // perform first edit of entry in source
        source_db.entry_mut(ENTRY2_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry2_modified_in_source");
        });

        // relocate entry in source
        source_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = source_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        sleep();

        // perform second edit of entry in destination
        destination_db.entry_mut(ENTRY2_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry2_modified_in_destination");
        });

        let entry_modified_timestamp = destination_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // perform the merge - this should relocate the entry in destination_db and keep the
        // content from destination_db since it was modified later
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        // the move, and the source's version filed in the history (see below)
        assert_eq!(merge_result.events.len(), 2);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(group_count_after, group_count_before);
        assert_eq!(entry_count_after, entry_count_before);

        // check that move occurred
        assert!(destination_db.entry(ENTRY2_ID).is_some());
        let entry = destination_db.entry(ENTRY2_ID).unwrap();
        assert_eq!(entry.parent().id(), GROUP2_ID);
        assert_eq!(entry.times.location_changed, Some(location_changed_timestamp));

        // check that content from destination is kept
        assert_eq!(entry.get(fields::TITLE), Some("entry2_modified_in_destination"));
        assert_eq!(entry.times.last_modification, Some(entry_modified_timestamp));

        // and the source's edit is in the history, after the original version: twice, as it
        // was in the source's history before the move, and then as the entry that was moved. A
        // version is the same as another only when it has the same time of the last location
        // change too (a file stores it for each version)
        let history = entry.history.clone().unwrap();
        assert_history_ordered(&history);
        assert_eq!(history.entries.len(), 3);
        assert_eq!(history.entries[0].get(fields::TITLE), Some("entry2"));
        assert_eq!(
            history.entries[1].get(fields::TITLE),
            Some("entry2_modified_in_source")
        );
        assert_eq!(
            history.entries[2].get(fields::TITLE),
            Some("entry2_modified_in_source")
        );
        assert!(history.entries[1].times.location_changed < Some(location_changed_timestamp));
        assert_eq!(
            history.entries[2].times.location_changed,
            Some(location_changed_timestamp)
        );

        // merging again changes nothing
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 0);
        assert_eq!(
            destination_db
                .entry(ENTRY2_ID)
                .unwrap()
                .history
                .as_ref()
                .unwrap()
                .entries
                .len(),
            3
        );
    }

    /// Test that if an entry is moved in source and modified in destination, the entry stays
    /// in the new location and gets the modifications.
    #[test]
    fn test_entry_relocation_in_destination_and_update() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // edit entry in source
        source_db.entry_mut(ENTRY2_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::TITLE, "entry2_modified_in_source");
        });

        let entry_modified_timestamp = source_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // relocate entry in destination
        destination_db
            .entry_mut(ENTRY2_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = destination_db
            .entry(ENTRY2_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should keep the location from destination and the content from
        // source
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(group_count_after, group_count_before);
        assert_eq!(entry_count_after, entry_count_before);

        // check that move occurred
        assert!(destination_db.entry(ENTRY2_ID).is_some());

        let entry = destination_db.entry(ENTRY2_ID).unwrap();
        assert_eq!(entry.parent().id(), GROUP2_ID);
        assert_eq!(entry.times.location_changed, Some(location_changed_timestamp));

        // check that content from source is kept
        assert_eq!(entry.get(fields::TITLE), Some("entry2_modified_in_source"));
        assert_eq!(entry.times.last_modification, Some(entry_modified_timestamp));
    }

    /// Test that an entry can be relocated into a newly created group
    #[test]
    fn test_entry_relocation_new_group() {
        let mut destination_db = create_test_database();

        let new_entry_id = destination_db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Title", "new_entry");
            })
            .id();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        let mut source_db = destination_db.clone();

        let new_group_id = source_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "new_group".to_string())
            .id();

        sleep();

        // modify the entry in source
        source_db.entry_mut(new_entry_id).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "new_entry_modified_in_source");
        });

        // relocate the entry to the new group in source
        source_db
            .entry_mut(new_entry_id)
            .unwrap()
            .track_changes()
            .move_to(new_group_id)
            .expect("move successful");

        // perform the merge - this should create the new group and update and relocate the entry there
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 3);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before + 1);

        assert!(destination_db.entry(new_entry_id).is_some());
        let entry = destination_db.entry(new_entry_id).unwrap();
        assert_eq!(entry.parent().id(), new_group_id);
        assert_eq!(entry.get(fields::TITLE), Some("new_entry_modified_in_source"));
    }

    /// Test that a group relocation in source is reflected in destination when merging.
    #[test]
    fn test_group_relocation() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // before
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // │   └── subgroup1 (SUBGROUP1_ID) <-- this group
        // │       └── entry2 (ENTRY2_ID)
        // └── group2 (GROUP2_ID)
        //    └── subgroup2 (SUBGROUP2_ID)
        //
        // after
        // root (ROOT_GROUP_ID)
        // ├── entry1 (ENTRY1_ID)
        // ├── group1 (GROUP1_ID)
        // └── group2 (GROUP2_ID)
        //    └── subgroup2 (SUBGROUP2_ID)
        //        └── subgroup1 (SUBGROUP1_ID) <-- moved here
        //            └── entry2 (ENTRY2_ID)

        source_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should relocate the group in destination_db
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        assert!(destination_db.entry(ENTRY2_ID).is_some());

        let group = destination_db.group(SUBGROUP1_ID).unwrap();
        assert_eq!(group.parent().unwrap().id(), GROUP2_ID);
        assert_eq!(group.times.location_changed, Some(location_changed_timestamp));
    }

    /// Test that an entry updated in destination is not touched when merging.
    #[test]
    fn test_update_in_destination_no_conflict() {
        let mut destination_db = create_test_database();
        let source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // update entry in destination
        destination_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated");
        });

        // perform the merge - this should not change anything since source is older
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        // check that history is preserved
        let merged_history = destination_db.entry(ENTRY1_ID).unwrap().history.clone().unwrap();
        assert_history_ordered(&merged_history);
        assert_eq!(merged_history.entries.len(), 1);

        // check that we can find the old version of the entry
        let merged_entry = &merged_history.entries[0];
        assert_eq!(merged_entry.get(fields::TITLE), Some("entry1"));

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert_eq!(
            destination_db.entry(ENTRY1_ID).unwrap().get(fields::TITLE),
            Some("entry1_updated")
        );
    }

    /// Test that an entry updated in source is merged into destination when merging.
    #[test]
    fn test_update_in_source_no_conflict() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // update entry in source
        source_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated");
        });

        // perform the merge - this should update the entry in destination_db
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        // check that history is preserved
        let merged_history = destination_db.entry(ENTRY1_ID).unwrap().history.clone().unwrap();
        assert_history_ordered(&merged_history);
        assert_eq!(merged_history.entries.len(), 1);

        // check that we can find the old version of the entry
        let merged_entry = &merged_history.entries[0];
        assert_eq!(merged_entry.get(fields::TITLE), Some("entry1"));

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        // check that the entry was updated
        assert_eq!(
            destination_db.entry(ENTRY1_ID).unwrap().get(fields::TITLE),
            Some("entry1_updated")
        );
    }

    /// Test that an entry updated in both source and destination is merged correctly.
    #[test]
    fn test_update_with_conflicts() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // update entry in destination
        destination_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated_from_destination");
        });

        sleep();

        // update entry in source
        source_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated_from_source");
        });

        // perform the merge - this should merge the changes from both databases, keeping the newer
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        // check that the entry was updated with the source change (newer)
        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("entry1_updated_from_source"));

        // check that history is preserved and contains both older versions
        let merged_history = entry.history.clone().unwrap();
        assert_history_ordered(&merged_history);
        assert_eq!(merged_history.entries.len(), 2);
        assert_eq!(merged_history.entries[0].get(fields::TITLE), Some("entry1"));
        assert_eq!(
            merged_history.entries[1].get(fields::TITLE),
            Some("entry1_updated_from_destination")
        );

        // Merging again should not result in any additional change.
        let merge_result = destination_db.merge(&destination_db.clone()).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);
    }

    /// Test that when both sides changed an entry and the destination's change is newer, the
    /// source's change is kept in the entry's history rather than lost.
    #[test]
    fn test_update_with_conflicts_destination_newer() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        sleep();

        // update entry in source
        source_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated_from_source");
        });

        sleep();

        // update entry in destination
        destination_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.set_unprotected("Title", "entry1_updated_from_destination");
        });

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        // the newer destination change stays current
        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("entry1_updated_from_destination"));

        // and the source change is kept in the history, next to the original
        let merged_history = entry.history.clone().unwrap();
        assert_history_ordered(&merged_history);
        assert_eq!(merged_history.entries.len(), 2);
        assert_eq!(merged_history.entries[0].get(fields::TITLE), Some("entry1"));
        assert_eq!(
            merged_history.entries[1].get(fields::TITLE),
            Some("entry1_updated_from_source")
        );

        // Merging the same source again should not result in any additional change.
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        // Merging back the other way converges on the same entry.
        let merge_result = source_db.merge(&destination_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        let entry = source_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("entry1_updated_from_destination"));
        assert_eq!(entry.history.clone().unwrap().entries.len(), 2);
    }

    /// Test that a group updated in source is merged into destination when merging.
    /// Test that a group's tags and expiry, and an entry's expiry, come over from a newer
    /// source, and a new group arrives with its tags.
    #[test]
    fn test_tags_and_expiry_from_source() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        sleep();

        let expiry = Times::now();
        source_db.group_mut(GROUP1_ID).unwrap().edit_tracking(|g| {
            g.tags = vec!["important".to_string()];
            g.times.expiry = expiry;
            g.times.expires = Some(true);
        });
        source_db.entry_mut(ENTRY1_ID).unwrap().edit_tracking(|e| {
            e.times.expiry = expiry;
            e.times.expires = Some(true);
            e.times.last_modification = Some(Times::now());
        });
        source_db
            .group_mut(GROUP2_ID)
            .unwrap()
            .add_group()
            .edit_tracking(|g| {
                g.name = "tagged".to_string();
                g.tags = vec!["new".to_string()];
            });

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);

        let group = destination_db.group(GROUP1_ID).unwrap();
        assert_eq!(group.tags, vec!["important".to_string()]);
        assert_eq!(group.times.expiry, expiry);
        assert_eq!(group.times.expires, Some(true));

        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.times.expiry, expiry);
        assert_eq!(entry.times.expires, Some(true));

        let tagged = destination_db
            .iter_all_groups()
            .find(|g| g.name == "tagged")
            .unwrap();
        assert_eq!(tagged.tags, vec!["new".to_string()]);
    }

    #[test]
    fn test_group_update_in_source() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        source_db.group_mut(SUBGROUP1_ID).unwrap().edit_tracking(|g| {
            g.name = "subgroup1_updated_name".to_string();
        });

        let modification_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // perform the merge - this should update the group in destination
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());

        assert_eq!(
            destination_db.group(SUBGROUP1_ID).unwrap().name,
            "subgroup1_updated_name"
        );
        assert_eq!(
            destination_db
                .group(SUBGROUP1_ID)
                .unwrap()
                .times
                .last_modification,
            Some(modification_timestamp)
        );
    }

    /// Test that a group updated in destination is not changed when merging.
    #[test]
    fn test_group_update_in_destination() {
        let mut destination_db = create_test_database();
        let source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        destination_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .edit_tracking(|g| {
                g.name = "subgroup1_updated_name".to_string();
            });

        let last_modification = destination_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // perform the merge - this should not change anything since source is older
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        assert_eq!(
            destination_db.group(SUBGROUP1_ID).unwrap().name,
            "subgroup1_updated_name"
        );

        assert_eq!(
            destination_db
                .group(SUBGROUP1_ID)
                .unwrap()
                .times
                .last_modification,
            Some(last_modification)
        );
    }

    /// Test that a group updated in source and relocated is merged correctly.
    #[test]
    fn test_group_update_and_relocation() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        source_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .track_changes()
            .edit(|g| {
                g.name = "subgroup1_updated_name".to_string();
            })
            .move_to(GROUP2_ID)
            .expect("move successful");

        let modification_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        let location_changed_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should update and relocate the group in destination
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 2);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        let group = destination_db.group(SUBGROUP1_ID).unwrap();
        assert_eq!(group.name, "subgroup1_updated_name");
        assert_eq!(group.parent().unwrap().id(), GROUP2_ID);
        assert_eq!(group.times.last_modification, Some(modification_timestamp));
        assert_eq!(group.times.location_changed, Some(location_changed_timestamp));
    }

    /// Test that a group updated in source and relocated in destionation is merged correctly.
    #[test]
    fn test_group_update_in_destination_and_relocation_in_source() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let entry_count_before = destination_db.entries.len();
        let group_count_before = destination_db.groups.len();

        sleep();

        // rename group in source
        source_db.group_mut(SUBGROUP1_ID).unwrap().edit_tracking(|g| {
            g.name = "subgroup1_updated_name".to_string();
        });

        let modification_timestamp = source_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .last_modification
            .unwrap();

        // relocate group in destination
        destination_db
            .group_mut(SUBGROUP1_ID)
            .unwrap()
            .track_changes()
            .move_to(GROUP2_ID)
            .expect("move successful");

        let location_changed_timestamp = destination_db
            .group(SUBGROUP1_ID)
            .unwrap()
            .times
            .location_changed
            .unwrap();

        // perform the merge - this should update the group name from source and keep the new
        // location from destination
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let entry_count_after = destination_db.entries.len();
        let group_count_after = destination_db.groups.len();
        assert_eq!(entry_count_after, entry_count_before);
        assert_eq!(group_count_after, group_count_before);

        assert!(destination_db.group(SUBGROUP1_ID).is_some());
        let group = destination_db.group(SUBGROUP1_ID).unwrap();
        assert_eq!(group.name, "subgroup1_updated_name");
        assert_eq!(group.parent().unwrap().id(), GROUP2_ID);
        assert_eq!(group.times.last_modification, Some(modification_timestamp));
        assert_eq!(group.times.location_changed, Some(location_changed_timestamp));
    }

    #[test]
    fn test_merge_untracked_group_history() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        // this is an invalid edit as the last modified timestamp of the group is not updated
        source_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .edit(|g| {
                g.name = "group1_updated_name".to_string();
            })
            .move_to(GROUP2_ID)
            .expect("move successful");

        assert_eq!(
            destination_db.group(GROUP1_ID).unwrap().times,
            source_db.group(GROUP1_ID).unwrap().times
        );

        // the edit in source_db is not tracked and has the same timestamp as the group in
        // destination_db, so there is no telling which is newer: the destination's is kept
        let mut merged_db = destination_db.clone();
        let merge_result = merged_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 1);
        assert_eq!(merge_result.events.len(), 0);
        assert_eq!(merged_db.group(GROUP1_ID).unwrap().name, "group1");

        // remove the timestamps to test warnings
        destination_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .times
            .last_modification = None;
        destination_db
            .group_mut(GROUP1_ID)
            .unwrap()
            .times
            .location_changed = None;
        source_db.group_mut(GROUP1_ID).unwrap().times.last_modification = None;
        source_db.group_mut(GROUP1_ID).unwrap().times.location_changed = None;

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 3);
        assert_eq!(merge_result.events.len(), 0);
    }

    #[test]
    fn test_merge_untracked_entry_history() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        // this is an invalid edit as the last modified timestamp of the entry is not updated
        source_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit(|e| {
                e.set_unprotected("Title", "entry1_updated_title");
            })
            .move_to(GROUP2_ID)
            .expect("move successful");

        assert_eq!(
            destination_db.entry(ENTRY1_ID).unwrap().times,
            source_db.entry(ENTRY1_ID).unwrap().times
        );

        // the edit in source_db is not tracked and has the same timestamp as the entry in
        // destination_db, so there is no telling which is newer: the destination's is kept and
        // the source's is filed in the history
        let mut merged_db = destination_db.clone();
        let merge_result = merged_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 1);
        assert_eq!(merge_result.events.len(), 1);
        let entry = merged_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("entry1"));
        let history = entry.history.clone().unwrap();
        assert_eq!(
            history.entries[0].get(fields::TITLE),
            Some("entry1_updated_title")
        );

        // merging the same source again changes nothing more
        let merge_result = merged_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 0);

        // remove the timestamps to test warnings
        destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .times
            .last_modification = None;
        destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .times
            .location_changed = None;
        source_db.entry_mut(ENTRY1_ID).unwrap().times.last_modification = None;
        source_db.entry_mut(ENTRY1_ID).unwrap().times.location_changed = None;

        // the destination counts as newer, so the source's untimed edit is filed in the history
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 4);
        assert_eq!(merge_result.events.len(), 1);
        let history = destination_db.entry(ENTRY1_ID).unwrap().history.clone().unwrap();
        assert_eq!(
            history.entries[0].get(fields::TITLE),
            Some("entry1_updated_title")
        );
    }

    #[test]
    fn test_icon_added_in_source() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        sleep();

        // add a new icon in source
        let new_icon_id = {
            let mut source_entry = source_db.entry_mut(ENTRY1_ID).unwrap();
            let mut source_track = source_entry.track_changes();
            let new_icon_id = source_track.set_icon_custom_new(vec![1, 2, 3, 4]).id();

            new_icon_id
        };

        // perform the merge - this should add the new icon to destination and update the entry's icon reference
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 2);

        assert!(destination_db.custom_icon(new_icon_id).is_some());
    }

    #[test]
    fn test_icon_updated_in_source() {
        let mut destination_db = create_test_database();

        // add a new icon in destination
        let icon_id = destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .track_changes()
            .as_mut()
            .set_icon_custom_new(vec![1, 2, 3, 4])
            .id();

        let mut source_db = destination_db.clone();

        sleep();

        // update the icon in source
        let mut source_entry = source_db.entry_mut(ENTRY1_ID).unwrap();
        let mut source_icon = source_entry.custom_icon_mut().unwrap();
        source_icon.data = vec![5, 6, 7, 8];
        source_icon.last_modification_time = Some(Times::now());

        // perform the merge - this should update the icon in destination
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 1);

        let icon = destination_db.custom_icon(icon_id).unwrap();
        assert_eq!(icon.data, vec![5, 6, 7, 8]);
    }

    #[test]
    fn test_icon_updated_in_destination() {
        let mut destination_db = create_test_database();

        // add a new icon in destination
        let icon_id = destination_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .track_changes()
            .as_mut()
            .set_icon_custom_new(vec![1, 2, 3, 4])
            .id();

        let source_db = destination_db.clone();

        sleep();

        // update the icon in destination
        let mut destination_icon = destination_db.custom_icon_mut(icon_id).unwrap();
        destination_icon.data = vec![5, 6, 7, 8];
        destination_icon.last_modification_time = Some(Times::now());

        // perform the merge - this should keep the icon update in destination since it's newer
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);

        let icon = destination_db.custom_icon(icon_id).unwrap();
        assert_eq!(icon.data, vec![5, 6, 7, 8]);
    }

    /// A fixed point in time, `secs` seconds after the epoch.
    fn at(secs: i64) -> chrono::NaiveDateTime {
        chrono::DateTime::from_timestamp(secs, 0).unwrap().naive_utc()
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

    fn custom_data_item(value: &str, last_modification_time: Option<chrono::NaiveDateTime>) -> CustomDataItem {
        CustomDataItem {
            value: Some(CustomDataValue::String(value.to_string())),
            last_modification_time,
        }
    }

    /// Metadata that was changed more recently in source is taken, and merging again changes
    /// nothing.
    #[test]
    fn test_meta_newer_in_source() {
        let mut destination_db = create_test_database();
        destination_db.meta.database_name = Some("old name".to_string());
        destination_db.meta.database_name_changed = Some(at(1_000));
        destination_db.meta.database_description_changed = Some(at(1_000));
        destination_db.meta.default_username_changed = Some(at(1_000));
        destination_db.meta.settings_changed = Some(at(1_000));

        let mut source_db = destination_db.clone();
        source_db.meta.database_name = Some("new name".to_string());
        source_db.meta.database_name_changed = Some(at(2_000));
        source_db.meta.database_description = Some("new description".to_string());
        source_db.meta.database_description_changed = Some(at(2_000));
        source_db.meta.default_username = Some("jdoe".to_string());
        source_db.meta.default_username_changed = Some(at(2_000));
        source_db.meta.color = Some("#FF0000".parse().unwrap());
        source_db.meta.settings_changed = Some(at(2_000));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(
            meta_events(&merge_result),
            vec![
                MetaField::Color,
                MetaField::DatabaseName,
                MetaField::DatabaseDescription,
                MetaField::DefaultUsername,
            ]
        );
        assert_eq!(destination_db.meta, source_db.meta);

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 0);
        assert_eq!(destination_db.meta, source_db.meta);
    }

    /// Metadata that was changed more recently in destination is kept.
    #[test]
    fn test_meta_newer_in_destination() {
        let mut destination_db = create_test_database();
        destination_db.meta.database_name = Some("new name".to_string());
        destination_db.meta.database_name_changed = Some(at(2_000));
        destination_db.meta.color = Some("#00FF00".parse().unwrap());
        destination_db.meta.settings_changed = Some(at(2_000));

        let mut source_db = destination_db.clone();
        source_db.meta.database_name = Some("old name".to_string());
        source_db.meta.database_name_changed = Some(at(1_000));
        source_db.meta.color = Some("#FF0000".parse().unwrap());
        source_db.meta.settings_changed = Some(at(1_000));

        let expected_meta = destination_db.meta.clone();

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(merge_result.events.len(), 0);
        assert_eq!(destination_db.meta, expected_meta);
    }

    /// A newer recycle bin setting is taken, unless the group it points to is not in the merged
    /// database.
    #[test]
    fn test_meta_recycle_bin() {
        let mut destination_db = create_test_database();
        destination_db.meta.recyclebin_enabled = Some(true);
        destination_db.meta.recyclebin_uuid = Some(GROUP1_ID.uuid());
        destination_db.meta.recyclebin_changed = Some(at(1_000));

        let mut source_db = destination_db.clone();
        let bin_id = source_db
            .root_mut()
            .add_group()
            .edit(|g| g.name = "Recycle Bin".to_string())
            .id();
        source_db.meta.recyclebin_uuid = Some(bin_id.uuid());
        source_db.meta.recyclebin_changed = Some(at(2_000));

        // the new recycle bin group is created by the merge, so it can be used
        let mut merged_db = destination_db.clone();
        let merge_result = merged_db.merge(&source_db).unwrap();
        assert_eq!(meta_events(&merge_result), vec![MetaField::RecycleBin]);
        assert_eq!(merged_db.meta.recyclebin_uuid, Some(bin_id.uuid()));
        assert_eq!(merged_db.meta.recyclebin_changed, Some(at(2_000)));

        // the new recycle bin group was deleted in destination later on, so keep the old one
        destination_db
            .deleted_objects
            .insert(bin_id.uuid(), Some(Times::now()));
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(meta_events(&merge_result), vec![]);
        assert!(destination_db.group(bin_id).is_none());
        assert_eq!(destination_db.meta.recyclebin_uuid, Some(GROUP1_ID.uuid()));
        assert_eq!(destination_db.meta.recyclebin_changed, Some(at(2_000)));
    }

    /// Database-wide custom data items are merged one by one.
    #[test]
    fn test_meta_custom_data() {
        let mut destination_db = create_test_database();
        let custom_data = &mut destination_db.meta.custom_data;
        custom_data.insert(
            "newer_in_source".into(),
            custom_data_item("dest", Some(at(1_000))),
        );
        custom_data.insert("newer_in_dest".into(), custom_data_item("dest", Some(at(2_000))));
        custom_data.insert("only_in_dest".into(), custom_data_item("dest", Some(at(1_000))));
        custom_data.insert("untimed".into(), custom_data_item("dest", None));

        let mut source_db = destination_db.clone();
        let custom_data = &mut source_db.meta.custom_data;
        custom_data.insert(
            "newer_in_source".into(),
            custom_data_item("source", Some(at(2_000))),
        );
        custom_data.insert(
            "newer_in_dest".into(),
            custom_data_item("source", Some(at(1_000))),
        );
        custom_data.remove("only_in_dest");
        custom_data.insert("only_in_source".into(), custom_data_item("source", None));
        custom_data.insert("untimed".into(), custom_data_item("source", None));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        assert_eq!(
            meta_events(&merge_result),
            vec![
                MetaField::CustomData("newer_in_source".into()),
                MetaField::CustomData("only_in_source".into()),
            ]
        );

        let value = |key: &str| destination_db.meta.custom_data.get(key).unwrap().value.clone();
        let text = |s: &str| Some(CustomDataValue::String(s.to_string()));
        assert_eq!(value("newer_in_source"), text("source"));
        assert_eq!(value("newer_in_dest"), text("dest"));
        assert_eq!(value("only_in_dest"), text("dest"));
        assert_eq!(value("only_in_source"), text("source"));
        // neither item has a timestamp and the source settings are not newer
        assert_eq!(value("untimed"), text("dest"));

        // with newer source settings, an item without timestamps is taken from source
        source_db.meta.settings_changed = Some(Times::now());
        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(
            meta_events(&merge_result),
            vec![MetaField::CustomData("untimed".into())]
        );
        assert_eq!(
            destination_db.meta.custom_data.get("untimed").unwrap().value,
            text("source")
        );
    }

    /// Deletion records are copied for objects that the destination never had, keeping the earlier
    /// deletion time for objects deleted on both sides.
    #[test]
    fn test_deleted_objects_are_merged() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        let never_in_dest = uuid!("00000000-0000-0000-0000-0000000000a1");
        let deleted_later_in_source = uuid!("00000000-0000-0000-0000-0000000000a2");
        let deleted_earlier_in_source = uuid!("00000000-0000-0000-0000-0000000000a3");

        destination_db
            .deleted_objects
            .insert(deleted_later_in_source, Some(at(1_000)));
        destination_db
            .deleted_objects
            .insert(deleted_earlier_in_source, Some(at(2_000)));

        source_db.deleted_objects.insert(never_in_dest, Some(at(1_000)));
        source_db
            .deleted_objects
            .insert(deleted_later_in_source, Some(at(2_000)));
        source_db
            .deleted_objects
            .insert(deleted_earlier_in_source, Some(at(1_000)));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        let events: Vec<_> = merge_result
            .events
            .iter()
            .map(|e| match (&e.target, &e.event_type) {
                (MergeEventTarget::DeletedObject(uuid), MergeEventType::Created) => (*uuid, "created"),
                (MergeEventTarget::DeletedObject(uuid), MergeEventType::Updated) => (*uuid, "updated"),
                _ => panic!("unexpected event {:?}", e),
            })
            .collect();
        assert_eq!(
            events,
            vec![(never_in_dest, "created"), (deleted_earlier_in_source, "updated")]
        );

        let deleted = &destination_db.deleted_objects;
        assert_eq!(deleted.get(&never_in_dest), Some(&Some(at(1_000))));
        assert_eq!(deleted.get(&deleted_later_in_source), Some(&Some(at(1_000))));
        assert_eq!(deleted.get(&deleted_earlier_in_source), Some(&Some(at(1_000))));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 0);
    }

    /// An entry deleted in destination but changed later in source comes back, and its deletion
    /// record is dropped.
    #[test]
    fn test_deleted_object_record_dropped_when_restored() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        destination_db.entry_mut(ENTRY1_ID).unwrap().remove();
        destination_db
            .deleted_objects
            .insert(ENTRY1_ID.uuid(), Some(at(1_000)));

        source_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::TITLE, "changed after deletion"));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.warnings.len(), 0);
        let deleted_object_events: Vec<_> = merge_result
            .events
            .iter()
            .filter(|e| matches!(e.target, MergeEventTarget::DeletedObject(_)))
            .collect();
        assert_eq!(deleted_object_events.len(), 1);
        assert!(matches!(
            (&deleted_object_events[0].target, &deleted_object_events[0].event_type),
            (MergeEventTarget::DeletedObject(uuid), MergeEventType::Deleted) if *uuid == ENTRY1_ID.uuid()
        ));
        assert!(destination_db.entry(ENTRY1_ID).is_some());
        assert!(!destination_db.deleted_objects.contains_key(&ENTRY1_ID.uuid()));
    }

    /// A point in time `secs` seconds from now, later than any timestamp in a database made by
    /// `create_test_database`.
    fn later(secs: i64) -> chrono::NaiveDateTime {
        Times::now() + chrono::TimeDelta::seconds(secs)
    }

    /// Test that the destination's version of an entry is kept in the history when a newer
    /// version without history replaces it.
    #[test]
    fn test_replaced_version_is_kept_without_history() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        source_db.entry_mut(ENTRY1_ID).unwrap().edit(|e| {
            e.set_unprotected(fields::TITLE, "changed without history");
            e.times.last_modification = Some(later(10));
        });

        destination_db.merge(&source_db).unwrap();
        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("changed without history"));
        let history = entry.history.clone().unwrap();
        assert_eq!(history.entries.len(), 1);
        assert_eq!(history.entries[0].get(fields::TITLE), Some("entry1"));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 0);
    }

    /// Test that the destination's version of an entry is filed in the history only once, in
    /// order, when the source changed the entry more than once since.
    #[test]
    fn test_replaced_version_is_filed_once() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();

        source_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::TITLE, "first change"));
        source_db.entry_mut(ENTRY1_ID).unwrap().times.last_modification = Some(later(10));
        source_db
            .entry_mut(ENTRY1_ID)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::TITLE, "second change"));
        source_db.entry_mut(ENTRY1_ID).unwrap().times.last_modification = Some(later(20));

        let merge_result = destination_db.merge(&source_db).unwrap();
        assert_eq!(merge_result.events.len(), 1);
        let entry = destination_db.entry(ENTRY1_ID).unwrap();
        assert_eq!(entry.get(fields::TITLE), Some("second change"));
        let history = entry.history.clone().unwrap();
        assert_history_ordered(&history);
        let titles: Vec<_> = history.entries.iter().map(|e| e.get(fields::TITLE)).collect();
        assert_eq!(titles, [Some("entry1"), Some("first change")]);
    }

    // ---- History order and merging histories: oldest first, in order, without duplicates ----

    /// A version of ENTRY1 with the given title and modification time.
    fn version(db: &Database, title: &str, secs: Option<i64>) -> Entry {
        let mut version = db.entries.get(&ENTRY1_ID).unwrap().clone();
        version
            .fields
            .insert(fields::TITLE.to_string(), crate::db::Value::unprotected(title));
        version.times.last_modification = secs.map(at);
        version.history = None;
        version
    }

    /// Give ENTRY1 the current title and time, and the versions (title, time) as its history, in
    /// the order given.
    fn set_entry1(db: &mut Database, title: &str, secs: i64, versions: &[(&str, i64)]) {
        let versions: Vec<Entry> = versions.iter().map(|&(t, s)| version(db, t, Some(s))).collect();
        let current = version(db, title, Some(secs));
        let entry = db.entries.get_mut(&ENTRY1_ID).unwrap();
        entry.fields = current.fields;
        entry.times.last_modification = Some(at(secs));
        entry.history = Some(History { entries: versions });
        let attachment_ids = db.entry_attachment_ids(ENTRY1_ID);
        db.sync_attachment_refs(ENTRY1_ID, attachment_ids);
    }

    fn titles(db: &Database) -> Vec<String> {
        let history = db.entries.get(&ENTRY1_ID).unwrap().history.clone().unwrap();
        history
            .entries
            .iter()
            .map(|e| e.get(fields::TITLE).unwrap().to_string())
            .collect()
    }

    /// Histories that have no versions in common are interleaved by time, oldest first, and the
    /// version the merge replaces comes after the ones it is newer than.
    #[test]
    fn test_merge_history_interleaves_disjoint_histories() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        set_entry1(&mut destination_db, "dest", 100, &[("v10", 10), ("v30", 30)]);
        set_entry1(&mut source_db, "src", 200, &[("v20", 20), ("v40", 40)]);

        let log = destination_db.merge(&source_db).unwrap();
        assert_eq!(log.warnings.len(), 0);
        assert_eq!(
            destination_db.entry(ENTRY1_ID).unwrap().get(fields::TITLE),
            Some("src")
        );
        assert_eq!(titles(&destination_db), ["v10", "v20", "v30", "v40", "dest"]);

        // merging again changes nothing
        let log = destination_db.merge(&source_db).unwrap();
        assert_eq!(log.events.len(), 0);
        assert_eq!(titles(&destination_db), ["v10", "v20", "v30", "v40", "dest"]);

        // the other way round: the destination is newer, and the source's version is filed
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        set_entry1(&mut destination_db, "dest", 300, &[("v10", 10), ("v30", 30)]);
        set_entry1(&mut source_db, "src", 200, &[("v20", 20), ("v40", 40)]);
        destination_db.merge(&source_db).unwrap();
        assert_eq!(titles(&destination_db), ["v10", "v20", "v30", "v40", "src"]);
    }

    /// A version both histories have is in the merged history once, and so is one that is twice
    /// in a history.
    #[test]
    fn test_merge_history_does_not_duplicate_identical_versions() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        set_entry1(
            &mut destination_db,
            "dest",
            100,
            &[("v10", 10), ("v20", 20), ("v10", 10)],
        );
        set_entry1(&mut source_db, "src", 200, &[("v10", 10), ("v20", 20)]);

        destination_db.merge(&source_db).unwrap();
        assert_eq!(titles(&destination_db), ["v10", "v20", "dest"]);

        // the same time with other contents is another version: both are kept, with a warning
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        set_entry1(&mut destination_db, "dest", 100, &[("v10", 10), ("v20", 20)]);
        set_entry1(&mut source_db, "src", 200, &[("v10", 10), ("other v20", 20)]);
        let log = destination_db.merge(&source_db).unwrap();
        assert_eq!(log.warnings.len(), 1, "{:?}", log.warnings);
        assert_eq!(titles(&destination_db), ["v10", "v20", "other v20", "dest"]);
    }

    /// Histories that are not in order (as other clients, or older versions of this library,
    /// may write them) come out in order.
    #[test]
    fn test_merge_history_orders_histories_that_are_out_of_order() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        // newest first, as this library used to write it, and shuffled
        set_entry1(
            &mut destination_db,
            "dest",
            100,
            &[("v30", 30), ("v20", 20), ("v10", 10)],
        );
        set_entry1(&mut source_db, "src", 200, &[("v25", 25), ("v5", 5), ("v15", 15)]);

        destination_db.merge(&source_db).unwrap();
        let history = destination_db.entry(ENTRY1_ID).unwrap().history.clone().unwrap();
        assert_history_ordered(&history);
        assert_eq!(
            titles(&destination_db),
            ["v5", "v10", "v15", "v20", "v25", "v30", "dest"]
        );
    }

    /// A history version newer than its entry (a clock that went back, a file written by hand)
    /// is a version like another: it takes its place in the order, and nothing panics.
    #[test]
    fn test_merge_history_with_a_version_newer_than_the_entry() {
        // in the destination, which is replaced by the source
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        set_entry1(&mut destination_db, "dest", 100, &[("v50", 50), ("future", 500)]);
        set_entry1(&mut source_db, "src", 200, &[]);
        destination_db.merge(&source_db).unwrap();
        assert_eq!(titles(&destination_db), ["v50", "dest", "future"]);

        // in the source, which is the older one
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        set_entry1(&mut destination_db, "dest", 300, &[("v50", 50)]);
        set_entry1(&mut source_db, "src", 200, &[("future", 900), ("v60", 60)]);
        destination_db.merge(&source_db).unwrap();
        assert_eq!(titles(&destination_db), ["v50", "v60", "src", "future"]);

        // and when the entry is the same on both sides, the histories are united too (so that
        // merging in either direction gives the same history)
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        set_entry1(&mut destination_db, "same", 100, &[("future", 500), ("v50", 50)]);
        set_entry1(
            &mut source_db,
            "same",
            100,
            &[("future", 500), ("v50", 50), ("v60", 60)],
        );
        let log = destination_db.merge(&source_db).unwrap();
        assert_eq!(log.events.len(), 1);
        assert_eq!(titles(&destination_db), ["v50", "v60", "future"]);
    }

    /// Entries without a history, or with an empty one, merge.
    #[test]
    fn test_merge_history_with_empty_histories() {
        for (dest_none, source_none) in [(true, true), (true, false), (false, true), (false, false)] {
            // (the destination's time, the source's time, the entry after the merge, its history)
            for (dest_secs, source_secs, current, filed) in
                [(100, 200, "src", "dest"), (300, 200, "dest", "src")]
            {
                let mut destination_db = create_test_database();
                let mut source_db = destination_db.clone();
                set_entry1(&mut destination_db, "dest", dest_secs, &[]);
                set_entry1(&mut source_db, "src", source_secs, &[]);
                if dest_none {
                    destination_db.entries.get_mut(&ENTRY1_ID).unwrap().history = None;
                }
                if source_none {
                    source_db.entries.get_mut(&ENTRY1_ID).unwrap().history = None;
                }

                destination_db.merge(&source_db).unwrap();
                assert_eq!(
                    destination_db.entry(ENTRY1_ID).unwrap().get(fields::TITLE),
                    Some(current)
                );
                assert_eq!(titles(&destination_db), [filed]);
            }
        }
    }

    /// History versions without a modification time are taken as the oldest, with a warning.
    #[test]
    fn test_merge_history_with_versions_without_a_time() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        set_entry1(&mut destination_db, "dest", 100, &[("v10", 10)]);
        set_entry1(&mut source_db, "src", 200, &[("v20", 20)]);
        let untimed = version(&destination_db, "untimed", None);
        destination_db
            .entries
            .get_mut(&ENTRY1_ID)
            .unwrap()
            .history
            .as_mut()
            .unwrap()
            .entries
            .insert(1, untimed);
        let untimed = version(&source_db, "source untimed", None);
        source_db
            .entries
            .get_mut(&ENTRY1_ID)
            .unwrap()
            .history
            .as_mut()
            .unwrap()
            .entries
            .push(untimed);

        let log = destination_db.merge(&source_db).unwrap();
        // two versions without a time, and two versions then at the same time that differ
        assert_eq!(log.warnings.len(), 3, "{:?}", log.warnings);
        assert_eq!(
            titles(&destination_db),
            ["untimed", "source untimed", "v10", "v20", "dest"]
        );
    }

    /// Merging applies the limits of the history of the destination, as any edit does, to the
    /// entries whose history it changed: the oldest versions go first.
    #[test]
    fn test_merge_applies_the_history_limits() {
        for (max_items, max_size, expected) in [
            (Some(2), None, vec!["v40", "dest"]),
            (Some(1), None, vec!["dest"]),
            // the version that lost is kept over the limit
            (Some(0), None, vec!["dest"]),
            // each version takes about 8 bytes ("Title" and its value): room for two
            (None, Some(20), vec!["v40", "dest"]),
            (Some(10), Some(1000), vec!["v10", "v20", "v30", "v40", "dest"]),
            (None, None, vec!["v10", "v20", "v30", "v40", "dest"]),
        ] {
            let mut destination_db = create_test_database();
            let mut source_db = destination_db.clone();
            destination_db.meta.history_max_items = max_items;
            destination_db.meta.history_max_size = max_size;
            set_entry1(&mut destination_db, "dest", 100, &[("v10", 10), ("v30", 30)]);
            set_entry1(&mut source_db, "src", 200, &[("v20", 20), ("v40", 40)]);

            destination_db.merge(&source_db).unwrap();
            assert_eq!(
                titles(&destination_db),
                expected,
                "limits {:?} {:?}",
                max_items,
                max_size
            );
            destination_db.assert_refs_consistent();
        }
    }

    /// An entry on both sides whose history is over the limits (it was kept over them by an
    /// earlier merge, or the limits were lowered) has them applied, though nothing is added to
    /// the history: the other direction of the merge would do so, and the two must agree.
    #[test]
    fn test_merge_applies_the_limits_to_a_history_that_is_over_them() {
        let mut destination_db = create_test_database();
        set_entry1(&mut destination_db, "dest", 100, &[("v10", 10), ("v30", 30)]);
        let mut source_db = destination_db.clone();
        destination_db.meta.history_max_items = Some(1);
        source_db.meta.history_max_items = Some(1);

        let mut other_way = source_db.clone();
        other_way.merge(&destination_db).unwrap();
        let log = destination_db.merge(&source_db).unwrap();
        assert_eq!(titles(&destination_db), ["v30"]);
        assert_eq!(titles(&other_way), ["v30"]);
        assert_eq!(log.events.len(), 1, "{:?}", log.events);
        let log = destination_db.merge(&source_db).unwrap();
        assert!(log.events.is_empty(), "{:?}", log.events);
    }

    /// A deterministic pseudo-random number generator: no dependency, the same cases every run.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self, below: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) % below
        }
    }

    /// Whether two versions are the same version: the same modification time, the same contents
    /// and the same times a file stores for a version, apart from the last access time and the
    /// usage count. (Written out here, apart from `version_digest`.)
    fn same_version(a: &Entry, b: &Entry) -> bool {
        let (ta, tb) = (&a.times, &b.times);
        ta.last_modification == tb.last_modification
            && ta.creation == tb.creation
            && ta.expiry == tb.expiry
            && ta.expires == tb.expires
            && ta.location_changed == tb.location_changed
            && a.fields == b.fields
            && a.autotype == b.autotype
            && a.tags == b.tags
            && a.custom_data == b.custom_data
            && a.icon == b.icon
            && a.fallback_icon_id == b.fallback_icon_id
            && a.foreground_color == b.foreground_color
            && a.background_color == b.background_color
            && a.override_url == b.override_url
            && a.quality_check == b.quality_check
            && a.attachments == b.attachments
    }

    /// Merging databases with histories that are in no order, have duplicates, versions without a
    /// time, versions newer than the entry and attachments and custom icons in all of them
    /// never panics, and what comes out has right back-references. When the entry is the same on
    /// both sides, its history is left exactly as it was. Otherwise the merged history is in
    /// order, has no two identical versions, and has every distinct version of either history.
    #[test]
    fn test_merge_history_random_histories() {
        // the clock is pinned (where it can be): nothing here may depend on the wall clock
        #[cfg(feature = "test_clock")]
        Times::set_test_clock(Some(at(20_000)));
        let mut base = create_test_database();
        let mut attachment_ids = Vec::new();
        let mut icon_ids = Vec::new();
        for i in 0..2u8 {
            let mut holder = base.entry_mut(ENTRY2_ID).unwrap();
            attachment_ids.push(
                holder
                    .add_attachment(format!("holder{}", i), crate::db::Value::unprotected(vec![i]))
                    .id(),
            );
            icon_ids.push(holder.set_icon_custom_new(vec![i]).id());
        }
        // only the last icon is the holder's: the other one is only used by history versions
        let attachment_ids = attachment_ids;
        let icon_ids = icon_ids;

        // what a merge takes as the time of a version, of the destination's entry, and of the
        // source's: a missing time is the epoch
        let version_time = |e: &Entry| e.times.last_modification.unwrap_or_else(Times::epoch);
        let normalized = |e: &Entry| {
            let mut e = e.clone();
            e.times.last_modification = Some(version_time(&e));
            e
        };

        let mut rng = Lcg(0x5eed);
        let mut unchanged_cases = 0;
        let mut distinct_total = 0;
        for _case in 0..600 {
            let mut dbs = [base.clone(), base.clone()];
            for db in dbs.iter_mut() {
                let count = rng.next(6);
                let mut versions = Vec::new();
                for _ in 0..count {
                    let time = if rng.next(8) == 0 {
                        None
                    } else {
                        Some(rng.next(8) as i64)
                    };
                    let title = ["a", "b", "c"][rng.next(3) as usize];
                    let mut v = version(db, title, time);
                    match rng.next(3) {
                        0 => {}
                        n => {
                            let id = attachment_ids[(n - 1) as usize];
                            v.attachments.insert("file".to_string(), id);
                        }
                    }
                    if rng.next(2) == 0 {
                        v.icon = Some(crate::db::Icon::Custom(icon_ids[rng.next(2) as usize]));
                    }
                    // what only some of the versions of a version differ in
                    v.times.expiry = at(rng.next(2) as i64);
                    v.times.expires = [None, Some(false), Some(true)][rng.next(3) as usize];
                    v.times.creation = Some(at(rng.next(2) as i64));
                    v.times.location_changed = Some(at(rng.next(2) as i64));
                    // and what does not matter
                    v.times.last_access = Some(at(rng.next(3) as i64));
                    v.times.usage_count = Some(rng.next(3) as usize);
                    versions.push(v);
                }
                let current_time = if rng.next(10) == 0 {
                    None
                } else {
                    Some(rng.next(10) as i64)
                };
                let current = version(db, ["a", "b", "c"][rng.next(3) as usize], current_time);
                let entry = db.entries.get_mut(&ENTRY1_ID).unwrap();
                entry.fields = current.fields;
                entry.times.last_modification = current.times.last_modification;
                entry.history = if rng.next(5) == 0 {
                    None
                } else {
                    Some(History { entries: versions })
                };

                db.remove_unused_attachments();
                db.assert_refs_consistent();
            }

            let [first, second] = dbs;
            // each one merged with the other, as the destination
            for (dest, source) in [(&first, &second), (&second, &first)] {
                let mut merged_db = dest.clone();
                merged_db.merge(source).unwrap();
                merged_db.assert_refs_consistent();

                let dest_entry = dest.entries.get(&ENTRY1_ID).unwrap();
                let source_entry = source.entries.get(&ENTRY1_ID).unwrap();
                let merged_entry = merged_db.entries.get(&ENTRY1_ID).unwrap();

                let dest_time = version_time(dest_entry);
                let source_time = version_time(source_entry);
                let same_entry =
                    dest_time == source_time && !have_entry_contents_diverged(dest_entry, source_entry);

                if same_entry {
                    // the same entry: only the histories are united
                    unchanged_cases += 1;
                    assert_eq!(merged_entry.fields, dest_entry.fields);
                    assert_eq!(
                        merged_entry.times.last_modification,
                        dest_entry.times.last_modification
                    );
                    continue;
                }

                // the current entry: the newer one, and the destination's when it is not clear
                let winner = if dest_time >= source_time {
                    dest_entry
                } else {
                    source_entry
                };
                assert_eq!(merged_entry.fields, winner.fields);
                assert_eq!(
                    merged_entry.times.last_modification,
                    winner.times.last_modification
                );

                let merged = merged_entry.history.clone().unwrap_or_default();
                // a history that the merge had nothing to add to is left as it is, in whatever
                // order it was; any other is put in order
                if dest_entry.history.as_ref() != Some(&merged) {
                    assert_history_ordered(&merged);
                }
                // no two versions are the same version
                for (i, a) in merged.entries.iter().enumerate() {
                    for b in &merged.entries[i + 1..] {
                        assert!(
                            !same_version(&normalized(a), &normalized(b)),
                            "a duplicate in {:?}",
                            titles(&merged_db)
                        );
                    }
                }
                // and none that is not the same as another is lost
                let inputs = [dest_entry, source_entry]
                    .iter()
                    .flat_map(|e| e.history.iter().flat_map(|h| h.entries.iter()))
                    .map(normalized)
                    .collect::<Vec<_>>();
                for input in &inputs {
                    distinct_total += 1;
                    assert!(
                        merged.entries.iter().any(|v| same_version(&normalized(v), input)),
                        "a version was lost: {:?} not in {:?}\ninput {:?}\nmerged {:#?}\ndest {:#?}\nsource {:#?}",
                        input.get(fields::TITLE),
                        merged
                            .entries
                            .iter()
                            .map(|v| v.get(fields::TITLE))
                            .collect::<Vec<_>>(),
                        input,
                        merged.entries.iter().map(|v| (v.get(fields::TITLE), &v.times, &v.attachments, &v.icon)).collect::<Vec<_>>(),
                        dest_entry.history.as_ref().map(|h| h.entries.iter().map(|v| (v.get(fields::TITLE), &v.times, &v.attachments, &v.icon)).collect::<Vec<_>>()),
                        source_entry.history.as_ref().map(|h| h.entries.iter().map(|v| (v.get(fields::TITLE), &v.times, &v.attachments, &v.icon)).collect::<Vec<_>>()),
                    );
                }
                // every version of the result is one of the inputs, or the entry that was replaced
                // (or the one that was not taken)
                let replaced = [normalized(dest_entry), normalized(source_entry)];
                for v in &merged.entries {
                    assert!(
                        inputs
                            .iter()
                            .chain(replaced.iter())
                            .any(|input| same_version(&normalized(v), input)),
                        "a version that nobody had: {:?}",
                        v.get(fields::TITLE)
                    );
                }
            }
        }
        // the cases were not all of the one kind
        assert!(unchanged_cases > 10, "{}", unchanged_cases);
        assert!(distinct_total > 1000, "{}", distinct_total);
    }

    // ---- Histories where versions differ in the times a file stores, and where they do not ----

    /// Make the history of ENTRY1 the given versions of it ("dest" at 100 is the entry).
    fn with_versions(db: &mut Database, title: &str, secs: i64, versions: Vec<Entry>) {
        set_entry1(db, title, secs, &[]);
        db.entries.get_mut(&ENTRY1_ID).unwrap().history = Some(History { entries: versions });
    }

    /// Two versions of the same modification time that differ in one thing a file stores, but
    /// not in the contents, are two versions; the ones that differ only in the last access time
    /// and the usage count are one.
    #[test]
    fn test_merge_history_keeps_versions_that_differ_in_the_times_a_file_stores() {
        type Change = fn(&mut Entry);
        let changes: [(&str, Change, bool); 7] = [
            ("expiry", |e| e.times.expiry = at(999), true),
            ("expires", |e| e.times.expires = Some(true), true),
            ("creation", |e| e.times.creation = Some(at(1)), true),
            (
                "location changed",
                |e| e.times.location_changed = Some(at(1)),
                true,
            ),
            ("contents", |e| e.tags.push("t".to_string()), true),
            ("last access", |e| e.times.last_access = Some(at(777)), false),
            ("usage count", |e| e.times.usage_count = Some(42), false),
        ];

        for (name, change, distinct) in changes {
            // within one history (the entry is replaced by the source's) and across the two
            for within in [true, false] {
                let mut destination_db = create_test_database();
                let mut source_db = destination_db.clone();
                set_entry1(&mut destination_db, "dest", 100, &[]);
                set_entry1(&mut source_db, "src", 200, &[]);
                let first = version(&destination_db, "v10", Some(10));
                let mut second = first.clone();
                change(&mut second);
                if within {
                    with_versions(
                        &mut destination_db,
                        "dest",
                        100,
                        vec![first.clone(), second.clone()],
                    );
                } else {
                    with_versions(&mut destination_db, "dest", 100, vec![first.clone()]);
                    with_versions(&mut source_db, "src", 200, vec![second.clone()]);
                }

                let destination_db_before = destination_db.clone();
                let log = destination_db.merge(&source_db).unwrap();
                let history = destination_db
                    .entries
                    .get(&ENTRY1_ID)
                    .unwrap()
                    .history
                    .clone()
                    .unwrap();
                // the versions, and the entry that was replaced
                let expected = if distinct { 3 } else { 2 };
                assert_eq!(history.entries.len(), expected, "{} (within: {})", name, within);
                if distinct && within {
                    assert_eq!(history.entries[0], first, "{} (within: {})", name, within);
                    assert_eq!(history.entries[1], second, "{} (within: {})", name, within);
                } else if distinct {
                    // from the two histories: in an order that does not depend on which one is
                    // the destination
                    assert!(history.entries[..2].contains(&first), "{}", name);
                    assert!(history.entries[..2].contains(&second), "{}", name);
                    let mut other = source_db.clone();
                    other.merge(&destination_db_before).unwrap();
                    assert_eq!(
                        other
                            .entries
                            .get(&ENTRY1_ID)
                            .unwrap()
                            .history
                            .as_ref()
                            .unwrap()
                            .entries[..2],
                        history.entries[..2],
                        "{}",
                        name
                    );
                } else {
                    assert_eq!(history.entries[0], first, "{} (within: {})", name, within);
                }
                // a version with other contents and the same time, from the other history, is
                // told of
                let warnings = if name == "contents" && !within { 1 } else { 0 };
                assert_eq!(log.warnings.len(), warnings, "{} {:?}", name, log.warnings);
                destination_db.assert_refs_consistent();

                // merging again changes nothing
                let again = destination_db.merge(&source_db).unwrap();
                assert_eq!(again.events.len(), 0, "{}", name);
                assert_eq!(
                    destination_db
                        .entries
                        .get(&ENTRY1_ID)
                        .unwrap()
                        .history
                        .as_ref()
                        .unwrap(),
                    &history,
                    "{}",
                    name
                );
            }
        }
    }

    /// The version that goes in the history because the entry is replaced, or is not taken, is
    /// the same as another one only when it is the same version in the sense above.
    #[test]
    fn test_merge_history_files_a_replaced_entry_that_differs_only_in_its_expiry() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        set_entry1(&mut destination_db, "dest", 100, &[]);
        set_entry1(&mut source_db, "src", 200, &[]);
        // the destination has a version like its current entry, apart from the expiry
        let mut like_current = version(&destination_db, "dest", Some(100));
        like_current.times.expiry = at(5);
        with_versions(&mut destination_db, "dest", 100, vec![like_current.clone()]);

        let log = destination_db.merge(&source_db).unwrap();
        assert_eq!(log.events.len(), 1);
        let history = destination_db
            .entries
            .get(&ENTRY1_ID)
            .unwrap()
            .history
            .clone()
            .unwrap();
        assert_eq!(history.entries.len(), 2);
        assert_eq!(history.entries[0], like_current);
        assert_eq!(history.entries[1].get(fields::TITLE), Some("dest"));
        assert_ne!(history.entries[1].times.expiry, like_current.times.expiry);
    }

    /// When the entry is the same on both sides the history of the destination is not touched:
    /// not put in order, not stripped of duplicates (not even of those that differ only in the
    /// expiry), and the versions without a time keep having none; the source's is not brought over.
    #[test]
    fn test_merge_leaves_the_history_alone_when_the_entry_is_unchanged() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        set_entry1(&mut destination_db, "same", 100, &[]);
        set_entry1(&mut source_db, "same", 100, &[]);

        let mut expiring = version(&destination_db, "v10", Some(10));
        expiring.times.expiry = at(999);
        let versions = vec![
            version(&destination_db, "future", Some(500)),
            version(&destination_db, "v10", Some(10)),
            expiring,
            version(&destination_db, "untimed", None),
            version(&destination_db, "v10", Some(10)),
            version(&destination_db, "v5", Some(5)),
        ];
        with_versions(&mut destination_db, "same", 100, versions);
        let longer = vec![version(&source_db, "v10", Some(10))];
        with_versions(&mut source_db, "same", 100, longer);
        let before = destination_db.clone();

        let log = destination_db.merge(&source_db).unwrap();
        assert_eq!(log.events.len(), 0);
        assert_eq!(log.warnings.len(), 0, "{:?}", log.warnings);
        assert_eq!(destination_db, before);
        assert!(destination_db
            .entries
            .get(&ENTRY1_ID)
            .unwrap()
            .history
            .as_ref()
            .unwrap()
            .entries[3]
            .times
            .last_modification
            .is_none());
    }

    /// Merging a database with a clone of itself leaves everything as it was, histories that are
    /// in no order, with duplicates and versions without a time included, and reports nothing.
    #[test]
    fn test_merge_with_a_clone_of_itself_changes_nothing() {
        let mut db = create_test_database();
        set_entry1(&mut db, "one", 100, &[]);
        let mut expiring = version(&db, "v10", Some(10));
        expiring.times.expiry = at(999);
        let mut with_attachment = version(&db, "v20", Some(20));
        with_attachment.times.last_access = Some(at(3));
        let versions = vec![
            version(&db, "future", Some(500)),
            version(&db, "v10", Some(10)),
            expiring,
            version(&db, "untimed", None),
            version(&db, "v10", Some(10)),
            with_attachment,
        ];
        with_versions(&mut db, "one", 100, versions);
        set_entry1(&mut db, "one", 100, &[]);
        let versions = vec![
            version(&db, "future", Some(500)),
            version(&db, "v10", Some(10)),
            version(&db, "untimed", None),
            version(&db, "v10", Some(10)),
            version(&db, "v20", Some(20)),
        ];
        with_versions(&mut db, "one", 100, versions);
        {
            let mut holder = db.entry_mut(ENTRY2_ID).unwrap();
            holder.add_attachment("a.bin", crate::db::Value::unprotected(vec![1, 2, 3]));
            holder.edit_tracking(|e| e.set_unprotected(fields::TITLE, "entry2 edited"));
            holder.set_icon_custom_new(vec![7]);
        }
        // the history of the second entry is turned into the order this library used to write
        db.entries
            .get_mut(&ENTRY2_ID)
            .unwrap()
            .history
            .as_mut()
            .unwrap()
            .entries
            .reverse();
        db.remove_unused_attachments();
        db.assert_refs_consistent();

        let before = db.clone();
        let log = db.merge(&before).unwrap();
        assert_eq!(log.events.len(), 0, "{:?}", log.events);
        assert_eq!(log.warnings.len(), 0, "{:?}", log.warnings);
        assert_eq!(db, before);
        db.assert_refs_consistent();
    }

    // ---- The back-references of custom icons after a merge ----

    /// A custom icon, with no back-references.
    fn custom_icon(id: CustomIconId, secs: i64, data: u8) -> CustomIcon {
        CustomIcon {
            id,
            entries: HashSet::new(),
            groups: HashSet::new(),
            name: None,
            last_modification_time: Some(at(secs)),
            data: vec![data],
        }
    }

    /// Everything a client can reach through an icon's back-references, as `entries(true)` and
    /// `groups()` give it: this panics when a reference is stale. Returns the titles of the
    /// entries and versions, and the names of the groups.
    fn walk_icon_users(db: &Database, id: CustomIconId) -> (Vec<String>, Vec<String>) {
        let icon = db.custom_icon(id).unwrap();
        let mut entries: Vec<String> = icon
            .entries(true)
            .map(|e| e.get(fields::TITLE).unwrap_or("").to_string())
            .collect();
        entries.sort();
        let mut groups: Vec<String> = icon.groups().map(|g| g.name.clone()).collect();
        groups.sort();
        (entries, groups)
    }

    fn icon_refs(db: &Database, id: CustomIconId) -> (HashSet<(EntryId, Option<usize>)>, HashSet<GroupId>) {
        let icon = db.custom_icons.get(&id).unwrap();
        (icon.entries.clone(), icon.groups.clone())
    }

    const ICON_X: CustomIconId = CustomIconId::from_uuid(uuid!("00000000-0000-0000-0000-0000000000a1"));
    const ICON_Y: CustomIconId = CustomIconId::from_uuid(uuid!("00000000-0000-0000-0000-0000000000a2"));

    /// The entry is the same on both sides, so the history of the destination stays; the source's
    /// is longer, and uses a newer version of the icon at positions 1 to 3, which it has
    /// back-references for. The destination's icon must not get those.
    #[test]
    fn test_merge_icon_from_a_longer_source_history_leaves_no_stale_references() {
        for dest_history_uses_icon in [false, true] {
            let mut destination_db = create_test_database();
            let mut source_db = destination_db.clone();
            for (db, secs) in [(&mut destination_db, 5), (&mut source_db, 50)] {
                db.custom_icons
                    .insert(ICON_X, custom_icon(ICON_X, secs, secs as u8));
            }

            let mut v10 = version(&destination_db, "v10", Some(10));
            if dest_history_uses_icon {
                v10.icon = Some(Icon::Custom(ICON_X));
            }
            with_versions(&mut destination_db, "same", 100, vec![v10.clone()]);
            destination_db.rebuild_icon_refs();

            let mut versions = vec![v10];
            for secs in [20, 30, 40] {
                let mut v = version(&source_db, &format!("v{}", secs), Some(secs));
                v.icon = Some(Icon::Custom(ICON_X));
                versions.push(v);
            }
            with_versions(&mut source_db, "same", 100, versions);
            source_db.rebuild_icon_refs();
            assert_eq!(
                icon_refs(&source_db, ICON_X).0.len(),
                3 + dest_history_uses_icon as usize
            );

            let log = destination_db.merge(&source_db).unwrap();
            // the icon is the source's, newer one
            assert_eq!(destination_db.custom_icons[&ICON_X].data, vec![50]);
            // the icon, and the histories united
            assert_eq!(log.events.len(), 2, "{:?}", log.events);
            assert_eq!(titles(&destination_db), ["v10", "v20", "v30", "v40"]);

            let mut expected: HashSet<_> =
                vec![(ENTRY1_ID, Some(1)), (ENTRY1_ID, Some(2)), (ENTRY1_ID, Some(3))]
                    .into_iter()
                    .collect();
            if dest_history_uses_icon {
                expected.insert((ENTRY1_ID, Some(0)));
            }
            assert_eq!(icon_refs(&destination_db, ICON_X), (expected, HashSet::new()));
            destination_db.assert_refs_consistent();
            let (users, _) = walk_icon_users(&destination_db, ICON_X);
            assert_eq!(users.len(), 3 + usize::from(dest_history_uses_icon));
        }
    }

    /// An icon that only history versions use, in a merge that changes the history: the sets are
    /// exactly what the merged database has.
    #[test]
    fn test_merge_icons_used_by_history_versions_only() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        for db in [&mut destination_db, &mut source_db] {
            db.custom_icons.insert(ICON_X, custom_icon(ICON_X, 5, 1));
            db.custom_icons.insert(ICON_Y, custom_icon(ICON_Y, 5, 2));
        }
        // the source's Y is newer, and it has more versions with icons than the destination
        source_db.custom_icons.insert(ICON_Y, custom_icon(ICON_Y, 60, 3));

        let with_icon = |db: &Database, title: &str, secs: i64, icon: CustomIconId| {
            let mut v = version(db, title, Some(secs));
            v.icon = Some(Icon::Custom(icon));
            v
        };
        let dest_versions = vec![
            with_icon(&destination_db, "d10", 10, ICON_X),
            with_icon(&destination_db, "d30", 30, ICON_Y),
        ];
        with_versions(&mut destination_db, "dest", 100, dest_versions);
        let source_versions = vec![
            with_icon(&source_db, "s20", 20, ICON_Y),
            with_icon(&source_db, "s25", 25, ICON_X),
            with_icon(&source_db, "s40", 40, ICON_Y),
        ];
        with_versions(&mut source_db, "src", 200, source_versions);
        destination_db.rebuild_icon_refs();
        source_db.rebuild_icon_refs();

        destination_db.merge(&source_db).unwrap();
        // d10 s20 s25 d30 s40 dest
        assert_eq!(
            titles(&destination_db),
            ["d10", "s20", "s25", "d30", "s40", "dest"]
        );
        assert_eq!(destination_db.custom_icons[&ICON_Y].data, vec![3]);
        destination_db.assert_refs_consistent();
        assert_eq!(
            icon_refs(&destination_db, ICON_X),
            (
                vec![(ENTRY1_ID, Some(0)), (ENTRY1_ID, Some(2))]
                    .into_iter()
                    .collect(),
                HashSet::new()
            )
        );
        assert_eq!(
            icon_refs(&destination_db, ICON_Y),
            (
                vec![(ENTRY1_ID, Some(1)), (ENTRY1_ID, Some(3)), (ENTRY1_ID, Some(4))]
                    .into_iter()
                    .collect(),
                HashSet::new()
            )
        );
        assert_eq!(walk_icon_users(&destination_db, ICON_X).0, ["d10", "s25"]);
        assert_eq!(walk_icon_users(&destination_db, ICON_Y).0, ["d30", "s20", "s40"]);

        // and the other way round, where the entry is then the same on both sides: the histories
        // are united, and the same
        source_db.merge(&destination_db).unwrap();
        source_db.assert_refs_consistent();
        assert_eq!(titles(&source_db), titles(&destination_db));
        assert_eq!(walk_icon_users(&source_db, ICON_X).0, ["d10", "s25"]);
        assert_eq!(walk_icon_users(&source_db, ICON_Y).0, ["d30", "s20", "s40"]);
    }

    /// Groups with custom icons: those the source's group says it has are not taken over when
    /// the group is not (a group that was deleted in the destination), and are right when it is.
    #[test]
    fn test_merge_icon_references_of_groups() {
        // a group of the source that the destination deleted, with a new icon of its own
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        let new_group = GroupId::from_uuid(uuid!("00000000-0000-0000-0000-0000000000b1"));
        source_db
            .root_mut()
            .add_group_with_id(new_group)
            .unwrap()
            .edit(|g| {
                g.name = "new".to_string();
                g.times.last_modification = Some(at(50));
                g.times.location_changed = Some(at(50));
            });
        source_db.custom_icons.insert(ICON_X, custom_icon(ICON_X, 50, 1));
        source_db.groups.get_mut(&new_group).unwrap().icon = Some(Icon::Custom(ICON_X));
        source_db.rebuild_icon_refs();
        assert_eq!(icon_refs(&source_db, ICON_X).1.len(), 1);
        destination_db
            .deleted_objects
            .insert(new_group.uuid(), Some(at(80)));

        destination_db.merge(&source_db).unwrap();
        assert!(destination_db.group(new_group).is_none());
        assert_eq!(destination_db.custom_icons[&ICON_X].data, vec![1]);
        assert_eq!(
            icon_refs(&destination_db, ICON_X),
            (HashSet::new(), HashSet::new())
        );
        assert_eq!(walk_icon_users(&destination_db, ICON_X), (vec![], vec![]));

        // a group both have, which the source changed to use a newer icon, and one the
        // destination changed: the destination's icon is the one that is used
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        for (db, secs) in [(&mut destination_db, 5), (&mut source_db, 50)] {
            db.custom_icons
                .insert(ICON_X, custom_icon(ICON_X, secs, secs as u8));
            db.custom_icons
                .insert(ICON_Y, custom_icon(ICON_Y, secs, secs as u8));
        }
        // GROUP1 is newer in the source, and uses X there; GROUP2 is newer in the destination
        source_db.groups.get_mut(&GROUP1_ID).unwrap().icon = Some(Icon::Custom(ICON_X));
        source_db
            .groups
            .get_mut(&GROUP1_ID)
            .unwrap()
            .times
            .last_modification = Some(at(70));
        destination_db
            .groups
            .get_mut(&GROUP1_ID)
            .unwrap()
            .times
            .last_modification = Some(at(10));
        source_db.groups.get_mut(&GROUP2_ID).unwrap().icon = Some(Icon::Custom(ICON_Y));
        source_db
            .groups
            .get_mut(&GROUP2_ID)
            .unwrap()
            .times
            .last_modification = Some(at(20));
        destination_db
            .groups
            .get_mut(&GROUP2_ID)
            .unwrap()
            .times
            .last_modification = Some(at(30));
        source_db.rebuild_icon_refs();
        destination_db.rebuild_icon_refs();

        destination_db.merge(&source_db).unwrap();
        assert_eq!(
            icon_refs(&destination_db, ICON_X),
            (HashSet::new(), vec![GROUP1_ID].into_iter().collect())
        );
        assert_eq!(
            icon_refs(&destination_db, ICON_Y),
            (HashSet::new(), HashSet::new())
        );
        assert_eq!(
            walk_icon_users(&destination_db, ICON_X),
            (vec![], vec!["group1".to_string()])
        );
        assert_eq!(walk_icon_users(&destination_db, ICON_Y), (vec![], vec![]));
    }

    /// Icons that are the same on both sides but for who uses them are not a divergence.
    #[test]
    fn test_merge_icons_with_other_users_are_not_diverged() {
        let mut destination_db = create_test_database();
        let mut source_db = destination_db.clone();
        for db in [&mut destination_db, &mut source_db] {
            db.custom_icons.insert(ICON_X, custom_icon(ICON_X, 5, 1));
        }
        source_db.groups.get_mut(&GROUP1_ID).unwrap().icon = Some(Icon::Custom(ICON_X));
        source_db
            .groups
            .get_mut(&GROUP1_ID)
            .unwrap()
            .times
            .last_modification = Some(at(70));
        destination_db
            .groups
            .get_mut(&GROUP1_ID)
            .unwrap()
            .times
            .last_modification = Some(at(10));
        source_db.rebuild_icon_refs();

        let log = destination_db.merge(&source_db).unwrap();
        assert_eq!(log.warnings.len(), 0, "{:?}", log.warnings);
    }

    /// Dropping the histories of the entries (as `kp-purge-history` does) and then calling
    /// `remove_unused_attachments` leaves every attachment and icon with the users that are left.
    #[test]
    fn test_purging_the_history_leaves_no_stale_references() {
        let mut db = create_test_database();
        db.custom_icons.insert(ICON_X, custom_icon(ICON_X, 5, 1));
        db.custom_icons.insert(ICON_Y, custom_icon(ICON_Y, 5, 2));
        db.groups.get_mut(&GROUP1_ID).unwrap().icon = Some(Icon::Custom(ICON_Y));
        {
            let mut holder = db.entry_mut(ENTRY1_ID).unwrap();
            holder.add_attachment("kept.bin", crate::db::Value::unprotected(vec![1]));
            holder.add_attachment("old.bin", crate::db::Value::unprotected(vec![2]));
        }
        // X is the icon of the entry, and Y of a group and of the history only
        db.entries.get_mut(&ENTRY1_ID).unwrap().icon = Some(Icon::Custom(ICON_X));
        let mut old = version(&db, "old", Some(10));
        old.icon = Some(Icon::Custom(ICON_Y));
        old.attachments.shift_remove("kept.bin");
        let mut older = version(&db, "older", Some(5));
        older.icon = Some(Icon::Custom(ICON_X));
        db.entries.get_mut(&ENTRY1_ID).unwrap().history = Some(History {
            entries: vec![older, old.clone(), old],
        });
        // "old.bin" is used by the history only
        db.entries
            .get_mut(&ENTRY1_ID)
            .unwrap()
            .attachments
            .shift_remove("old.bin");
        db.remove_unused_attachments();
        db.assert_refs_consistent();
        assert_eq!(icon_refs(&db, ICON_Y).0.len(), 2);
        assert_eq!(db.num_attachments(), 2);

        // what kp-purge-history does
        db.entries.get_mut(&ENTRY1_ID).unwrap().history = None;
        assert_eq!(db.remove_unused_attachments(), 1);
        db.assert_refs_consistent();
        assert_eq!(db.num_attachments(), 1);
        assert_eq!(
            icon_refs(&db, ICON_X),
            (vec![(ENTRY1_ID, None)].into_iter().collect(), HashSet::new())
        );
        assert_eq!(
            icon_refs(&db, ICON_Y),
            (HashSet::new(), vec![GROUP1_ID].into_iter().collect())
        );
        for id in [ICON_X, ICON_Y] {
            // no panic
            walk_icon_users(&db, id);
        }
        assert_eq!(walk_icon_users(&db, ICON_X), (vec!["entry1".to_string()], vec![]));
    }
}

#[cfg(test)]
#[path = "merge_rules_tests.rs"]
mod rules_tests;
