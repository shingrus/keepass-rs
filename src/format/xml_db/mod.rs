//! XML (de)serialization for KeePass databases.
//!
//! This module provides types that mirror the ones in `crate::db`, but are tailored to closely fit
//! the XML structure of KeePass databases for easy `#[derive(Serialize, Deserialize)]`.
//!
//! The nesting of groups is the exception: it is not (de)serialized with serde, which recurses
//! once per level, but read and written iteratively, with a stack on the heap (see
//! [`KeePassFile`]). Everything else, including every entry (and its history), is serde. Elements
//! are matched by their local name, as `quick_xml`'s serde does: `<kp:Group>` is a `Group`.
//!
//! See <https://keepass.info/help/download/KDBX_XML.xsd> for an XML schema.

pub mod custom_serde;
pub mod entry;
pub mod group;
pub mod meta;
mod protected;
pub mod tags;
pub mod times;
pub mod timestamp;

use serde::{Deserialize, Serialize, Serializer};

use base64::{engine::general_purpose as base64_engine, Engine as _};
use quick_xml::events::Event;
use std::{
    collections::{HashMap, HashSet},
    convert::TryFrom,
};
use thiserror::Error;
use uuid::Uuid;

#[cfg(feature = "save_kdbx4")]
use crate::db::DatabaseSaveError;
use crate::{
    crypt::ciphers::Cipher,
    db::{DatabaseFormatError, DatabaseOpenError, GroupId, Value},
    format::xml_db::{
        entry::{Entry, UnprotectError},
        group::Group,
        meta::Meta,
        timestamp::{cs_opt_timestamp, Timestamp},
    },
    limits::OpenLimits,
};

pub fn parse_xml(
    data: &[u8],
    header_attachments: &[Value<Vec<u8>>],
    inner_decryptor: &mut dyn Cipher,
    limits: &OpenLimits,
) -> Result<crate::db::Database, ParseXmlError> {
    // Reading, converting and writing the groups do not use the stack for the nesting (see
    // `KeePassFile`), but what is built from them does: whatever an application does with the tree
    // recurses once per level, and an overflow of the stack aborts the process. Entries do recurse
    // (through their histories, in serde). So look at the nesting first, in a single pass that
    // counts the levels with a number and not with the stack, before any of that runs.
    check_nesting(data, limits.max_group_depth)?;

    let data = protected::unprotect_xml(data, inner_decryptor)?;
    let kdbx = read_document(data.as_slice())?;
    kdbx.xml_to_db(header_attachments, limits)
}

/// How deeply `<Entry>` elements may be nested: an entry holds its history, and that holds
/// entries (which may not have a history of their own, but are read as if they could)
const MAX_ENTRY_NESTING: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Nested {
    Group,
    Entry,
    Other,
}

/// Check that groups (and entries) are not nested more deeply than allowed, in a single pass over
/// the document and without deserializing anything
///
/// The root group is level 1, as in [`OpenLimits::max_group_depth`].
fn check_nesting(xml: &[u8], max_group_depth: usize) -> Result<(), ParseXmlError> {
    // The reader skips a byte order mark.
    let xml = xml.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml);

    let mut reader = quick_xml::Reader::from_reader(xml);

    // the kind of every element that is open now, and how many of them are groups and entries
    let mut open: Vec<Nested> = Vec::new();
    let mut groups = 0usize;
    let mut entries = 0usize;

    // `Start` and `Empty` are checked in the same way, only a `Start` stays open
    let check = |name: &str, groups: usize, entries: usize| -> Result<Nested, ParseXmlError> {
        match name {
            "Group" if groups >= max_group_depth => Err(ParseXmlError::GroupNestingTooDeep {
                limit: max_group_depth,
            }),
            "Group" => Ok(Nested::Group),
            "Entry" if entries >= MAX_ENTRY_NESTING => Err(ParseXmlError::EntryNestingTooDeep {
                limit: MAX_ENTRY_NESTING,
            }),
            "Entry" => Ok(Nested::Entry),
            _ => Ok(Nested::Other),
        }
    };

    loop {
        match reader.read_event().map_err(quick_xml::DeError::from)? {
            Event::Start(element) => {
                let nested = check(element.local_name().into_inner(), groups, entries)?;
                match nested {
                    Nested::Group => groups += 1,
                    Nested::Entry => entries += 1,
                    Nested::Other => {}
                }
                open.push(nested);
            }
            Event::Empty(element) => {
                check(element.local_name().into_inner(), groups, entries)?;
            }
            Event::End(_) => match open.pop() {
                Some(Nested::Group) => groups = groups.saturating_sub(1),
                Some(Nested::Entry) => entries = entries.saturating_sub(1),
                _ => {}
            },
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
}

/// Errors that can occur during parsing of the inner XML database of a KDBX file
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ParseXmlError {
    /// Errors related to XML deserialization or serialization.
    #[error("Error parsing XML inside KDBX: {0}")]
    Xml(#[from] quick_xml::DeError),

    /// Errors related to unprotecting entries, such as decryption failures or unsupported
    /// encryption methods.
    #[error("Error unprotecting entry: {0}")]
    Unprotect(#[from] UnprotectError),

    /// Two attachments have the same ID, in the inner header and `Meta/Binaries` or twice in
    /// `Meta/Binaries`.
    #[error("Attachment ID {0} is used more than once")]
    DuplicateAttachmentId(usize),

    /// Groups are nested more deeply than [`OpenLimits::max_group_depth`] allows
    ///
    /// Opening a database returns this as [`DatabaseOpenError::GroupNestingTooDeep`].
    #[error("Groups are nested more deeply than the limit of {limit} levels")]
    GroupNestingTooDeep {
        /// The limit that was exceeded
        limit: usize,
    },

    /// Entries (that is, the versions in an entry's history) are nested more deeply than a
    /// file can legitimately do
    #[error("Entries are nested more deeply than the limit of {limit} levels")]
    EntryNestingTooDeep {
        /// The limit that was exceeded
        limit: usize,
    },

    /// Compressed data in the XML (an attachment) is larger than
    /// [`OpenLimits::max_decompressed_size`] allows
    ///
    /// Opening a database returns this as [`DatabaseOpenError::DecompressedTooLarge`].
    #[error("The decompressed data is larger than the limit of {limit} bytes")]
    DecompressedTooLarge {
        /// The limit that was exceeded
        limit: u64,
    },
}

impl ParseXmlError {
    /// The error that opening a database returns for this error: the limits that apply to every
    /// format are variants of [`DatabaseOpenError`], everything else is a format error, wrapped
    /// by `wrap` for the format that was parsed.
    pub(crate) fn into_open_error(
        self,
        wrap: impl FnOnce(ParseXmlError) -> DatabaseFormatError,
    ) -> DatabaseOpenError {
        match self {
            ParseXmlError::GroupNestingTooDeep { limit } => DatabaseOpenError::GroupNestingTooDeep { limit },
            ParseXmlError::DecompressedTooLarge { limit } => DatabaseOpenError::DecompressedTooLarge { limit },
            other => DatabaseOpenError::Format(wrap(other)),
        }
    }
}

#[cfg(feature = "save_kdbx4")]
#[allow(clippy::type_complexity)]
pub fn to_xml(
    db: &crate::db::Database,
    inner_encryptor: &mut dyn Cipher,
) -> Result<(Vec<u8>, Vec<crate::db::Value<Vec<u8>>>), DatabaseSaveError> {
    // The file refers to attachments by their position in the inner header,
    // so the IDs must run 0..n; removing an attachment leaves a gap.
    let renumbered;
    let db = if db.has_dense_attachment_ids() {
        db
    } else {
        renumbered = db.with_dense_attachment_ids();
        &renumbered
    };
    let xml = write_document(db, inner_encryptor)?;

    let mut attachments: Vec<(usize, Value<Vec<u8>>)> = db
        .attachments
        .iter()
        .map(|(id, attachment)| (id.id(), attachment.data.clone()))
        .collect();

    attachments.sort_by_key(|(id, _)| *id);

    let attachments = attachments.into_iter().map(|(_, data)| data).collect();

    Ok((xml, attachments))
}

/// The parts of a KeePass XML document
///
/// Groups nest as deeply as a file wants and (de)serializing them recursively would use stack for
/// every level, which a crafted file can use to overflow the stack and abort the process.
/// So the document is read and written part by part: [`Meta`], the entries and the fields of each
/// group, and [`DeletedObjects`] are (de)serialized as they are, but the nesting of the groups
/// is handled here, with a stack on the heap. See [`read_document`] and [`write_document`].
#[derive(Debug)]
struct KeePassFile {
    meta: Meta,

    /// The groups of the document, parents before their children, the root group first
    groups: Vec<FlatGroup>,

    deleted_objects: Option<DeletedObjects>,
}

/// A group with its entries, but not its subgroups: they come after it in the list of groups
#[derive(Debug)]
struct FlatGroup {
    /// The index of the parent group in the list of groups, `None` for the root group
    parent: Option<usize>,
    group: Group,
    entries: Vec<Entry>,
}

/// A group that is being read: its leaf elements are collected as XML until it ends
struct OpenGroup {
    index: usize,
    parent: Option<usize>,
    /// The elements of the group that are neither groups nor entries
    fields: Vec<u8>,
    entries: Vec<Entry>,
}

fn xml_error(e: quick_xml::Error) -> ParseXmlError {
    ParseXmlError::Xml(quick_xml::DeError::from(e))
}

fn custom_xml_error(message: &str) -> ParseXmlError {
    ParseXmlError::Xml(<quick_xml::DeError as serde::de::Error>::custom(message))
}

/// The bytes of the XML between two positions of the reader
fn span(xml: &[u8], start: u64, end: u64) -> Result<&[u8], ParseXmlError> {
    usize::try_from(start)
        .ok()
        .zip(usize::try_from(end).ok())
        .and_then(|(start, end)| xml.get(start..end))
        .ok_or_else(|| custom_xml_error("the XML element is out of bounds"))
}

/// The element that a `Start` or `Empty` event begins, as XML, from the start of the event to the
/// end of the element
fn element<'a>(
    reader: &mut quick_xml::Reader<&'a [u8]>,
    xml: &'a [u8],
    start: u64,
    event: &Event<'_>,
) -> Result<&'a [u8], ParseXmlError> {
    if let Event::Start(e) = event {
        reader.read_to_end(e.name()).map_err(xml_error)?;
    }
    span(xml, start, reader.buffer_position())
}

/// Read the XML document of a database, with its protected values already decrypted
///
/// This is `quick_xml::de::from_reader` for the whole document, except that the groups are not
/// deserialized recursively: see [`KeePassFile`]. A document is accepted if (and with the errors
/// with which) it was when it was deserialized as a whole, unless noted: elements that are not
/// known in a group are ignored.
fn read_document(xml: &[u8]) -> Result<KeePassFile, ParseXmlError> {
    let mut reader = quick_xml::Reader::from_reader(xml);

    let mut meta: Option<Meta> = None;
    let mut deleted_objects: Option<DeletedObjects> = None;
    let mut saw_root = false;
    // the groups in the order in which they begin; a group is `None` until it ends
    let mut groups: Vec<Option<FlatGroup>> = Vec::new();

    // the groups that are open now
    let mut open: Vec<OpenGroup> = Vec::new();

    // Where the reader is: 0 before the document element, 1 in it, 2 in the `Root` element
    // (and in the groups, if any are open)
    let mut level = 0;

    loop {
        let start = reader.buffer_position();
        let event = reader.read_event().map_err(xml_error)?;

        if matches!(event, Event::Eof) {
            if level == 0 {
                return Err(custom_xml_error("the document is empty"));
            }
            return Err(ParseXmlError::Xml(quick_xml::DeError::UnexpectedEof));
        }

        let (name, is_element) = match &event {
            // the local name, as `quick_xml`'s serde matches it: `<kp:Group>` is a `Group`
            Event::Start(e) | Event::Empty(e) => (e.local_name().into_inner().to_owned(), true),
            _ => (String::new(), false),
        };
        let is_group = is_element && name == "Group";

        if level == 0 {
            if is_element {
                level = 1;
                if matches!(event, Event::Empty(_)) {
                    break;
                }
            }
            continue;
        }

        if !open.is_empty() {
            // in a group
            match event {
                Event::End(_) => {
                    if let Some(finished) = open.pop() {
                        finish_group(finished, &mut groups)?;
                    }
                }
                Event::Start(_) | Event::Empty(_) if is_group => {
                    let parent = open.last().map(|o| o.index);
                    let empty = matches!(event, Event::Empty(_));
                    open.push(begin_group(&mut groups, parent));
                    if empty {
                        if let Some(finished) = open.pop() {
                            finish_group(finished, &mut groups)?;
                        }
                    }
                }
                Event::Start(_) | Event::Empty(_) => {
                    let bytes = element(&mut reader, xml, start, &event)?;
                    if let Some(group) = open.last_mut() {
                        if name == "Entry" {
                            group.entries.push(quick_xml::de::from_reader(bytes)?);
                        } else {
                            group.fields.extend_from_slice(bytes);
                        }
                    }
                }
                _ => {}
            }
            continue;
        }

        if level == 1 {
            match event {
                Event::End(_) => break,
                Event::Start(_) | Event::Empty(_) => match name.as_str() {
                    "Meta" => {
                        let bytes = element(&mut reader, xml, start, &event)?;
                        if meta.replace(quick_xml::de::from_reader(bytes)?).is_some() {
                            return Err(custom_xml_error("duplicate field `Meta`"));
                        }
                    }
                    "Root" => {
                        if std::mem::replace(&mut saw_root, true) {
                            return Err(custom_xml_error("duplicate field `Root`"));
                        }
                        if matches!(event, Event::Start(_)) {
                            level = 2;
                        }
                    }
                    _ => {
                        element(&mut reader, xml, start, &event)?;
                    }
                },
                _ => {}
            }
            continue;
        }

        // in the `Root` element, outside of groups
        match event {
            Event::End(_) => level = 1,
            Event::Start(_) | Event::Empty(_) if is_group => {
                if !groups.is_empty() {
                    return Err(custom_xml_error("duplicate field `Group`"));
                }
                open.push(begin_group(&mut groups, None));
                if matches!(event, Event::Empty(_)) {
                    if let Some(finished) = open.pop() {
                        finish_group(finished, &mut groups)?;
                    }
                }
            }
            Event::Start(_) | Event::Empty(_) if name == "DeletedObjects" => {
                let bytes = element(&mut reader, xml, start, &event)?;
                if deleted_objects
                    .replace(quick_xml::de::from_reader(bytes)?)
                    .is_some()
                {
                    return Err(custom_xml_error("duplicate field `DeletedObjects`"));
                }
            }
            Event::Start(_) | Event::Empty(_) => {
                element(&mut reader, xml, start, &event)?;
            }
            _ => {}
        }
    }

    let meta = meta.ok_or_else(|| custom_xml_error("missing field `Meta`"))?;
    if !saw_root {
        return Err(custom_xml_error("missing field `Root`"));
    }
    let groups = groups
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .filter(|groups| !groups.is_empty())
        .ok_or_else(|| custom_xml_error("missing field `Group`"))?;

    Ok(KeePassFile {
        meta,
        groups,
        deleted_objects,
    })
}

/// A group begins: it takes its place in the list of groups
fn begin_group(groups: &mut Vec<Option<FlatGroup>>, parent: Option<usize>) -> OpenGroup {
    groups.push(None);

    OpenGroup {
        index: groups.len() - 1,
        parent,
        fields: b"<Group>".to_vec(),
        entries: Vec::new(),
    }
}

/// A group ends: its own fields are deserialized, and it is complete
fn finish_group(mut finished: OpenGroup, groups: &mut [Option<FlatGroup>]) -> Result<(), ParseXmlError> {
    finished.fields.extend_from_slice(b"</Group>");

    let group: Group = quick_xml::de::from_reader(finished.fields.as_slice())?;

    if let Some(slot) = groups.get_mut(finished.index) {
        *slot = Some(FlatGroup {
            parent: finished.parent,
            group,
            entries: finished.entries,
        });
    }

    Ok(())
}

impl KeePassFile {
    /// Convert from XML representation, with its protected values already decrypted, to database
    /// representation.
    fn xml_to_db(
        mut self,
        header_attachments: &[Value<Vec<u8>>],
        limits: &OpenLimits,
    ) -> Result<crate::db::Database, ParseXmlError> {
        let root_uuid = self
            .groups
            .first()
            .map(|g| g.group.uuid.0)
            .ok_or_else(|| custom_xml_error("missing field `Group`"))?;
        let mut db = crate::db::Database::new_with_root_id(GroupId::from_uuid(root_uuid));

        let mut attachments = HashMap::new();

        // convert header attachments (KDBX4-style) to database attachments
        for (i, header_attachment) in header_attachments.iter().enumerate() {
            let attachment = crate::db::Attachment {
                id: crate::db::AttachmentId::new(i),
                entries: HashSet::new(),
                data: header_attachment.clone(),
            };
            attachments.insert(attachment.id, attachment);
        }

        // convert XML attachments (KDBX3-style) to database attachments; together they may not
        // decompress to more than the limit
        let mut decompression_budget = limits.max_decompressed_size;
        if let Some(binaries) = self.meta.binaries.take() {
            for binary in binaries.binaries {
                // Entries point at the pool by the ID attribute (`<Value Ref="N"/>`),
                // so the attachment has to keep that ID.
                let id = crate::db::AttachmentId::new(binary.id);
                if attachments.contains_key(&id) {
                    return Err(ParseXmlError::DuplicateAttachmentId(binary.id));
                }
                let data = binary.xml_to_db(&mut decompression_budget)?;

                attachments.insert(
                    id,
                    crate::db::Attachment {
                        id,
                        entries: HashSet::new(),
                        data,
                    },
                );
            }
        }

        let custom_icons = self
            .meta
            .custom_icons
            .take()
            .map(|ci| {
                ci.icons
                    .into_iter()
                    .map(|icon| {
                        let ci: crate::db::CustomIcon = icon.into();
                        (ci.id, ci)
                    })
                    .collect()
            })
            .unwrap_or_default();

        db.meta = self.meta.into();

        db.deleted_objects = self
            .deleted_objects
            .map(|del_objs| {
                del_objs
                    .objects
                    .into_iter()
                    .map(|obj| (obj.uuid.0, obj.deletion_time.map(|ts| ts.time)))
                    .collect()
            })
            .unwrap_or_default();

        // the groups come with their parents first
        let mut group_ids: Vec<GroupId> = Vec::with_capacity(self.groups.len());
        for flat in self.groups {
            let id = GroupId::from_uuid(flat.group.uuid.0);

            if let Some(parent_id) = flat.parent.and_then(|parent| group_ids.get(parent).copied()) {
                if let Some(mut parent) = db.group_mut(parent_id) {
                    parent.add_group_with_id(id).map_err(UnprotectError::from)?;
                }
            }
            group_ids.push(id);

            let Some(mut target) = db.group_mut(id) else {
                continue;
            };
            flat.group.xml_to_db_header(&mut target, &custom_icons);

            for entry in flat.entries {
                let entry_id = crate::db::EntryId::from_uuid(entry.uuid.0);
                let new_entry = target.add_entry_with_id(entry_id).map_err(UnprotectError::from)?;
                entry.xml_to_db_handle(new_entry, &attachments, &custom_icons)?;
            }
        }

        db.attachments = attachments;
        db.custom_icons = custom_icons;

        // Populate Attachment back-reference sets from the entries that refer to them, current
        // versions and history alike. Without them, removing an attachment from one version
        // would drop the data every other version and entry still uses.
        let entry_ids: Vec<crate::db::EntryId> = db.entries.keys().copied().collect();
        for entry_id in entry_ids {
            let attachment_ids = db.entry_attachment_ids(entry_id);
            db.sync_attachment_refs(entry_id, attachment_ids);
        }

        // Re-populate CustomIcon back-reference sets.
        //
        // The XML parser creates CustomIcon values with empty `entries` and `groups` sets
        // because icon data and entry/group data live in separate parts of the XML file.
        // They are reconstructed here from the icon fields that were already set on each
        // entry (its history included) and group during xml_to_db_handle.
        db.rebuild_icon_refs();

        Ok(db)
    }
}

/// Whether XML 1.0 can hold the character: a tab, a line feed, a carriage return, and everything
/// from U+0020 up, except the noncharacters U+FFFE and U+FFFF (the surrogates are not characters
/// of a Rust string).
#[cfg(feature = "save_kdbx4")]
pub(crate) fn is_xml10_char(c: char) -> bool {
    !matches!(c, '\u{0}'..='\u{8}' | '\u{B}' | '\u{C}' | '\u{E}'..='\u{1F}' | '\u{FFFE}' | '\u{FFFF}')
}

/// The text without the characters XML 1.0 cannot hold: U+0000 to U+0008, U+000B, U+000C,
/// U+000E to U+001F, U+FFFE and U+FFFF.
///
/// A document with one of them is not well-formed, and KeePassXC refuses to open it ("XML error"),
/// so a writer has to leave them out, as KeePassXC does when it writes a file. This borrows the
/// text when there is nothing to remove.
#[cfg(feature = "save_kdbx4")]
pub(crate) fn strip_invalid_xml_chars(text: &str) -> std::borrow::Cow<'_, str> {
    if text.chars().all(is_xml10_char) {
        std::borrow::Cow::Borrowed(text)
    } else {
        std::borrow::Cow::Owned(text.chars().filter(|c| is_xml10_char(*c)).collect())
    }
}

/// Serialize a part of the document to XML, the way every part of it is written (the whole
/// document is written with this and nothing else), without the characters XML 1.0 cannot hold
/// in any text or attribute value (see [`strip_invalid_xml_chars`]).
///
/// Protected values are not affected: they are encrypted and base64-encoded before they get here,
/// so the XML holds only base64, and the text itself is not part of the XML. A client reads the
/// text back from the decrypted bytes, not from XML, so it keeps every character.
///
/// The markup that serialization adds has none of these characters, and the characters of an
/// element name or an attribute name cannot be any of them either, so removing them from the
/// serialized text removes them from the values and from nothing else. The text is serialized as
/// it is when it has none.
#[cfg(feature = "save_kdbx4")]
fn to_xml_string<T: Serialize + ?Sized>(root: &str, value: &T) -> Result<String, quick_xml::SeError> {
    let xml = quick_xml::se::to_string_with_root(root, value)?;
    let stripped = match strip_invalid_xml_chars(&xml) {
        std::borrow::Cow::Borrowed(_) => None,
        std::borrow::Cow::Owned(stripped) => Some(stripped),
    };
    Ok(stripped.unwrap_or(xml))
}

/// A group that is being written: what is left to write of it
#[cfg(feature = "save_kdbx4")]
struct WritingGroup<'a> {
    /// The end of the group, from where the entries and groups in it are not written yet
    end: String,
    groups: std::vec::IntoIter<GroupId>,
    entries: std::vec::IntoIter<crate::db::EntryId>,
    database: &'a crate::db::Database,
}

/// Write the XML document of a database, with its protected values encrypted
///
/// The result is what `quick_xml::se::to_string_with_root("KeePassFile", ..)` gives for the whole
/// document, but the groups are not serialized recursively: see [`KeePassFile`]. The protected
/// values are encrypted with a key stream, in the order in which the entries are in the
/// document.
#[cfg(feature = "save_kdbx4")]
fn write_document(
    db: &crate::db::Database,
    inner_cipher: &mut dyn Cipher,
) -> Result<Vec<u8>, DatabaseSaveError> {
    use crate::format::xml_db::meta::Icon;

    let mut meta: Meta = db.meta.clone().into();
    meta.custom_icons.get_or_insert_default().icons =
        db.custom_icons.values().cloned().map(Icon::from).collect();

    let mut out = Vec::new();
    out.extend_from_slice(b"<KeePassFile>");
    out.extend_from_slice(to_xml_string("Meta", &meta)?.as_bytes());
    out.extend_from_slice(b"<Root>");

    // The tree of groups, with a stack on the heap instead of one that has a frame for every
    // level. A group has its subgroups first, then its entries.
    let mut writing: Vec<WritingGroup<'_>> = Vec::new();
    let mut next_group = Some(db.root());
    loop {
        if let Some(group) = next_group.take() {
            let xml = to_xml_string("Group", &Group::db_to_xml_header(&group))?;

            // The fields of a group come before the groups and entries in it, except for the
            // previous parent group, which comes last.
            let split = if xml.ends_with("</PreviousParentGroup></Group>") {
                xml.rfind("<PreviousParentGroup>")
            } else {
                xml.len().checked_sub("</Group>".len())
            };
            let (start, end) = split
                .and_then(|at| xml.split_at_checked(at))
                .unwrap_or((&xml, ""));

            out.extend_from_slice(start.as_bytes());
            writing.push(WritingGroup {
                end: end.to_string(),
                groups: group.group_ids().collect::<Vec<_>>().into_iter(),
                entries: group.entry_ids().collect::<Vec<_>>().into_iter(),
                database: db,
            });
            continue;
        }

        let Some(current) = writing.last_mut() else {
            break;
        };

        if let Some(id) = current.groups.next() {
            next_group = current.database.group(id);
        } else if let Some(id) = current.entries.next() {
            if let Some(entry) = current.database.entry(id) {
                let entry = Entry::db_to_xml(entry, inner_cipher)?;
                out.extend_from_slice(to_xml_string("Entry", &entry)?.as_bytes());
            }
        } else {
            out.extend_from_slice(current.end.as_bytes());
            writing.pop();
        }
    }

    if db.deleted_objects.is_empty() {
        // as an absent optional value is written
        out.extend_from_slice(b"<DeletedObjects/>");
    } else {
        let deleted_objects = DeletedObjects {
            objects: db
                .deleted_objects
                .iter()
                .map(|(uuid, deletion_time)| DeletedObject {
                    uuid: UUID(*uuid),
                    deletion_time: deletion_time.map(Timestamp::from),
                })
                .collect(),
        };
        out.extend_from_slice(to_xml_string("DeletedObjects", &deleted_objects)?.as_bytes());
    }

    out.extend_from_slice(b"</Root></KeePassFile>");

    Ok(out)
}

/// A UUID deserialized from a Base64 string.
#[allow(clippy::upper_case_acronyms)] // Keep the name consistent with KeePass XML schema
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct UUID(Uuid);

impl<'de> Deserialize<'de> for UUID {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let input = String::deserialize(deserializer)?;

        let v = base64_engine::STANDARD
            .decode(input)
            .map_err(serde::de::Error::custom)?;

        let uuid = Uuid::from_slice(&v).map_err(serde::de::Error::custom)?;
        Ok(UUID(uuid))
    }
}

impl Serialize for UUID {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let b64 = base64_engine::STANDARD.encode(self.0.as_bytes());
        serializer.serialize_str(&b64)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeletedObjects {
    #[serde(default, rename = "DeletedObject")]
    pub objects: Vec<DeletedObject>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeletedObject {
    #[serde(rename = "UUID")]
    uuid: UUID,

    #[serde(
        default,
        rename = "DeletionTime",
        alias = "deletion_time",
        with = "cs_opt_timestamp"
    )]
    deletion_time: Option<Timestamp>,
}

#[allow(clippy::unwrap_used)]
#[cfg(test)]
mod tests {

    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Test<T>(T);

    #[test]
    fn test_deserialize_uuid() {
        let uuid_str = "AAECAwQFBgcICQoLDA0ODw==";
        let uuid: UUID = quick_xml::de::from_str(uuid_str).unwrap();
        assert_eq!(
            uuid.0.as_bytes(),
            &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]
        );
    }

    #[test]
    fn test_serialize_uuid() {
        let uuid = UUID(Uuid::from_bytes([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ]));
        let serialized = quick_xml::se::to_string(&Test(uuid)).unwrap();
        assert_eq!(serialized, "<Test>AAECAwQFBgcICQoLDA0ODw==</Test>");
    }

    #[test]
    fn test_serialize_deleted_object_deletion_time() {
        let deleted_object = DeletedObject {
            uuid: UUID(Uuid::nil()),
            deletion_time: Some(Timestamp::new_iso8601(
                chrono::NaiveDateTime::parse_from_str("2026-08-15T12:34:56", "%Y-%m-%dT%H:%M:%S").unwrap(),
            )),
        };

        let serialized = quick_xml::se::to_string_with_root("DeletedObject", &deleted_object).unwrap();

        assert!(serialized.contains("<DeletionTime>"));
        assert!(!serialized.contains("<deletion_time>"));
    }

    fn parse_binaries(
        binaries: &str,
        header_attachments: &[Value<Vec<u8>>],
    ) -> Result<crate::db::Database, ParseXmlError> {
        let xml = format!(
            "<KeePassFile><Meta><Binaries>{binaries}</Binaries></Meta><Root><Group>\
             <UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID><Name></Name></Group></Root></KeePassFile>"
        );
        let mut cipher = crate::config::InnerCipherConfig::Plain.get_cipher(&[]).unwrap();
        parse_xml(
            xml.as_bytes(),
            header_attachments,
            &mut *cipher,
            &OpenLimits::default(),
        )
    }

    #[test]
    fn attachment_ids_are_unique() {
        let header = [Value::unprotected(b"header".to_vec())];

        // "eG1s" is "xml"
        let res = parse_binaries(r#"<Binary ID="0">eG1s</Binary>"#, &header);
        assert!(matches!(res, Err(ParseXmlError::DuplicateAttachmentId(0))));

        let res = parse_binaries(r#"<Binary ID="1">eG1s</Binary><Binary ID="1">eG1s</Binary>"#, &[]);
        assert!(matches!(res, Err(ParseXmlError::DuplicateAttachmentId(1))));

        let db = parse_binaries(r#"<Binary ID="1">eG1s</Binary>"#, &header).unwrap();
        let data = |id| {
            db.attachments
                .get(&crate::db::AttachmentId::new(id))
                .map(|a| a.data.get().clone())
        };
        assert_eq!(data(0), Some(b"header".to_vec()));
        assert_eq!(data(1), Some(b"xml".to_vec()));
    }

    /// The protected values of a file are encrypted with one key stream, in the order they have in
    /// the document. pykeepass adds new fields to the end of `<Entry>`, after `<History>`.
    #[test]
    fn protected_values_are_decrypted_in_document_order() {
        let cipher = || {
            crate::config::InnerCipherConfig::ChaCha20
                .get_cipher(b"key")
                .unwrap()
        };

        let mut encryptor = cipher();
        // decrypting and encrypting are the same for a stream cipher
        let mut protect =
            |value: &str| base64_engine::STANDARD.encode(encryptor.decrypt(value.as_bytes()).unwrap());

        let xml = format!(
            r#"<KeePassFile><Meta></Meta><Root><Group>
                <UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID><Name></Name>
                <Entry>
                    <UUID>AAECAwQFBgcICQoLDA0ODw==</UUID>
                    <String><Key>PIN</Key><Value Protected="True">{}</Value></String>
                    <History><Entry>
                        <UUID>AAECAwQFBgcICQoLDA0ODw==</UUID>
                        <String><Key>Password</Key><Value Protected="True">{}</Value></String>
                    </Entry></History>
                    <String><Key>Empty</Key><Value Protected="True"/></String>
                    <Unknown Protected="True">{}</Unknown>
                    <String><Key>Password</Key><Value Protected="True">{}</Value></String>
                </Entry>
            </Group></Root></KeePassFile>"#,
            protect("1234"),
            protect("old password"),
            protect("not read"),
            protect("new password"),
        );

        // with and without a byte order mark
        for xml in [xml.clone(), format!("\u{feff}{xml}")] {
            let db = parse_xml(xml.as_bytes(), &[], &mut *cipher(), &OpenLimits::default()).unwrap();
            let entry = db.entries.values().next().unwrap();

            assert_eq!(entry.get("PIN"), Some("1234"));
            assert_eq!(entry.get("Empty"), Some(""));
            assert_eq!(entry.get("Password"), Some("new password"));
            assert!(entry.fields.get("Password").unwrap().is_protected());

            let old = &entry.history.as_ref().unwrap().entries[0];
            assert_eq!(old.get("Password"), Some("old password"));
        }
    }

    #[test]
    fn test_deserialize_legacy_deleted_object_deletion_time() {
        let deleted_object: DeletedObject = quick_xml::de::from_str(
            "<DeletedObject><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><deletion_time>2026-08-15T12:34:56Z</deletion_time></DeletedObject>",
        )
        .unwrap();

        assert!(deleted_object.deletion_time.is_some());
    }

    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn test_serialize_deletion_time_mode() {
        let xml = r#"<KeePassFile>
            <Meta></Meta>
            <Root>
               <Group><UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID><Name></Name></Group>
               <DeletedObjects>
                   <DeletedObject>
                       <UUID>30lsaI9KSYefuJb0PHSRiw==</UUID>
                       <DeletionTime>io8Y4g4AAAA=</DeletionTime>
                   </DeletedObject>
               </DeletedObjects>
            </Root>
        </KeePassFile>"#;
        let mut cipher = crate::config::InnerCipherConfig::Plain.get_cipher(&[]).unwrap();
        let db = parse_xml(xml.as_bytes(), &[], &mut *cipher, &OpenLimits::default()).unwrap();
        let xml = String::from_utf8(write_document(&db, &mut *cipher).unwrap()).unwrap();
        assert!(xml.contains("<DeletionTime>io8Y4g4AAAA=</DeletionTime>"));
    }

    /// What other clients wrote must come back out the way it went in: the order of an entry's
    /// fields and attachments, and the built-in icon stored next to a custom icon. A group that
    /// does not say whether it is expanded is expanded.
    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn order_fallback_icon_and_expanded_default_survive_a_round_trip() {
        let cipher = || {
            crate::config::InnerCipherConfig::ChaCha20
                .get_cipher(b"key")
                .unwrap()
        };

        let xml = r#"<KeePassFile>
            <Meta><CustomIcons><Icon><UUID>EBESExQVFhcYGRobHB0eHw==</UUID><Data>aWNvbg==</Data></Icon></CustomIcons></Meta>
            <Root><Group>
                <UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID><Name>Root</Name>
                <IconID>49</IconID><CustomIconUUID>EBESExQVFhcYGRobHB0eHw==</CustomIconUUID>
                <Entry>
                    <UUID>AAECAwQFBgcICQoLDA0ODw==</UUID>
                    <IconID>12</IconID><CustomIconUUID>EBESExQVFhcYGRobHB0eHw==</CustomIconUUID>
                    <String><Key>Zeta</Key><Value>1</Value></String>
                    <String><Key>Title</Key><Value>2</Value></String>
                    <String><Key>Alpha</Key><Value>3</Value></String>
                    <String><Key>Middle</Key><Value>4</Value></String>
                    <Binary><Key>z.txt</Key><Value Ref="0"/></Binary>
                    <Binary><Key>a.txt</Key><Value Ref="1"/></Binary>
                    <Binary><Key>m.txt</Key><Value Ref="2"/></Binary>
                </Entry>
            </Group></Root></KeePassFile>"#;
        let attachments = [
            Value::unprotected(b"z".to_vec()),
            Value::unprotected(b"a".to_vec()),
            Value::unprotected(b"m".to_vec()),
        ];

        let db = parse_xml(
            xml.as_bytes(),
            &attachments,
            &mut *cipher(),
            &OpenLimits::default(),
        )
        .unwrap();

        assert!(db.root().is_expanded);
        let entry = db.entries.values().next().unwrap();
        let fields: Vec<&str> = entry.fields.keys().map(String::as_str).collect();
        assert_eq!(fields, ["Zeta", "Title", "Alpha", "Middle"]);

        let (written, _) = to_xml(&db, &mut *cipher()).unwrap();
        let written = String::from_utf8(written).unwrap();
        let position = |needle: &str| {
            written
                .find(needle)
                .unwrap_or_else(|| panic!("{} is missing from {}", needle, written))
        };

        let keys = ["Zeta", "Title", "Alpha", "Middle", "z.txt", "a.txt", "m.txt"];
        let positions: Vec<usize> = keys
            .iter()
            .map(|k| position(&format!("<Key>{k}</Key>")))
            .collect();
        assert!(positions.is_sorted(), "order changed: {}", written);

        position("<IconID>49</IconID><CustomIconUUID>EBESExQVFhcYGRobHB0eHw==</CustomIconUUID>");
        position("<IconID>12</IconID><CustomIconUUID>EBESExQVFhcYGRobHB0eHw==</CustomIconUUID>");
        position("<IsExpanded>True</IsExpanded>");
    }

    /// Removing a custom icon leaves the built-in icon the file stored next to it.
    #[test]
    fn removing_a_custom_icon_falls_back_to_the_built_in_icon() {
        let mut db = crate::db::Database::new();
        let entry_id = {
            let mut root = db.root_mut();
            let mut entry = root.add_entry();
            entry.set_icon_builtin(12);
            entry.set_icon_custom_new(b"icon".to_vec());
            entry.id()
        };
        assert_eq!(db.entry(entry_id).unwrap().fallback_icon_id, Some(12));

        let icon_id = db.entry(entry_id).unwrap().custom_icon().unwrap().id();
        db.custom_icon_mut(icon_id).unwrap().remove();

        let entry = db.entry(entry_id).unwrap();
        assert_eq!(entry.icon(), Some(&crate::db::Icon::BuiltIn(12)));
        assert_eq!(entry.fallback_icon_id, None);
    }
    /// A history entry with another UUID than its entry, with the UUID of another entry, or with a
    /// history of its own used to panic ("Entry not found", or an index out of bounds in another
    /// entry's history)
    #[test]
    fn history_entries_with_odd_uuids_are_read() {
        let entry = |uuid: &str, history: &str| {
            format!(
                "<Entry><UUID>{uuid}</UUID><String><Key>Title</Key><Value>t</Value></String>\
                 <History>{history}</History></Entry>"
            )
        };
        let a = "AAECAwQFBgcICQoLDA0ODw==";
        let b = "AAAAAAAAAAAAAAAAAAAAAQ==";
        let c = "AAAAAAAAAAAAAAAAAAAAAg==";
        let nested = entry(c, &entry(b, ""));

        for (what, entries) in [
            ("same uuid", entry(a, &entry(a, ""))),
            ("other uuid", entry(a, &entry(b, ""))),
            (
                "two with other uuids",
                entry(a, &format!("{}{}", entry(b, ""), entry(c, ""))),
            ),
            (
                "the uuid of another entry",
                format!("{}{}", entry(a, &entry(b, "")), entry(b, "")),
            ),
            (
                "the uuid of the next entry",
                format!("{}{}", entry(a, &entry(b, "")), entry(b, &entry(c, ""))),
            ),
            ("history of a history entry", entry(a, &nested)),
        ] {
            let xml = format!(
                "<KeePassFile><Meta></Meta><Root><Group><UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID>\
                 <Name></Name>{entries}</Group></Root></KeePassFile>"
            );
            let mut cipher = crate::config::InnerCipherConfig::Plain.get_cipher(&[]).unwrap();
            let db = parse_xml(xml.as_bytes(), &[], &mut *cipher, &OpenLimits::default())
                .unwrap_or_else(|e| panic!("{}: {:?}", what, e));

            // every history entry ended up in the history of its own entry
            let first = db
                .entries
                .get(&crate::db::EntryId::from_uuid(Uuid::from_bytes([
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                ])))
                .unwrap();
            let expected = if what == "two with other uuids" { 2 } else { 1 };
            assert_eq!(
                first.history.as_ref().unwrap().entries.len(),
                expected,
                "{}",
                what
            );
            assert_eq!(
                first.history.as_ref().unwrap().entries[0].get("Title"),
                Some("t"),
                "{}",
                what
            );
            // a history entry has no history, not even an empty one, and the UUID of its entry
            for version in &first.history.as_ref().unwrap().entries {
                assert!(version.history.is_none(), "{}", what);
                assert_eq!(version.id(), first.id(), "{}", what);
            }
        }
    }

    /// Damage a real inner XML document in thousands of ways, including replacing the text of an
    /// element with extreme values (timestamps, numbers, UUIDs, base64): opening it may fail, but
    /// must not panic. This is the decrypted side of a file, which a damaged file never reaches
    /// (it fails the integrity check first), but a file made by someone who has the key does.
    #[test]
    #[allow(clippy::indexing_slicing)]
    fn damaged_inner_xml_does_not_panic() {
        let resources = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/");

        // the inner XML of a real KDBX 4.1 file, and a document with unknown fields (which is not
        // understood, but is a good start for damage as well)
        let mut file =
            std::fs::File::open(format!("{}test_db_kdbx41_with_password_aes.kdbx", resources)).unwrap();
        let real = crate::db::Database::get_xml(&mut file, crate::DatabaseKey::new().with_password("demopass"))
            .unwrap();
        let custom = std::fs::read(format!("{}inner_xml_with_custom_fields.xml", resources)).unwrap();

        let parse = |xml: &[u8]| {
            let mut cipher = crate::config::InnerCipherConfig::Plain.get_cipher(&[]).unwrap();
            parse_xml(xml, &[], &mut *cipher, &OpenLimits::default()).map(|_| ())
        };
        // the baseline: the real document must be understood, or the test tests nothing
        parse(&real).unwrap();

        for original in [real, custom] {
            // xorshift64*, fixed seed
            let mut state = 0x584d_4c5f_u64;
            let mut next = move |n: usize| -> usize {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16) as usize % n
            };

            // the spans of text between a `>` and a `<`
            let spans: Vec<(usize, usize)> = {
                let mut spans = Vec::new();
                let mut start = None;
                for (i, b) in original.iter().enumerate() {
                    match (*b, start) {
                        (b'>', _) => start = Some(i + 1),
                        (b'<', Some(s)) if i > s => {
                            spans.push((s, i));
                            start = None;
                        }
                        _ => {}
                    }
                }
                spans
            };
            assert!(spans.len() > 50, "{}", spans.len());

            let texts: [&[u8]; 22] = [
                b"",
                b"0",
                b"-1",
                b"9223372036854775807",
                b"-9223372036854775808",
                b"4294967295",
                b"99999999999999999999999999",
                b"AAAAAAAAAAA=",
                b"/////////38=",
                b"////////f38=",
                b"AAAAAAAAAIA=",
                b"AAAAAAAAAAAAAAAAAAAAAA==",
                b"!!not base64!!",
                b"AA==",
                b"True",
                b"False",
                b"2000-13-45T99:99:99Z",
                b"9999-12-31T23:59:59Z",
                b"0000-01-01T00:00:00Z",
                b"\xff\xfe\xfd",
                b"<![CDATA[x]]>",
                b"&#x0;&bogus;",
            ];

            for i in 0..1500 {
                let mut data = original.clone();
                let what = match next(6) {
                    0 => {
                        let off = next(data.len());
                        data[off] ^= 1 << next(8);
                        format!("flip bit at {}", off)
                    }
                    1 => {
                        let len = next(data.len() + 1);
                        data.truncate(len);
                        format!("truncate to {}", len)
                    }
                    2 => {
                        let off = next(data.len() + 1);
                        let bytes: Vec<u8> = (0..1 + next(6)).map(|_| next(256) as u8).collect();
                        data.splice(off..off, bytes.iter().copied());
                        format!("insert {:?} at {}", bytes, off)
                    }
                    _ => {
                        // replace the text of an element
                        let (start, end) = spans[next(spans.len())];
                        let text = texts[next(texts.len())];
                        data.splice(start..end, text.iter().copied());
                        format!(
                            "text {}..{} replaced by {:?}",
                            start,
                            end,
                            String::from_utf8_lossy(text)
                        )
                    }
                };

                if std::panic::catch_unwind(|| parse(&data)).is_err() {
                    panic!(
                        "mutation {} ({}) panicked:\n{}",
                        i,
                        what,
                        String::from_utf8_lossy(&data)
                    );
                }
            }
        }
    }
    // ---------------------------------------------------------------------------------------
    // Nesting, leniency, history
    // ---------------------------------------------------------------------------------------

    fn plain_cipher() -> Box<dyn Cipher> {
        crate::config::InnerCipherConfig::Plain.get_cipher(&[]).unwrap()
    }

    fn uuid_b64(n: u32) -> String {
        let mut bytes = [0u8; 16];
        bytes[..4].copy_from_slice(&(n + 1).to_le_bytes());
        base64_engine::STANDARD.encode(bytes)
    }

    /// A document with `depth` nested groups, every group with an entry
    fn nested_document(depth: u32) -> String {
        let mut xml = String::from("<KeePassFile><Meta></Meta><Root>");
        for i in 0..depth {
            xml.push_str(&format!("<Group><UUID>{}</UUID><Name>g{}</Name>", uuid_b64(i), i));
            xml.push_str(&format!(
                "<Entry><UUID>{}</UUID><String><Key>Title</Key><Value>e{}</Value></String></Entry>",
                uuid_b64(1_000_000 + i),
                i
            ));
        }
        for _ in 0..depth {
            xml.push_str("</Group>");
        }
        xml.push_str("</Root></KeePassFile>");
        xml
    }

    fn parse_with(xml: &str, limits: &OpenLimits) -> Result<crate::db::Database, ParseXmlError> {
        parse_xml(xml.as_bytes(), &[], &mut *plain_cipher(), limits)
    }

    #[test]
    fn the_depth_of_groups_is_limited() {
        let limits = OpenLimits::default().with_max_group_depth(10);

        let db = parse_with(&nested_document(10), &limits).unwrap();
        assert_eq!(db.max_group_depth(), 10);
        assert_eq!(db.num_groups(), 10);
        assert_eq!(db.num_entries(), 10);

        for depth in [11, 12, 50] {
            let res = parse_with(&nested_document(depth), &limits);
            assert!(
                matches!(res, Err(ParseXmlError::GroupNestingTooDeep { limit: 10 })),
                "depth {}: {:?}",
                depth,
                res.map(|_| ())
            );
        }

        // an empty element counts as well (and is not a valid group)
        let mut xml = nested_document(10);
        xml = xml.replacen("</Group>", "<Group/></Group>", 1);
        assert!(matches!(
            parse_with(&xml, &limits),
            Err(ParseXmlError::GroupNestingTooDeep { limit: 10 })
        ));

        // the limit is on how deeply groups are nested, not on how many there are
        let wide = format!(
            "<KeePassFile><Meta/><Root><Group><UUID>{}</UUID><Name/>{}</Group></Root></KeePassFile>",
            uuid_b64(0),
            (1..200)
                .map(|i| format!("<Group><UUID>{}</UUID><Name>g</Name></Group>", uuid_b64(i)))
                .collect::<String>()
        );
        let db = parse_with(&wide, &limits).unwrap();
        assert_eq!(db.num_groups(), 200);
        assert_eq!(db.max_group_depth(), 2);

        // with a limit of 1 there is the root group only
        let one = OpenLimits::default().with_max_group_depth(1);
        assert!(parse_with(&nested_document(1), &one).is_ok());
        assert!(parse_with(&nested_document(2), &one).is_err());
    }

    /// The stack does not hold a frame for every level of groups: thousands of levels on the
    /// smallest stack there is. A recursive reader overflows it at some tens of levels.
    #[test]
    fn deeply_nested_groups_do_not_use_the_stack() {
        let depth = 10_000;
        let xml = nested_document(depth);

        let handle = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let db = parse_with(&xml, &OpenLimits::unlimited()).unwrap();
                assert_eq!(db.max_group_depth(), depth as usize);
                assert_eq!(db.num_entries(), depth as usize);

                #[cfg(feature = "save_kdbx4")]
                {
                    let written = write_document(&db, &mut *plain_cipher()).unwrap();
                    let again =
                        parse_with(&String::from_utf8(written).unwrap(), &OpenLimits::unlimited()).unwrap();
                    assert_eq!(db, again);
                }
            })
            .unwrap();
        handle.join().unwrap();
    }

    #[test]
    fn the_depth_of_entries_is_limited() {
        // an entry holds its history, which holds entries, which are read as if they could have
        // a history, too
        let chain = |depth: usize| {
            let mut entry = String::new();
            for i in (0..depth).rev() {
                let inner = if entry.is_empty() {
                    String::new()
                } else {
                    format!("<History>{}</History>", entry)
                };
                entry = format!("<Entry><UUID>{}</UUID>{}</Entry>", uuid_b64(i as u32), inner);
            }
            format!(
                "<KeePassFile><Meta/><Root><Group><UUID>{}</UUID><Name/>{}</Group></Root></KeePassFile>",
                uuid_b64(9999),
                entry
            )
        };

        let db = parse_with(&chain(MAX_ENTRY_NESTING), &OpenLimits::default()).unwrap();
        assert_eq!(db.num_entries(), 1);

        let res = parse_with(&chain(MAX_ENTRY_NESTING + 1), &OpenLimits::default());
        assert!(
            matches!(res, Err(ParseXmlError::EntryNestingTooDeep { .. })),
            "{:?}",
            res.map(|_| ())
        );

        // thousands of levels, on a small stack
        let xml = chain(10_000);
        let handle = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || parse_with(&xml, &OpenLimits::unlimited()).map(|_| ()).is_err())
            .unwrap();
        assert!(handle.join().unwrap());
    }

    /// A document with a subgroup, entries with history and a deleted object, in which every
    /// element is written with the prefix that `prefix` gives for its name
    fn prefixed_document(prefix: &dyn Fn(&str) -> &'static str) -> String {
        let n = |name: &str| format!("{}{}", prefix(name), name);
        let el = |name: &str, content: &str| format!("<{0}>{1}</{0}>", n(name), content);
        let string =
            |key: &str, value: &str| el("String", &format!("{}{}", el("Key", key), el("Value", value)));
        let entry = |id: u32, title: &str, history: &str| {
            el(
                "Entry",
                &format!(
                    "{}{}{}",
                    el("UUID", &uuid_b64(id)),
                    string("Title", title),
                    history
                ),
            )
        };

        let old = entry(10, "old", "");
        let current = entry(10, "current", &el("History", &old));
        let sub = el(
            "Group",
            &format!(
                "{}{}{}",
                el("UUID", &uuid_b64(2)),
                el("Name", "sub"),
                entry(11, "in sub", "")
            ),
        );
        let root = el(
            "Group",
            &format!(
                "{}{}{}{}{}",
                el("UUID", &uuid_b64(1)),
                el("Name", "root"),
                entry(12, "in root", ""),
                current,
                sub
            ),
        );
        let deleted = el(
            "DeletedObjects",
            &el(
                "DeletedObject",
                &format!(
                    "{}{}",
                    el("UUID", &uuid_b64(20)),
                    el("DeletionTime", "io8Y4g4AAAA=")
                ),
            ),
        );

        format!(
            r#"<{doc} xmlns:kp="urn:keepass">{meta}{root_element}</{doc}>"#,
            doc = n("KeePassFile"),
            meta = el("Meta", &el("DatabaseName", "prefixed")),
            root_element = el("Root", &format!("{}{}", root, deleted)),
        )
    }

    /// `<kp:Group>`, `<kp:Entry>` and the other elements with a prefix are the same elements as
    /// without one, as `quick_xml`'s serde reads them (and the reader of old did): nothing is
    /// dropped, and what is read is written back
    #[test]
    fn prefixed_elements_are_read_as_the_unprefixed_ones() {
        let plain = parse_with(&prefixed_document(&|_| ""), &OpenLimits::default()).unwrap();
        assert_eq!(plain.num_groups(), 2);
        assert_eq!(plain.num_entries(), 3);
        assert_eq!(plain.meta.database_name.as_deref(), Some("prefixed"));
        assert_eq!(plain.deleted_objects.len(), 1);
        let current = plain
            .entries
            .values()
            .find(|e| e.get("Title") == Some("current"))
            .unwrap();
        assert_eq!(current.history.as_ref().unwrap().entries.len(), 1);

        let structural = [
            "KeePassFile",
            "Meta",
            "Root",
            "Group",
            "Entry",
            "History",
            "DeletedObjects",
        ];
        let variants: Vec<(&str, Box<dyn Fn(&str) -> &'static str>)> = vec![
            ("everything", Box::new(|_| "kp:")),
            (
                "structure",
                Box::new(move |name| if structural.contains(&name) { "kp:" } else { "" }),
            ),
            ("Group", Box::new(|name| if name == "Group" { "kp:" } else { "" })),
            ("Entry", Box::new(|name| if name == "Entry" { "kp:" } else { "" })),
            (
                "History",
                Box::new(|name| if name == "History" { "kp:" } else { "" }),
            ),
            ("Root", Box::new(|name| if name == "Root" { "kp:" } else { "" })),
            ("Meta", Box::new(|name| if name == "Meta" { "kp:" } else { "" })),
            (
                "DeletedObjects",
                Box::new(|name| if name == "DeletedObjects" { "kp:" } else { "" }),
            ),
            // some with a prefix and some without, in the same document
            (
                "mixed",
                Box::new(|name| if name.len() % 2 == 0 { "kp:" } else { "" }),
            ),
        ];

        for (what, prefix) in variants {
            let xml = prefixed_document(&*prefix);
            let db = parse_with(&xml, &OpenLimits::default()).unwrap_or_else(|e| panic!("{}: {:?}", what, e));
            assert_eq!(db, plain, "{}", what);

            #[cfg(feature = "save_kdbx4")]
            {
                // and it is still there after saving
                let written = write_document(&db, &mut *plain_cipher()).unwrap();
                let again = parse_with(&String::from_utf8(written).unwrap(), &OpenLimits::default()).unwrap();
                assert_eq!(again, plain, "{}", what);
            }
        }
    }

    /// The nesting limits count elements by their local name, too
    #[test]
    fn prefixed_elements_count_for_the_nesting_limits() {
        const STACK: usize = 512 * 1024;
        let on_small_stack = |f: Box<dyn FnOnce() -> () + Send>| {
            std::thread::Builder::new()
                .stack_size(STACK)
                .spawn(f)
                .unwrap()
                .join()
                .unwrap()
        };

        // entries nested through their histories, with prefixes
        let chain = |depth: usize, entry: &'static str, history: &'static str| {
            let mut xml = String::new();
            for i in (0..depth).rev() {
                xml = if xml.is_empty() {
                    format!("<{entry}><UUID>{}</UUID></{entry}>", uuid_b64(i as u32))
                } else {
                    format!(
                        "<{entry}><UUID>{}</UUID><{history}>{xml}</{history}></{entry}>",
                        uuid_b64(i as u32)
                    )
                };
            }
            format!(
                "<KeePassFile xmlns:kp=\"urn:keepass\"><Meta/><Root><Group><UUID>{}</UUID><Name/>{xml}</Group></Root></KeePassFile>",
                uuid_b64(9999)
            )
        };
        let refused = |xml: String| {
            on_small_stack(Box::new(move || {
                let res = parse_with(&xml, &OpenLimits::unlimited());
                assert!(
                    matches!(res, Err(ParseXmlError::EntryNestingTooDeep { .. })),
                    "{:?}",
                    res.map(|_| ())
                );
            }));
        };

        for (entry, history) in [
            ("kp:Entry", "kp:History"),
            ("kp:Entry", "History"),
            ("Entry", "kp:History"),
        ] {
            // the limit is the same as without prefixes
            let db = parse_with(&chain(MAX_ENTRY_NESTING, entry, history), &OpenLimits::default()).unwrap();
            assert_eq!(db.num_entries(), 1, "{} {}", entry, history);
            refused(chain(MAX_ENTRY_NESTING + 1, entry, history));
            // a depth at which a recursive reader overflows a small stack
            refused(chain(10_000, entry, history));
        }

        // mixed: levels with a prefix and levels without
        let mut mixed = String::new();
        for i in (0..100).rev() {
            let entry = if i % 2 == 0 { "kp:Entry" } else { "Entry" };
            mixed = format!(
                "<{entry}><UUID>{}</UUID><History>{mixed}</History></{entry}>",
                uuid_b64(i as u32)
            );
        }
        refused(format!(
            "<KeePassFile xmlns:kp=\"urn:keepass\"><Meta/><Root><Group><UUID>{}</UUID><Name/>{mixed}</Group></Root></KeePassFile>",
            uuid_b64(9999)
        ));

        // groups: prefixed, and prefixed and not, over the limit
        let groups = |depth: u32, prefixed: &dyn Fn(u32) -> bool| {
            let name = |i| if prefixed(i) { "kp:Group" } else { "Group" };
            let mut xml = String::from("<KeePassFile xmlns:kp=\"urn:keepass\"><Meta/><Root>");
            for i in 0..depth {
                xml.push_str(&format!("<{}><UUID>{}</UUID><Name/>", name(i), uuid_b64(i)));
            }
            for i in (0..depth).rev() {
                xml.push_str(&format!("</{}>", name(i)));
            }
            xml.push_str("</Root></KeePassFile>");
            xml
        };
        let limits = OpenLimits::default().with_max_group_depth(10);
        for prefixed in [&(|_| true) as &dyn Fn(u32) -> bool, &|i| i % 2 == 0] {
            assert_eq!(
                parse_with(&groups(10, prefixed), &limits).unwrap().num_groups(),
                10
            );
            assert!(matches!(
                parse_with(&groups(11, prefixed), &limits),
                Err(ParseXmlError::GroupNestingTooDeep { limit: 10 })
            ));
            let xml = groups(10_000, prefixed);
            on_small_stack(Box::new(move || {
                assert!(matches!(
                    parse_with(&xml, &OpenLimits::default()),
                    Err(ParseXmlError::GroupNestingTooDeep { .. })
                ));
            }));
        }
    }

    /// `kp:Protected="True"` is the attribute that `Protected="True"` is: the value is decrypted
    #[test]
    fn a_prefixed_protected_attribute_is_decrypted() {
        let cipher = || {
            crate::config::InnerCipherConfig::ChaCha20
                .get_cipher(b"key")
                .unwrap()
        };
        let mut encryptor = cipher();
        let secret = base64_engine::STANDARD.encode(encryptor.decrypt(b"secret").unwrap());

        for attribute in ["Protected=\"True\"", "kp:Protected=\"True\""] {
            let xml = format!(
                "<KeePassFile xmlns:kp=\"urn:keepass\"><Meta/><Root><Group><UUID>{}</UUID><Name/>\
                 <Entry><UUID>{}</UUID><String><Key>Password</Key><Value {attribute}>{secret}</Value></String>\
                 </Entry></Group></Root></KeePassFile>",
                uuid_b64(0),
                uuid_b64(1)
            );
            let db = parse_xml(xml.as_bytes(), &[], &mut *cipher(), &OpenLimits::default()).unwrap();
            let entry = db.entries.values().next().unwrap();
            assert_eq!(entry.get("Password"), Some("secret"), "{}", attribute);
            assert!(
                entry.fields.get("Password").unwrap().is_protected(),
                "{}",
                attribute
            );
        }
    }

    /// What the limits are, and what the error is called by the code that opens the database
    #[test]
    fn nesting_errors_are_open_errors() {
        let wrap = |e| DatabaseFormatError::Kdbx4(crate::format::kdbx4::Kdbx4OpenError::Xml(e));

        assert!(matches!(
            ParseXmlError::GroupNestingTooDeep { limit: 3 }.into_open_error(wrap),
            DatabaseOpenError::GroupNestingTooDeep { limit: 3 }
        ));
        assert!(matches!(
            ParseXmlError::DecompressedTooLarge { limit: 3 }.into_open_error(wrap),
            DatabaseOpenError::DecompressedTooLarge { limit: 3 }
        ));
        assert!(matches!(
            ParseXmlError::EntryNestingTooDeep { limit: 3 }.into_open_error(wrap),
            DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(_))
        ));
    }

    /// A document without its parts, or with a part twice, is an error as it was
    #[test]
    fn documents_with_missing_or_repeated_parts_are_errors() {
        let group = format!("<Group><UUID>{}</UUID><Name/></Group>", uuid_b64(0));
        let ok = format!("<KeePassFile><Meta/><Root>{group}</Root></KeePassFile>");
        assert!(parse_with(&ok, &OpenLimits::default()).is_ok());

        for (what, xml) in [
            ("empty", String::new()),
            ("no document element", "<?xml version=\"1.0\"?>".to_string()),
            (
                "no Meta",
                format!("<KeePassFile><Root>{group}</Root></KeePassFile>"),
            ),
            ("no Root", "<KeePassFile><Meta/></KeePassFile>".to_string()),
            (
                "no group",
                "<KeePassFile><Meta/><Root></Root></KeePassFile>".to_string(),
            ),
            (
                "empty Root",
                "<KeePassFile><Meta/><Root/></KeePassFile>".to_string(),
            ),
            (
                "two Metas",
                format!("<KeePassFile><Meta/><Meta/><Root>{group}</Root></KeePassFile>"),
            ),
            (
                "two Roots",
                format!("<KeePassFile><Meta/><Root>{group}</Root><Root>{group}</Root></KeePassFile>"),
            ),
            (
                "two root groups",
                format!("<KeePassFile><Meta/><Root>{group}{group}</Root></KeePassFile>"),
            ),
            (
                "group without fields",
                "<KeePassFile><Meta/><Root><Group/></Root></KeePassFile>".to_string(),
            ),
            ("truncated", ok[..ok.len() - 20].to_string()),
            ("mismatched", ok.replace("</Root>", "</Rooot>")),
        ] {
            assert!(parse_with(&xml, &OpenLimits::default()).is_err(), "{}", what);
        }

        // parts that are not known are skipped, in the document, in Root and in a group
        let xml = format!(
            "<KeePassFile><Extra><Group/></Extra><Meta/><Root><Other/>{}</Root></KeePassFile>",
            format!(
                "<Group><UUID>{}</UUID><Name/><Unknown><Group/></Unknown></Group>",
                uuid_b64(0)
            )
        );
        assert_eq!(parse_with(&xml, &OpenLimits::default()).unwrap().num_groups(), 1);
    }

    /// A timestamp that cannot be read does not make the database unreadable: where the data
    /// model has an optional time it is absent, where it requires one it is the Unix epoch
    #[test]
    fn unreadable_timestamps_do_not_fail_the_document() {
        use chrono::NaiveDate;

        let entry = |expiry: &str, creation: &str| {
            format!(
                "<Entry><UUID>{}</UUID><Times><CreationTime>{}</CreationTime>\
                 <LastModificationTime>{}</LastModificationTime>\
                 <LastAccessTime>{}</LastAccessTime><LocationChanged>{}</LocationChanged>\
                 <ExpiryTime>{}</ExpiryTime></Times></Entry>",
                uuid_b64(7),
                creation,
                creation,
                creation,
                creation,
                expiry
            )
        };
        let xml = |entry: String| {
            format!(
                "<KeePassFile><Meta><DatabaseNameChanged>garbage</DatabaseNameChanged>\
                 <SettingsChanged>2023-10-05T12:34:56Z</SettingsChanged>\
                 <CustomIcons><Icon><UUID>EBESExQVFhcYGRobHB0eHw==</UUID>\
                 <LastModificationTime>garbage</LastModificationTime><Data>aWNvbg==</Data></Icon>\
                 </CustomIcons>\
                 <CustomData><Item><Key>k</Key><Value>v</Value>\
                 <LastModificationTime>garbage</LastModificationTime></Item></CustomData></Meta>\
                 <Root><Group>\
                 <UUID>{}</UUID><Name/><Times><CreationTime>!!</CreationTime><ExpiryTime>!!</ExpiryTime>\
                 </Times>{}</Group>\
                 <DeletedObjects><DeletedObject><UUID>{}</UUID><DeletionTime>garbage</DeletionTime>\
                 </DeletedObject></DeletedObjects></Root></KeePassFile>",
                uuid_b64(0),
                entry,
                uuid_b64(8)
            )
        };
        let at = |y, m, d, h, mi, s| {
            NaiveDate::from_ymd_opt(y, m, d)
                .unwrap()
                .and_hms_opt(h, mi, s)
                .unwrap()
        };
        let epoch = at(1970, 1, 1, 0, 0, 0);

        for (expiry, creation, expected_expiry, expected_creation) in [
            // too short: padded with zeros; the same as the 8 bytes that it stands for
            (
                "AQAAAA==",
                "AQAAAAAAAAA=",
                at(1, 1, 1, 0, 0, 1),
                Some(at(1, 1, 1, 0, 0, 1)),
            ),
            // too long: the first 8 bytes
            (
                "AQAAAAAAAAAAAAAA",
                "AQAAAAAAAAA=",
                at(1, 1, 1, 0, 0, 1),
                Some(at(1, 1, 1, 0, 0, 1)),
            ),
            // out of range: clamped
            (
                "//////////8=",
                "/////////38=",
                at(1, 1, 1, 0, 0, 0),
                Some(at(9999, 12, 31, 23, 59, 59)),
            ),
            // ISO 8601 variants: whole seconds
            (
                "2023-10-05T12:34:56.789Z",
                "2023-10-05T12:34:56",
                at(2023, 10, 5, 12, 34, 56),
                Some(at(2023, 10, 5, 12, 34, 56)),
            ),
            (
                "2023-10-05T14:34:56+02:00",
                "2023-10-05T12:34:56.5+00:00",
                at(2023, 10, 5, 12, 34, 56),
                Some(at(2023, 10, 5, 12, 34, 56)),
            ),
            // anything else: the Unix epoch where a time is required, and no time where it is
            // optional
            ("not a date", "also not", epoch, None),
        ] {
            let db = parse_with(&xml(entry(expiry, creation)), &OpenLimits::default())
                .unwrap_or_else(|e| panic!("{} / {}: {:?}", expiry, creation, e));
            let entry = db.entries.values().next().unwrap();
            assert_eq!(entry.times.expiry, expected_expiry, "{}", expiry);
            assert_eq!(entry.times.creation, expected_creation, "{}", creation);
            assert_eq!(entry.times.last_modification, expected_creation, "{}", creation);
            assert_eq!(entry.times.last_access, expected_creation, "{}", creation);
            assert_eq!(entry.times.location_changed, expected_creation, "{}", creation);

            assert_eq!(db.root().times.expiry, epoch);
            assert_eq!(db.root().times.creation, None);
            assert_eq!(db.meta.database_name_changed, None);
            assert_eq!(db.meta.settings_changed, Some(at(2023, 10, 5, 12, 34, 56)));
            assert!(db
                .custom_icons
                .values()
                .all(|i| i.last_modification_time.is_none()));
            assert_eq!(db.custom_icons.len(), 1);
            assert_eq!(db.meta.custom_data.len(), 1);
            assert!(db
                .meta
                .custom_data
                .values()
                .all(|item| item.last_modification_time.is_none()));
            assert_eq!(db.deleted_objects.len(), 1);
            assert!(db.deleted_objects.values().all(|time| time.is_none()));

            // what is in memory is what is on disk: whole seconds
            #[cfg(feature = "save_kdbx4")]
            {
                let written = write_document(&db, &mut *plain_cipher()).unwrap();
                let again = parse_with(&String::from_utf8(written).unwrap(), &OpenLimits::default()).unwrap();
                assert_eq!(db, again, "{} / {}", expiry, creation);
            }
        }
    }

    /// A history entry has no history of its own to save, and the UUID of its entry
    #[test]
    fn history_entries_have_no_history_and_the_uuid_of_their_entry() {
        let (a, b, c) = (uuid_b64(1), uuid_b64(2), uuid_b64(3));
        let xml = format!(
            "<KeePassFile><Meta/><Root><Group><UUID>{}</UUID><Name/>\
             <Entry><UUID>{a}</UUID><History>\
               <Entry><UUID>{b}</UUID><String><Key>Title</Key><Value>old</Value></String>\
                 <History><Entry><UUID>{c}</UUID></Entry></History></Entry>\
               <Entry><UUID>{c}</UUID><History/></Entry>\
               <Entry><UUID>{a}</UUID></Entry>\
             </History></Entry></Group></Root></KeePassFile>",
            uuid_b64(0)
        );
        let db = parse_with(&xml, &OpenLimits::default()).unwrap();

        let entry = db.entries.values().next().unwrap();
        assert_eq!(
            entry.id().uuid(),
            uuid::Uuid::from_slice(&base64_engine::STANDARD.decode(&a).unwrap()).unwrap()
        );

        let versions = &entry.history.as_ref().unwrap().entries;
        assert_eq!(versions.len(), 3);
        for version in versions {
            // None, not an empty history that would be written as `<History/>`
            assert!(version.history.is_none());
            assert_eq!(version.id(), entry.id());
        }
        assert_eq!(versions[0].get("Title"), Some("old"));

        #[cfg(feature = "save_kdbx4")]
        {
            let written = String::from_utf8(write_document(&db, &mut *plain_cipher()).unwrap()).unwrap();

            // inside the history of the entry, no version has a history
            let start = written.find("<History>").unwrap() + "<History>".len();
            let end = written.rfind("</History>").unwrap();
            let history = &written[start..end];
            assert!(!history.contains("<History"), "{}", history);
            assert_eq!(history.matches("<Entry>").count(), 3);
            assert_eq!(history.matches(&format!("<UUID>{a}</UUID>")).count(), 3);
            assert!(!history.contains(&b) && !history.contains(&c));

            // and what is written reads back and is written the same again
            let again = parse_with(&written, &OpenLimits::default()).unwrap();
            assert_eq!(db, again);
            assert_eq!(
                write_document(&again, &mut *plain_cipher()).unwrap(),
                written.as_bytes()
            );
        }
    }

    /// Versions filed by edit tracking are written oldest first, as KeePass 2 and KeePassXC do,
    /// and are read in the order of the file. Opening a file, and writing it, do not apply the
    /// limits of the history: only filing a new version does.
    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn tracked_versions_are_written_and_read_oldest_first_and_not_pruned() {
        let mut db = crate::Database::new();
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| e.set_unprotected("Title", "v0"))
            .id();
        for i in 1..=4 {
            let mut entry = db.entry_mut(id).unwrap();
            entry.times.last_modification = Some(
                chrono::DateTime::from_timestamp(1_000 + i, 0)
                    .unwrap()
                    .naive_utc(),
            );
            entry.edit_tracking(|e| e.set_unprotected("Title", format!("v{}", i)));
        }
        // a limit that is below what the history is now
        db.meta.history_max_items = Some(1);
        db.meta.history_max_size = Some(1);

        let titles = |db: &crate::Database| -> Vec<String> {
            db.entry(id)
                .unwrap()
                .history
                .as_ref()
                .unwrap()
                .entries
                .iter()
                .map(|v| v.get("Title").unwrap().to_string())
                .collect()
        };
        assert_eq!(titles(&db), ["v0", "v1", "v2", "v3"]);

        let written = String::from_utf8(write_document(&db, &mut *plain_cipher()).unwrap()).unwrap();
        let start = written.find("<History>").unwrap();
        let history = &written[start..written.rfind("</History>").unwrap()];
        let positions: Vec<usize> = ["v0", "v1", "v2", "v3"]
            .iter()
            .map(|title| history.find(&format!("<Value>{}</Value>", title)).unwrap())
            .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{:?}", positions);
        // the entry itself is the one before its history
        assert!(written[..start].contains("<Value>v4</Value>"));

        let again = parse_with(&written, &OpenLimits::default()).unwrap();
        assert_eq!(titles(&again), ["v0", "v1", "v2", "v3"]);
        assert_eq!(again.meta.history_max_items, Some(1));
        assert_eq!(db, again);
    }

    /// Compressed attachments in the XML may not decompress to more than the limit, together
    #[test]
    fn compressed_attachments_are_limited() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;

        let gzip = |data: &[u8]| {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(data).unwrap();
            base64_engine::STANDARD.encode(encoder.finish().unwrap())
        };
        let zeros = gzip(&vec![0u8; 100_000]);
        let binaries = |n: usize| {
            (0..n)
                .map(|i| format!(r#"<Binary ID="{i}" Compressed="True">{zeros}</Binary>"#))
                .collect::<String>()
        };
        let xml = |binaries: String| {
            format!(
                "<KeePassFile><Meta><Binaries>{binaries}</Binaries></Meta><Root><Group>\
                 <UUID>tP/vJ/3uSHyomfPZ4dXVlg==</UUID><Name></Name></Group></Root></KeePassFile>"
            )
        };
        let limits = OpenLimits::default().with_max_decompressed_size(250_000);

        // 2 * 100 000 bytes fit, 3 do not
        let db = parse_with(&xml(binaries(2)), &limits).unwrap();
        assert_eq!(db.num_attachments(), 2);
        let res = parse_with(&xml(binaries(3)), &limits);
        assert!(
            matches!(res, Err(ParseXmlError::DecompressedTooLarge { limit: 50_000 })),
            "{:?}",
            res.map(|_| ())
        );

        let one = OpenLimits::default().with_max_decompressed_size(99_999);
        assert!(matches!(
            parse_with(&xml(binaries(1)), &one),
            Err(ParseXmlError::DecompressedTooLarge { .. })
        ));
        assert!(parse_with(&xml(binaries(3)), &OpenLimits::unlimited()).is_ok());
    }

    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn invalid_xml_characters_are_stripped_and_the_rest_is_kept() {
        use std::borrow::Cow;

        let invalid: Vec<char> = (0u32..0x20)
            .filter(|c| ![0x9, 0xA, 0xD].contains(c))
            .filter_map(char::from_u32)
            .chain(['\u{FFFE}', '\u{FFFF}'])
            .collect();
        for c in &invalid {
            assert_eq!(
                strip_invalid_xml_chars(&format!("a{c}b")),
                "ab",
                "U+{:04X}",
                *c as u32
            );
        }
        let all: String = invalid.iter().collect();
        assert_eq!(strip_invalid_xml_chars(&all), "");
        assert_eq!(
            strip_invalid_xml_chars(&format!("<a x=\"{all}\">&amp;{all}</a>")),
            "<a x=\"\">&amp;</a>"
        );

        // what XML 1.0 can hold is kept, and borrowed
        let allowed =
            "tab\there\nlf\rcr \u{85}\u{7F}\u{9F}\u{D7FF}\u{E000}\u{FFFD}\u{10000}\u{1F600}\u{10FFFF} ünï";
        assert!(matches!(strip_invalid_xml_chars(allowed), Cow::Borrowed(s) if s == allowed));
        assert!(matches!(strip_invalid_xml_chars(""), Cow::Borrowed("")));
        assert!(matches!(strip_invalid_xml_chars("a\u{1}"), Cow::Owned(_)));
    }

    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn a_serialized_part_of_the_document_has_no_invalid_xml_characters() {
        let entry = Test("<\u{1}&\u{FFFF}>");

        assert_eq!(
            to_xml_string("Test", &entry).unwrap(),
            "<Test>&lt;&amp;&gt;</Test>"
        );
    }
}
