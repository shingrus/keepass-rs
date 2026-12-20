//! XML (de)serialization for KeePass databases.
//!
//! This module provides types that mirror the ones in `crate::db`, but are tailored to closely fit
//! the XML structure of KeePass databases for easy `#[derive(Serialize, Deserialize)]`.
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
use std::collections::{HashMap, HashSet};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    crypt::ciphers::Cipher,
    db::{GroupId, Value},
    format::xml_db::{
        custom_serde::cs_opt_string, entry::UnprotectError, group::Group, meta::Meta, timestamp::Timestamp,
    },
};
#[cfg(feature = "save_kdbx4")]
use crate::{crypt::CryptographyError, db::DatabaseSaveError};

pub fn parse_xml(
    data: &[u8],
    header_attachments: &[Value<Vec<u8>>],
    inner_decryptor: &mut dyn Cipher,
) -> Result<crate::db::Database, ParseXmlError> {
    let data = protected::unprotect_xml(data, inner_decryptor)?;
    let kdbx: KeePassFile = quick_xml::de::from_reader(data.as_slice())?;
    kdbx.xml_to_db(header_attachments)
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
    let kdbx = KeePassFile::db_to_xml(db, inner_encryptor)?;
    let xml = quick_xml::se::to_string_with_root("KeePassFile", &kdbx)?
        .as_bytes()
        .to_vec();

    let mut attachments: Vec<(usize, Value<Vec<u8>>)> = db
        .attachments
        .iter()
        .map(|(id, attachment)| (id.id(), attachment.data.clone()))
        .collect();

    attachments.sort_by_key(|(id, _)| *id);

    let attachments = attachments.into_iter().map(|(_, data)| data).collect();

    Ok((xml, attachments))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct KeePassFile {
    meta: Meta,
    root: Root,
}

impl KeePassFile {
    /// Convert from XML representation, with its protected values already decrypted, to database
    /// representation.
    fn xml_to_db(
        mut self,
        header_attachments: &[Value<Vec<u8>>],
    ) -> Result<crate::db::Database, ParseXmlError> {
        let mut db = crate::db::Database::new_with_root_id(GroupId::from_uuid(self.root.group.uuid.0));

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

        // convert XML attachments (KDBX3-style) to database attachments
        if let Some(binaries) = self.meta.binaries.take() {
            for binary in binaries.binaries {
                // Entries point at the pool by the ID attribute (`<Value Ref="N"/>`),
                // so the attachment has to keep that ID.
                let id = crate::db::AttachmentId::new(binary.id);
                if attachments.contains_key(&id) {
                    return Err(ParseXmlError::DuplicateAttachmentId(binary.id));
                }
                let data = binary.xml_to_db()?;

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
            .root
            .deleted_objects
            .map(|del_objs| {
                del_objs
                    .objects
                    .into_iter()
                    .map(|obj| (obj.uuid.0, obj.deletion_time.map(|ts| ts.time)))
                    .collect()
            })
            .unwrap_or_default();

        self.root
            .group
            .xml_to_db_handle(db.root_mut(), &attachments, &custom_icons)?;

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
        // We perform a single pass here to reconstruct all back-references from the icon
        // fields that were already set on each entry and group during xml_to_db_handle.
        let entry_ids: Vec<crate::db::EntryId> = db.entries.keys().copied().collect();
        for entry_id in entry_ids {
            // current version
            if let Some(crate::db::Icon::Custom(icon_id)) =
                db.entries.get(&entry_id).and_then(|e| e.icon.as_ref())
            {
                if let Some(icon) = db.custom_icons.get_mut(icon_id) {
                    icon.entries.insert((entry_id, None));
                }
            }

            // historical versions
            if let Some(entry) = db.entries.get(&entry_id) {
                let history_len = entry.history.as_ref().map_or(0, |h| h.entries.len());

                for i in 0..history_len {
                    #[allow(clippy::indexing_slicing)] // We just checked that the index is in bounds
                    if let Some(crate::db::Icon::Custom(icon_id)) =
                        entry.history.as_ref().and_then(|h| h.entries[i].icon.as_ref())
                    {
                        if let Some(icon) = db.custom_icons.get_mut(icon_id) {
                            icon.entries.insert((entry_id, Some(i)));
                        }
                    }
                }
            }
        }

        let group_ids: Vec<crate::db::GroupId> = db.groups.keys().copied().collect();
        for group_id in group_ids {
            if let Some(crate::db::Icon::Custom(icon_id)) =
                db.groups.get(&group_id).and_then(|g| g.icon.as_ref())
            {
                if let Some(icon) = db.custom_icons.get_mut(icon_id) {
                    icon.groups.insert(group_id);
                }
            }
        }

        Ok(db)
    }

    /// Convert from database representation to XML representation.
    #[cfg(feature = "save_kdbx4")]
    fn db_to_xml(db: &crate::db::Database, inner_cipher: &mut dyn Cipher) -> Result<Self, CryptographyError> {
        use crate::format::xml_db::meta::Icon;

        let group = Group::db_to_xml(db.root(), inner_cipher)?;

        let mut meta: Meta = db.meta.clone().into();
        meta.custom_icons.get_or_insert_default().icons =
            db.custom_icons.values().cloned().map(Icon::from).collect();

        let deleted_objects = if db.deleted_objects.is_empty() {
            None
        } else {
            Some(DeletedObjects {
                objects: db
                    .deleted_objects
                    .iter()
                    .map(|(uuid, deletion_time)| DeletedObject {
                        uuid: UUID(*uuid),
                        deletion_time: deletion_time.map(Timestamp::from),
                    })
                    .collect(),
            })
        };

        Ok(KeePassFile {
            meta,
            root: Root {
                group,
                deleted_objects,
            },
        })
    }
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
pub struct Root {
    #[serde(rename = "Group")]
    pub group: Group,

    #[serde(default, rename = "DeletedObjects")]
    pub deleted_objects: Option<DeletedObjects>,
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
        with = "cs_opt_string"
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
        parse_xml(xml.as_bytes(), header_attachments, &mut *cipher)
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
            let db = parse_xml(xml.as_bytes(), &[], &mut *cipher()).unwrap();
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
        let db = parse_xml(xml.as_bytes(), &[], &mut *cipher).unwrap();
        let kdbx = KeePassFile::db_to_xml(&db, &mut *cipher).unwrap();
        let xml = quick_xml::se::to_string_with_root("DeletedObjects", &kdbx.root.deleted_objects).unwrap();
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

        let db = parse_xml(xml.as_bytes(), &attachments, &mut *cipher()).unwrap();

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
            let db =
                parse_xml(xml.as_bytes(), &[], &mut *cipher).unwrap_or_else(|e| panic!("{}: {:?}", what, e));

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
            assert!(
                first.history.as_ref().unwrap().entries[0]
                    .history
                    .as_ref()
                    .is_none_or(|h| h.entries.is_empty()),
                "{}",
                what
            );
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
            parse_xml(xml, &[], &mut *cipher).map(|_| ())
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
}
