use std::{borrow::Cow, collections::HashSet, fmt};

use thiserror::Error;

use crate::{
    config::{DatabaseVersion, KdfConfig},
    db::{Database, Entry, EntryId, GroupId},
    format::xml_db::{is_xml10_char, strip_invalid_xml_chars},
    limits::{KdfLimit, KdfLimits, OpenLimits},
    DatabaseKey, CURRENT_TARGET_DATABASE_VERSION,
};

impl Database {
    /// Upgrades the database to the current format version supported for saving.
    ///
    /// KDBX 4.0 and KDBX 3.x databases can be upgraded. The upgrade is one-way: the database is
    /// written as KDBX 4.1 from then on.
    ///
    /// For a KDBX 3.x database everything it holds is kept, and what KDBX 4 stores differently is
    /// converted when the database is saved: attachments move from the XML document to the inner
    /// header, timestamps are written in the binary encoding, and the header hash in the XML
    /// document gives way to the header authentication of KDBX 4. Outer cipher, compression and
    /// key derivation settings stay as they are, so a database that used AES-KDF keeps it; set
    /// [`DatabaseConfig::kdf_config`](crate::config::DatabaseConfig) to move it to Argon2. The
    /// cipher for protected values becomes ChaCha20, as KeePass does on the same upgrade.
    pub fn upgrade(&mut self) -> Result<(), DatabaseUpgradeError> {
        let can_upgrade = match (&self.config.version, &CURRENT_TARGET_DATABASE_VERSION) {
            (DatabaseVersion::KDB4(current), DatabaseVersion::KDB4(target)) => current < target,
            (DatabaseVersion::KDB3(_), DatabaseVersion::KDB4(_)) => true,
            _ => false,
        };

        if can_upgrade {
            if matches!(self.config.version, DatabaseVersion::KDB3(_)) {
                self.config.inner_cipher_config = crate::config::InnerCipherConfig::ChaCha20;
            }
            self.config.version = CURRENT_TARGET_DATABASE_VERSION;
            return Ok(());
        }

        if self.config.version == CURRENT_TARGET_DATABASE_VERSION {
            return Ok(());
        }

        Err(DatabaseUpgradeError {
            from_version: self.config.version.clone(),
            to_version: CURRENT_TARGET_DATABASE_VERSION,
        })
    }

    /// Saves the database to the given destination, using the provided key for encryption.
    ///
    /// Groups nested deeper than the default of
    /// [`OpenLimits::max_group_depth`](crate::limits::OpenLimits::max_group_depth) are refused with
    /// [`DatabaseSaveError::GroupNestingTooDeep`] before anything is written; see
    /// [`Database::save_with_limits`]. **An application that raised
    /// [`OpenLimits::max_group_depth`](crate::limits::OpenLimits::max_group_depth) to open a
    /// database must save it with [`Database::save_with_limits`] and the same limits**: this
    /// method applies the default, and refuses a database that was opened with a higher one if
    /// its groups are nested more deeply.
    ///
    /// Elements that the library does not model, such as unknown elements inside `Group`,
    /// `Entry` and `Meta`, are ignored when a database is opened and so are not written (see
    /// [`OpenLimits`]).
    ///
    /// # Characters XML cannot hold
    ///
    /// The document in the file is XML 1.0, which cannot hold U+0000 to U+0008, U+000B, U+000C,
    /// U+000E to U+001F, U+FFFE and U+FFFF (KeePassXC refuses a file that has one). They are left
    /// out of every text and name that is written, as KeePassXC does when it writes a file; the
    /// text of protected values is not affected. This happens **only in the written bytes**: the
    /// database in memory keeps the text it has, so it differs from the saved file until it is
    /// reloaded from it. Merging the saved file into the database later can therefore report an
    /// entry that holds such a character as changed on both sides.
    ///
    /// Two names of one entry (or of one version of its history) that are not the same, but are
    /// once these characters are left out, would be written as a duplicate name and one of the
    /// two would be lost: the field names, the attachment names and the custom data keys of
    /// entries, of groups and of the metadata are checked for that, and the save is refused with
    /// [`DatabaseSaveError::NameCollision`] before anything is written.
    ///
    /// # Key derivation settings
    ///
    /// The key derivation in [`DatabaseConfig::kdf_config`](crate::config::DatabaseConfig) is used
    /// as it is and *not* checked against any limit: saving is the application's own choice, and
    /// it is not blocked. But [`Database::open`] and [`Database::parse`] refuse a file whose key
    /// derivation exceeds [`KdfLimits::default`](crate::limits::KdfLimits), so a database saved
    /// with, say, 2 GiB of Argon2 memory or 100 lanes can only be opened again with higher
    /// limits (see [`Database::parse_with_limits`]). Use
    /// [`KdfLimits::check`](crate::limits::KdfLimits::check) on the configuration to find out
    /// beforehand. Settings that Argon2 cannot run at all (more than `u32::MAX` iterations, or
    /// memory above 4 TiB) are refused with [`DatabaseSaveError::UnsupportedKdfConfig`] before
    /// anything is written, instead of being truncated into another key derivation.
    pub fn save(
        &self,
        destination: &mut dyn std::io::Write,
        key: DatabaseKey,
    ) -> Result<(), DatabaseSaveError> {
        self.save_with_limits(destination, key, &OpenLimits::default())
    }

    /// Saves the database like [`Database::save`], with a different limit on the nesting of groups
    ///
    /// Only [`OpenLimits::max_group_depth`] applies when saving. An application that opened a file
    /// with a raised `max_group_depth` must save it with the same limits (pass the `OpenLimits` it
    /// opened with): with a lower one, a database whose groups are nested more deeply is refused
    /// with [`DatabaseSaveError::GroupNestingTooDeep`] before anything is written. The limits on
    /// the key derivation and on decompression are not applied: see [`Database::save`].
    ///
    /// Characters that XML cannot hold are left out of the written bytes only, and names that
    /// become equal without them are refused with [`DatabaseSaveError::NameCollision`]: see
    /// [`Database::save`].
    pub fn save_with_limits(
        &self,
        destination: &mut dyn std::io::Write,
        key: DatabaseKey,
        limits: &OpenLimits,
    ) -> Result<(), DatabaseSaveError> {
        use crate::format::kdbx4::dump_kdbx4;

        // Key derivation settings that cannot be run at all (not those that are merely expensive)
        // are refused before anything is written, and not truncated into another key derivation.
        KdfLimits::unlimited()
            .check(&self.config.kdf_config)
            .map_err(|limit| DatabaseSaveError::UnsupportedKdfConfig {
                config: self.config.kdf_config.clone(),
                limit,
            })?;

        // Writing does not use the stack for the nesting, but what an application does with a
        // database that deep (removing a group, walking the tree) does: refuse what is nested more
        // deeply than the limit, before anything is derived or written.
        if self.max_group_depth() > limits.max_group_depth {
            return Err(DatabaseSaveError::GroupNestingTooDeep {
                limit: limits.max_group_depth,
            });
        }

        // Names that are the same once the characters XML cannot hold are left out would be
        // written as one name, and one of them would be lost.
        self.check_name_collisions()?;

        match self.config.version {
            DatabaseVersion::KDB(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB2(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB3(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB4(_) => dump_kdbx4(self, &key, destination),
        }
    }
}

impl Database {
    /// Check that no two names of the same kind, in the same place, become equal once the
    /// characters XML cannot hold are left out of them: the field names, attachment names and
    /// custom data keys of every entry and of every version in its history, and the custom data
    /// keys of every group and of the metadata.
    ///
    /// Only a map with a name that has such a character needs its names compared: without one,
    /// the names are the same as they are written, and they differ as the keys of a map do.
    pub(crate) fn check_name_collisions(&self) -> Result<(), DatabaseSaveError> {
        fn check<'a>(
            kind: NameKind,
            location: impl FnOnce() -> NameLocation,
            names: impl Iterator<Item = &'a String> + Clone,
        ) -> Result<(), DatabaseSaveError> {
            if names.clone().all(|name| name.chars().all(is_xml10_char)) {
                return Ok(());
            }

            let mut seen: HashSet<Cow<'_, str>> = HashSet::new();
            for name in names {
                let stripped = strip_invalid_xml_chars(name);
                if seen.contains(&stripped) {
                    return Err(DatabaseSaveError::NameCollision {
                        kind,
                        location: location(),
                        name: stripped.into_owned(),
                    });
                }
                seen.insert(stripped);
            }

            Ok(())
        }

        fn check_entry(entry: &Entry, location: impl Fn() -> NameLocation) -> Result<(), DatabaseSaveError> {
            check(NameKind::Field, &location, entry.fields.keys())?;
            check(NameKind::Attachment, &location, entry.attachments.keys())?;
            check(NameKind::CustomDataKey, &location, entry.custom_data.keys())
        }

        check(
            NameKind::CustomDataKey,
            || NameLocation::Meta,
            self.meta.custom_data.keys(),
        )?;

        for (id, group) in &self.groups {
            check(
                NameKind::CustomDataKey,
                || NameLocation::Group(*id),
                group.custom_data.keys(),
            )?;
        }

        for (id, entry) in &self.entries {
            check_entry(entry, || NameLocation::Entry(*id))?;

            if let Some(history) = &entry.history {
                for (version, old) in history.entries.iter().enumerate() {
                    check_entry(old, || NameLocation::EntryHistory { entry: *id, version })?;
                }
            }
        }

        Ok(())
    }
}

/// What the names are that [`DatabaseSaveError::NameCollision`] reports
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameKind {
    /// The names of the fields of an entry
    Field,

    /// The names of the attachments of an entry
    Attachment,

    /// The keys of custom data
    CustomDataKey,
}

impl fmt::Display for NameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NameKind::Field => "field",
            NameKind::Attachment => "attachment",
            NameKind::CustomDataKey => "custom data key",
        })
    }
}

/// Where the names are that [`DatabaseSaveError::NameCollision`] reports
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameLocation {
    /// The current version of an entry
    Entry(EntryId),

    /// A version in the history of an entry
    EntryHistory {
        /// The entry the history belongs to
        entry: EntryId,

        /// The position of the version in the history (0 is the oldest)
        version: usize,
    },

    /// A group
    Group(GroupId),

    /// The metadata of the database
    Meta,
}

impl fmt::Display for NameLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NameLocation::Entry(id) => write!(f, "entry {id}"),
            NameLocation::EntryHistory { entry, version } => {
                write!(f, "version {version} in the history of entry {entry}")
            }
            NameLocation::Group(id) => write!(f, "group {id}"),
            NameLocation::Meta => f.write_str("the database metadata"),
        }
    }
}

/// Error returned when a database cannot be upgraded to the current version.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("Upgrading database from {from_version} to {to_version} is not supported")]
pub struct DatabaseUpgradeError {
    /// Version of the database before the attempted upgrade.
    pub from_version: DatabaseVersion,

    /// Version to which the database would have been upgraded.
    pub to_version: DatabaseVersion,
}

/// Errors that can occur during saving of the database to a KDBX file
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseSaveError {
    /// I/O errors that can occur while writing the database to the destination, such as file system errors
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Errors related to XML serialization of the database
    #[error(transparent)]
    Serialization(#[from] quick_xml::SeError),

    /// Errors related to database key operations
    #[error(transparent)]
    Key(#[from] crate::key::DatabaseKeyError),

    /// Errors related to encryption operations
    #[error(transparent)]
    Cryptography(#[from] crate::crypt::CryptographyError),

    /// Errors related to random number generation
    #[error(transparent)]
    Random(#[from] getrandom::Error),

    /// The key derivation settings of the database cannot be used: Argon2 can run at most
    /// `u32::MAX` iterations and 4 TiB of memory. Nothing was written.
    #[error("The key derivation settings cannot be used ({limit}): {config:?}")]
    UnsupportedKdfConfig {
        /// The key derivation settings of the database
        config: KdfConfig,

        /// What they exceed
        limit: KdfLimit,
    },

    /// The groups are nested more deeply than the limit allows
    #[error("Groups are nested more deeply than the limit of {limit} levels")]
    GroupNestingTooDeep {
        /// The limit that was exceeded, see
        /// [`OpenLimits::max_group_depth`](crate::limits::OpenLimits::max_group_depth)
        limit: usize,
    },

    /// Two names of the same kind in one place are not the same, but they are once the characters
    /// that XML 1.0 cannot hold are left out of them (see [`Database::save`]). The file would hold
    /// them as one name and one of the two would be lost. Nothing was written.
    ///
    /// Rename or remove one of them, or remove the characters from both.
    #[error(
        "Two {kind} names of {location} are the same once the characters XML 1.0 cannot hold are left out: {name:?}"
    )]
    NameCollision {
        /// What the names are
        kind: NameKind,

        /// Where they are
        location: NameLocation,

        /// The name as it would be written, without the characters XML cannot hold (the name
        /// itself, not a value)
        name: String,
    },

    /// Attempted to save a database with an unsupported version.
    #[error(
        "Saving database version {0} is not supported; call Database::upgrade before saving it as {CURRENT_TARGET_DATABASE_VERSION}"
    )]
    UnsupportedVersion(DatabaseVersion),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_version_error_suggests_kdbx41_upgrade() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(0);

        let error = db
            .save(&mut Vec::new(), DatabaseKey::new().with_password("test"))
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            "Saving database version KDBX4.0 is not supported; call Database::upgrade before saving it as KDBX4.1"
        );
    }

    #[test]
    fn kdbx40_database_can_be_upgraded_and_saved() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(0);
        let key = DatabaseKey::new().with_password("test");
        let mut output = Vec::new();

        db.upgrade().unwrap();
        db.save(&mut output, key.clone()).unwrap();

        let reopened = Database::open(&mut output.as_slice(), key).unwrap();
        assert_eq!(reopened.config.version, CURRENT_TARGET_DATABASE_VERSION);
        assert_eq!(db.config.version, CURRENT_TARGET_DATABASE_VERSION);
    }

    #[test]
    fn upgrade_does_not_downgrade_a_newer_database() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(2);

        let error = db.upgrade().unwrap_err();

        assert_eq!(error.from_version, DatabaseVersion::KDB4(2));
        assert_eq!(error.to_version, CURRENT_TARGET_DATABASE_VERSION);
        assert_eq!(db.config.version, DatabaseVersion::KDB4(2));
    }

    #[test]
    fn upgrading_current_database_is_a_noop() {
        let mut db = Database::new();

        db.upgrade().unwrap();

        assert_eq!(db.config.version, CURRENT_TARGET_DATABASE_VERSION);
    }

    #[test]
    fn kdbx3_database_can_be_upgraded_and_saved() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB3(1);
        db.config.inner_cipher_config = crate::config::InnerCipherConfig::Salsa20;
        db.config.kdf_config = crate::config::KdfConfig::Aes { rounds: 100 };
        let key = DatabaseKey::new().with_password("test");
        let mut output = Vec::new();

        assert!(matches!(
            db.save(&mut Vec::new(), key.clone()),
            Err(DatabaseSaveError::UnsupportedVersion(DatabaseVersion::KDB3(1)))
        ));

        db.upgrade().unwrap();
        db.save(&mut output, key.clone()).unwrap();

        let reopened = Database::open(&mut output.as_slice(), key).unwrap();
        assert_eq!(reopened.config.version, CURRENT_TARGET_DATABASE_VERSION);
        assert_eq!(
            reopened.config.inner_cipher_config,
            crate::config::InnerCipherConfig::ChaCha20
        );
        assert_eq!(
            reopened.config.kdf_config,
            crate::config::KdfConfig::Aes { rounds: 100 }
        );
        assert_eq!(db, reopened);
    }

    #[test]
    fn upgrade_does_not_convert_kdb_databases() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB(3);

        let error = db.upgrade().unwrap_err();

        assert_eq!(error.from_version, DatabaseVersion::KDB(3));
        assert_eq!(error.to_version, CURRENT_TARGET_DATABASE_VERSION);
        assert_eq!(db.config.version, DatabaseVersion::KDB(3));
    }
}
