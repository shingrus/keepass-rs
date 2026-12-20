use thiserror::Error;

use crate::{
    config::{DatabaseVersion, KdfConfig},
    db::Database,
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

        match self.config.version {
            DatabaseVersion::KDB(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB2(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB3(_) => Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone())),
            DatabaseVersion::KDB4(_) => dump_kdbx4(self, &key, destination),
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
