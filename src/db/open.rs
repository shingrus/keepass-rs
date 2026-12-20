use thiserror::Error;

use crate::{
    compression::DecompressError,
    config::{DatabaseVersion, KdfConfig},
    db::Database,
    format::{
        kdb::{kdb_kdf_config, parse_kdb},
        kdbx3::{decrypt_kdbx3, kdbx3_kdf_config, parse_kdbx3},
        kdbx4::{decrypt_kdbx4, kdbx4_kdf_config, parse_kdbx4},
        DatabaseVersionParseError,
    },
    limits::{KdfLimit, OpenLimits},
    DatabaseKey,
};

impl Database {
    /// Parse a database from a std::io::Read
    ///
    /// Applies [`OpenLimits::default`]; see [`Database::open_with_limits`].
    pub fn open(source: &mut dyn std::io::Read, key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
        Database::open_with_limits(source, key, &OpenLimits::default())
    }

    /// Parse a database from a std::io::Read, within the given limits
    ///
    /// Whatever the file asks for is checked against `limits` before it is done: see
    /// [`OpenLimits`]. A file over a limit is [`DatabaseOpenError::KdfTooExpensive`],
    /// [`DatabaseOpenError::DecompressedTooLarge`] or [`DatabaseOpenError::GroupNestingTooDeep`].
    pub fn open_with_limits(
        source: &mut dyn std::io::Read,
        key: DatabaseKey,
        limits: &OpenLimits,
    ) -> Result<Database, DatabaseOpenError> {
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;

        Database::parse_with_limits(data.as_ref(), key, limits)
    }

    /// Parse a database from a byte slice
    ///
    /// Applies [`OpenLimits::default`]; see [`Database::parse_with_limits`].
    pub fn parse(data: &[u8], key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
        Database::parse_with_limits(data, key, &OpenLimits::default())
    }

    /// Parse a database from a byte slice, within the given limits
    ///
    /// Whatever the file asks for is checked against `limits` before it is done: see
    /// [`OpenLimits`]. In particular the parameters of the key derivation are checked before
    /// anything is derived or allocated, so that a crafted file is refused at once with
    /// [`DatabaseOpenError::KdfTooExpensive`], whatever the key. An application can then use
    /// [`Database::get_kdf_config`] to show the user what the file asks for, and retry with
    /// higher limits if the user agrees.
    pub fn parse_with_limits(
        data: &[u8],
        key: DatabaseKey,
        limits: &OpenLimits,
    ) -> Result<Database, DatabaseOpenError> {
        let database_version = DatabaseVersion::parse(data)?;

        match database_version {
            DatabaseVersion::KDB(_) => parse_kdb(data, &key, limits),
            DatabaseVersion::KDB2(_) => Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB3(_) => parse_kdbx3(data, &key, limits),
            DatabaseVersion::KDB4(_) => parse_kdbx4(data, &key, limits),
        }
    }

    /// Helper function to load a database into its internal XML chunks
    ///
    /// Applies [`OpenLimits::default`]; see [`Database::get_xml_with_limits`].
    pub fn get_xml(source: &mut dyn std::io::Read, key: DatabaseKey) -> Result<Vec<u8>, DatabaseOpenError> {
        Database::get_xml_with_limits(source, key, &OpenLimits::default())
    }

    /// Helper function to load a database into its internal XML chunks, within the given limits
    ///
    /// The key derivation and decompression limits of [`OpenLimits`] apply; the XML is not parsed,
    /// so the nesting depth is not checked.
    pub fn get_xml_with_limits(
        source: &mut dyn std::io::Read,
        key: DatabaseKey,
        limits: &OpenLimits,
    ) -> Result<Vec<u8>, DatabaseOpenError> {
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;

        let database_version = DatabaseVersion::parse(data.as_ref())?;

        let data = match database_version {
            DatabaseVersion::KDB(_) => return Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB2(_) => return Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB3(_) => decrypt_kdbx3(data.as_ref(), &key, limits)?.2,
            DatabaseVersion::KDB4(_) => decrypt_kdbx4(data.as_ref(), &key, limits)?.3,
        };

        Ok(data)
    }

    /// Get the version of a database without decrypting it
    pub fn get_version(source: &mut dyn std::io::Read) -> Result<DatabaseVersion, DatabaseOpenError> {
        let mut data = vec![0; DatabaseVersion::get_version_header_size()];
        source.read_exact(&mut data)?;
        let version = DatabaseVersion::parse(data.as_ref())?;
        Ok(version)
    }

    /// Get the parameters of the key derivation of a database file, without deriving anything
    ///
    /// The parameters are read from the unencrypted header, which works for KDBX 4, KDBX 3 and
    /// KDB files. They are what [`Database::parse`] checks against [`OpenLimits::default`]
    /// before it derives the key: an application can show them to the user when a file is refused
    /// with [`DatabaseOpenError::KdfTooExpensive`], or check them beforehand with
    /// [`KdfLimits::check`](crate::limits::KdfLimits::check).
    ///
    /// Nothing is verified here: the header may be damaged or altered, which opening the file
    /// reports.
    pub fn get_kdf_config(data: &[u8]) -> Result<KdfConfig, DatabaseOpenError> {
        match DatabaseVersion::parse(data)? {
            DatabaseVersion::KDB(_) => kdb_kdf_config(data),
            DatabaseVersion::KDB2(_) => Err(DatabaseOpenError::UnsupportedVersion),
            DatabaseVersion::KDB3(_) => kdbx3_kdf_config(data),
            DatabaseVersion::KDB4(_) => kdbx4_kdf_config(data),
        }
    }
}

/// Errors that can occur when opening a database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseOpenError {
    /// I/O errors that can occur while reading the database from the source
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// An unexpected end of file was encountered while reading the database
    #[error("Unexpected end of file")]
    UnexpectedEof,

    /// Errors related to parsing the database version from the file header
    #[error(transparent)]
    VersionParse(#[from] DatabaseVersionParseError),

    /// Attempted to open a database with an unsupported version
    #[error("Unsupported database version")]
    UnsupportedVersion,

    /// Errors related to the database key, such as incorrect keys
    #[error(transparent)]
    Key(#[from] crate::key::DatabaseKeyError),

    /// Errors related to decryption
    #[error(transparent)]
    Cryptography(#[from] crate::crypt::CryptographyError),

    /// Errors related to parsing the database format
    #[error(transparent)]
    Format(#[from] DatabaseFormatError),

    /// The file asks for a key derivation that costs more than the limits allow
    ///
    /// Nothing was derived or allocated. `config` holds what the file asks for and `limit` the
    /// limit it exceeds; to open the file regardless, use [`Database::parse_with_limits`] with
    /// higher [`KdfLimits`](crate::limits::KdfLimits).
    #[error("The key derivation of this file is too expensive ({limit}): {config:?}")]
    KdfTooExpensive {
        /// The key derivation parameters in the file
        config: KdfConfig,

        /// The limit they exceed
        limit: KdfLimit,
    },

    /// The data in the file is larger than allowed once decompressed
    #[error("The decompressed data is larger than the limit of {limit} bytes")]
    DecompressedTooLarge {
        /// The limit that was exceeded, see
        /// [`OpenLimits::max_decompressed_size`](crate::limits::OpenLimits::max_decompressed_size)
        limit: u64,
    },

    /// Groups are nested more deeply than allowed
    #[error("Groups are nested more deeply than the limit of {limit} levels")]
    GroupNestingTooDeep {
        /// The limit that was exceeded, see
        /// [`OpenLimits::max_group_depth`](crate::limits::OpenLimits::max_group_depth)
        limit: usize,
    },
}

impl From<DecompressError> for DatabaseOpenError {
    fn from(e: DecompressError) -> Self {
        match e {
            DecompressError::Io(e) => DatabaseOpenError::Io(e),
            DecompressError::TooLarge { limit } => DatabaseOpenError::DecompressedTooLarge { limit },
        }
    }
}

/// Format-specific database parsing errors
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseFormatError {
    /// Errors related to parsing KDB files
    #[error(transparent)]
    Kdb(#[from] crate::format::kdb::KdbOpenError),

    /// Errors related to parsing KDBX3 files
    #[error(transparent)]
    Kdbx3(#[from] crate::format::kdbx3::Kdbx3OpenError),

    /// Errors related to parsing KDBX4 files
    #[error(transparent)]
    Kdbx4(#[from] crate::format::kdbx4::Kdbx4OpenError),
}
