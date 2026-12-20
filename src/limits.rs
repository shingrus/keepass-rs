//! Limits on what opening a database file may cost
//!
//! A database file comes from somewhere the application does not control (a cloud folder, an
//! e-mail attachment), and what the file says about itself is read *before* the key is checked:
//! how expensive the key derivation is, how large the data is after decompression, how deeply
//! the groups are nested. Without limits, a crafted file can make an application run for hours,
//! allocate terabytes or overflow its stack. [`OpenLimits`] caps these, and
//! [`Database::parse`](crate::Database::parse) and the other ways to open a database apply
//! [`OpenLimits::default`]. The `_with_limits` variants take other limits, for example to retry
//! with higher ones after the user has been asked.

use std::{convert::TryFrom, fmt};

use crate::{config::KdfConfig, db::DatabaseOpenError};

/// Default for [`OpenLimits::max_group_depth`]: how deeply `<Group>` elements may be nested
///
/// The root group counts as level 1.
///
/// Opening and saving a database do not use the stack for the nesting of groups (the tree is
/// walked with a stack on the heap), so for them this is a matter of policy: real databases are
/// nested a few levels deep. What does recurse once per level is
/// [`GroupMut::remove`](crate::db::GroupMut::remove) and whatever an application does with the
/// tree. Measured in a debug build on a thread with a 512 KiB stack (the default of a secondary
/// thread on iOS), `remove` overflows at 366 levels: this default stays well below.
pub const DEFAULT_MAX_GROUP_DEPTH: usize = 128;

/// Limits on the cost of the key derivation that a file asks for
///
/// The parameters of the key derivation function are read from the (unauthenticated) file header
/// and used before it is known whether the key is right. These limits bound the time and memory
/// they may cost. Use [`KdfLimits::default`] unless there is a reason not to; [`KdfLimits::unlimited`]
/// accepts whatever a file asks for, which is only safe for files you trust.
///
/// The struct is `#[non_exhaustive]`: build it with [`KdfLimits::default`], [`KdfLimits::unlimited`]
/// or [`KdfLimits::new`] and the `with_*` methods, so that limits can be added without breaking
/// your code.
///
/// ```
/// use keepass::limits::KdfLimits;
///
/// let limits = KdfLimits::default().with_max_argon2_memory(2 * 1024 * 1024 * 1024);
/// assert_eq!(limits.max_argon2_parallelism, 64);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KdfLimits {
    /// The most memory, in bytes, that an Argon2 key derivation may use
    ///
    /// Argon2 uses whole KiB, so both this and the memory in the file are compared in KiB, cutting
    /// off what is left of the last KiB: with a limit of 1 GiB, a file that asks for 1 GiB and
    /// 1023 bytes is accepted (it would use exactly 1 GiB), and one that asks for 1 GiB and 1024
    /// bytes is not.
    pub max_argon2_memory: u64,

    /// The most lanes (degree of parallelism) that an Argon2 key derivation may use
    pub max_argon2_parallelism: u32,

    /// The most work an Argon2 key derivation may do, as memory in KiB times the number of
    /// iterations (passes over the memory)
    pub max_argon2_work: u64,

    /// The most rounds an AES-KDF key derivation may do
    pub max_aes_rounds: u64,
}

impl Default for KdfLimits {
    /// 1 GiB of Argon2 memory, 64 lanes, 64 GiB·passes of Argon2 work and 500 million AES rounds
    fn default() -> Self {
        KdfLimits {
            max_argon2_memory: 1024 * 1024 * 1024,
            max_argon2_parallelism: 64,
            max_argon2_work: 64 * 1024 * 1024,
            max_aes_rounds: 500_000_000,
        }
    }
}

impl KdfLimits {
    /// The default limits, see [`KdfLimits::default`]
    pub fn new() -> Self {
        Self::default()
    }

    /// No limits: accept whatever the file asks for
    ///
    /// Parameters that the Argon2 implementation cannot represent (iterations or memory in KiB
    /// beyond `u32::MAX`) are still refused, as they cannot be run at all.
    pub fn unlimited() -> Self {
        KdfLimits {
            max_argon2_memory: u64::MAX,
            max_argon2_parallelism: u32::MAX,
            max_argon2_work: u64::MAX,
            max_aes_rounds: u64::MAX,
        }
    }

    /// Set [`KdfLimits::max_argon2_memory`]
    pub fn with_max_argon2_memory(mut self, bytes: u64) -> Self {
        self.max_argon2_memory = bytes;
        self
    }

    /// Set [`KdfLimits::max_argon2_parallelism`]
    pub fn with_max_argon2_parallelism(mut self, lanes: u32) -> Self {
        self.max_argon2_parallelism = lanes;
        self
    }

    /// Set [`KdfLimits::max_argon2_work`]
    pub fn with_max_argon2_work(mut self, kib_times_iterations: u64) -> Self {
        self.max_argon2_work = kib_times_iterations;
        self
    }

    /// Set [`KdfLimits::max_aes_rounds`]
    pub fn with_max_aes_rounds(mut self, rounds: u64) -> Self {
        self.max_aes_rounds = rounds;
        self
    }

    /// Check the parameters of a key derivation against the limits
    ///
    /// This does not derive anything and does not allocate. It is what opening a database does
    /// with the parameters read from the file, before it derives a key; call it with the result
    /// of [`Database::get_kdf_config`](crate::Database::get_kdf_config) to find out beforehand
    /// whether a file would be refused.
    ///
    /// Returns the limit that the parameters exceed. For Argon2, iterations and memory that do
    /// not fit what the implementation can run are refused whatever the limits are.
    pub fn check(&self, config: &KdfConfig) -> Result<(), KdfLimit> {
        match config {
            KdfConfig::Aes { rounds } => {
                if *rounds > self.max_aes_rounds {
                    return Err(KdfLimit::AesRounds {
                        max: self.max_aes_rounds,
                    });
                }
            }
            KdfConfig::Argon2 {
                iterations,
                memory,
                parallelism,
                ..
            }
            | KdfConfig::Argon2id {
                iterations,
                memory,
                parallelism,
                ..
            } => {
                // Argon2 uses whole KiB (the bytes of the file are cut down to them), so the limit
                // is compared as KiB: 1 GiB and 1023 bytes is the 1 GiB that is used
                if *memory / 1024 > self.max_argon2_memory / 1024 {
                    return Err(KdfLimit::Argon2Memory {
                        max: self.max_argon2_memory,
                    });
                }
                if *parallelism > self.max_argon2_parallelism {
                    return Err(KdfLimit::Argon2Parallelism {
                        max: self.max_argon2_parallelism,
                    });
                }

                // what a cast to u32 would silently turn into another key derivation
                let kib = argon2_memory_kib(*memory).ok_or(KdfLimit::Argon2UnsupportedMemory {
                    max: (u64::from(u32::MAX) + 1) * 1024 - 1,
                })?;
                let passes = u32::try_from(*iterations).map_err(|_| KdfLimit::Argon2UnsupportedIterations {
                    max: u64::from(u32::MAX),
                })?;

                // two numbers of 32 bits: the product fits 64 bits
                if u64::from(kib) * u64::from(passes) > self.max_argon2_work {
                    return Err(KdfLimit::Argon2Work {
                        max: self.max_argon2_work,
                    });
                }
            }
        }

        Ok(())
    }
}

impl KdfLimits {
    /// [`KdfLimits::check`], with the error that opening a database returns
    pub(crate) fn check_for_open(&self, config: &KdfConfig) -> Result<(), DatabaseOpenError> {
        self.check(config)
            .map_err(|limit| DatabaseOpenError::KdfTooExpensive {
                config: config.clone(),
                limit,
            })
    }
}

/// The memory of an Argon2 key derivation in KiB as the implementation takes it, if it fits
pub(crate) fn argon2_memory_kib(memory_bytes: u64) -> Option<u32> {
    u32::try_from(memory_bytes / 1024).ok()
}

/// A limit on the cost of a key derivation that the parameters in a file exceed
///
/// The parameters themselves are in the [`KdfConfig`] that comes with this in
/// [`DatabaseOpenError::KdfTooExpensive`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KdfLimit {
    /// The Argon2 memory, in bytes, exceeds [`KdfLimits::max_argon2_memory`]
    Argon2Memory {
        /// The limit that applied, in bytes
        max: u64,
    },

    /// The number of Argon2 lanes exceeds [`KdfLimits::max_argon2_parallelism`]
    Argon2Parallelism {
        /// The limit that applied
        max: u32,
    },

    /// Argon2 memory in KiB times iterations exceeds [`KdfLimits::max_argon2_work`]
    Argon2Work {
        /// The limit that applied, in KiB times iterations
        max: u64,
    },

    /// The number of AES-KDF rounds exceeds [`KdfLimits::max_aes_rounds`]
    AesRounds {
        /// The limit that applied
        max: u64,
    },

    /// The Argon2 memory is more than the implementation can use (its KiB must fit 32 bits). This
    /// is not one of the [`KdfLimits`] and applies even to [`KdfLimits::unlimited`].
    Argon2UnsupportedMemory {
        /// The most memory the implementation can use, in bytes
        max: u64,
    },

    /// The number of Argon2 iterations is more than the implementation can run (it must fit 32
    /// bits). This is not one of the [`KdfLimits`] and applies even to [`KdfLimits::unlimited`].
    Argon2UnsupportedIterations {
        /// The most iterations the implementation can run
        max: u64,
    },
}

impl fmt::Display for KdfLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KdfLimit::Argon2Memory { max } => write!(f, "Argon2 memory above {} bytes", max),
            KdfLimit::Argon2Parallelism { max } => write!(f, "Argon2 parallelism above {}", max),
            KdfLimit::Argon2Work { max } => write!(f, "Argon2 work (KiB × iterations) above {}", max),
            KdfLimit::AesRounds { max } => write!(f, "AES-KDF rounds above {}", max),
            KdfLimit::Argon2UnsupportedMemory { max } => {
                write!(f, "Argon2 memory above the {} bytes that can be used", max)
            }
            KdfLimit::Argon2UnsupportedIterations { max } => {
                write!(f, "Argon2 iterations above the {} that can be run", max)
            }
        }
    }
}

/// Limits on what opening a database may cost: key derivation, decompression and nesting
///
/// [`OpenLimits::default`] is what [`Database::parse`](crate::Database::parse),
/// [`Database::open`](crate::Database::open) and [`Database::get_xml`](crate::Database::get_xml)
/// apply. The `_with_limits` variants of those take limits explicitly.
///
/// The struct is `#[non_exhaustive]`: build it with [`OpenLimits::default`],
/// [`OpenLimits::unlimited`] or [`OpenLimits::new`] and the `with_*` methods.
///
/// # What is read and what is not
///
/// Unknown elements inside `Group`, `Entry` and `Meta` are ignored when a database is read, and
/// are therefore not written back when it is saved: what the library does not model is lost with
/// the next save. (Unknown elements elsewhere, such as in the document or in `Root`, are skipped
/// too.) A file that another program wrote with fields of its own keeps only the ones that this
/// library knows.
///
/// # Saving with the same limits
///
/// An application that raised [`OpenLimits::max_group_depth`] to open a file must save it with the
/// same limits ([`Database::save_with_limits`](crate::Database::save_with_limits)): saving with
/// [`Database::save`](crate::Database::save) applies the default limits and refuses a database
/// whose groups are nested more deeply, with
/// [`DatabaseSaveError::GroupNestingTooDeep`](crate::db::DatabaseSaveError::GroupNestingTooDeep).
///
/// ```
/// use keepass::limits::{KdfLimits, OpenLimits};
///
/// let limits = OpenLimits::default()
///     .with_kdf(KdfLimits::default().with_max_argon2_memory(2 * 1024 * 1024 * 1024))
///     .with_max_decompressed_size(256 * 1024 * 1024);
/// assert_eq!(limits.max_group_depth, 128);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenLimits {
    /// Limits on the cost of the key derivation
    pub kdf: KdfLimits,

    /// The most data, in bytes, that decompressing the payload of a file may produce
    ///
    /// The limit applies to the payload and, for KDBX 3 files, separately to the sum of all
    /// compressed attachments in it: KDBX 3 keeps its binaries, compressed one by one, in the
    /// XML, so a file can use up to twice the limit (the payload and then the attachments).
    ///
    /// What to expect of the memory that opening uses, for a payload that decompresses to `n`
    /// bytes (never more than the limit): the buffer for the decompressed data grows with what is
    /// produced, not for the limit up front, and holds little more than `n` bytes once it is
    /// complete (while it grows it can briefly be a quarter larger, and a copy is made if the
    /// allocator cannot extend it in place). Then the protected values are decrypted, which makes
    /// one more copy of the XML (it is wiped after use), so the peak is about `2 * n` bytes, plus
    /// the database that is built from it. For a KDBX 3 file add the attachments, which are
    /// decompressed up to the same limit again. A limit of 1 GiB therefore allows a peak of a
    /// few GiB; lower it for applications that run where memory is tight.
    pub max_decompressed_size: u64,

    /// How deeply groups may be nested, the root group being level 1
    ///
    /// Opening and saving do not use the stack for the nesting, but removing a group, and most
    /// things an application does with the tree of groups, recurse once per level. The default is
    /// safe on a thread with a 512 KiB stack for removing a group. Raise it only if you know the
    /// stack you run on.
    pub max_group_depth: usize,
}

impl Default for OpenLimits {
    /// [`KdfLimits::default`], 1 GiB of decompressed data and [`DEFAULT_MAX_GROUP_DEPTH`] levels
    fn default() -> Self {
        OpenLimits {
            kdf: KdfLimits::default(),
            max_decompressed_size: 1024 * 1024 * 1024,
            max_group_depth: DEFAULT_MAX_GROUP_DEPTH,
        }
    }
}

impl From<KdfLimits> for OpenLimits {
    /// The default limits, except for the key derivation
    fn from(kdf: KdfLimits) -> Self {
        OpenLimits::default().with_kdf(kdf)
    }
}

impl OpenLimits {
    /// The default limits, see [`OpenLimits::default`]
    pub fn new() -> Self {
        Self::default()
    }

    /// No limits: accept whatever the file asks for
    ///
    /// Only safe for files you trust: a file can make the key derivation run for hours or allocate
    /// all memory, and nest groups so deeply that removing one overflows the stack, which aborts
    /// the process.
    pub fn unlimited() -> Self {
        OpenLimits {
            kdf: KdfLimits::unlimited(),
            max_decompressed_size: u64::MAX,
            max_group_depth: usize::MAX,
        }
    }

    /// Set [`OpenLimits::kdf`]
    pub fn with_kdf(mut self, kdf: KdfLimits) -> Self {
        self.kdf = kdf;
        self
    }

    /// Set [`OpenLimits::max_decompressed_size`]
    pub fn with_max_decompressed_size(mut self, bytes: u64) -> Self {
        self.max_decompressed_size = bytes;
        self
    }

    /// Set [`OpenLimits::max_group_depth`]
    pub fn with_max_group_depth(mut self, levels: usize) -> Self {
        self.max_group_depth = levels;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argon2(memory: u64, iterations: u64, parallelism: u32) -> KdfConfig {
        KdfConfig::Argon2id {
            memory,
            iterations,
            parallelism,
            version: argon2::Version::Version13,
        }
    }

    #[test]
    fn defaults_are_as_documented() {
        let l = KdfLimits::default();
        assert_eq!(l.max_argon2_memory, 1 << 30);
        assert_eq!(l.max_argon2_parallelism, 64);
        assert_eq!(l.max_argon2_work, 64 * 1024 * 1024);
        assert_eq!(l.max_aes_rounds, 500_000_000);
        assert_eq!(KdfLimits::new(), l);

        let o = OpenLimits::default();
        assert_eq!(o.kdf, l);
        assert_eq!(o.max_decompressed_size, 1 << 30);
        assert_eq!(o.max_group_depth, DEFAULT_MAX_GROUP_DEPTH);
    }

    #[test]
    fn the_boundaries_are_inclusive() {
        let l = KdfLimits::default();

        assert_eq!(l.check(&KdfConfig::Aes { rounds: 500_000_000 }), Ok(()));
        assert_eq!(
            l.check(&KdfConfig::Aes { rounds: 500_000_001 }),
            Err(KdfLimit::AesRounds { max: 500_000_000 })
        );

        assert_eq!(l.check(&argon2(1 << 30, 64, 64)), Ok(()));
        // Argon2 uses whole KiB: what is more than 1 GiB is a KiB more
        assert_eq!(l.check(&argon2((1 << 30) + 1, 1, 1)), Ok(()));
        assert_eq!(l.check(&argon2((1 << 30) + 1023, 1, 1)), Ok(()));
        assert_eq!(
            l.check(&argon2((1 << 30) + 1024, 1, 1)),
            Err(KdfLimit::Argon2Memory { max: 1 << 30 })
        );
        // a limit that is not a whole number of KiB is cut down to KiB as well
        let l2 = KdfLimits::default().with_max_argon2_memory(4096 + 1000);
        assert_eq!(l2.check(&argon2(4096 + 1023, 1, 1)), Ok(()));
        assert_eq!(
            l2.check(&argon2(4096 + 1024, 1, 1)),
            Err(KdfLimit::Argon2Memory { max: 4096 + 1000 })
        );
        assert_eq!(
            l.check(&argon2(1 << 20, 1, 65)),
            Err(KdfLimit::Argon2Parallelism { max: 64 })
        );
        // 1 GiB is 1024 * 1024 KiB: 64 iterations of that is exactly the limit
        assert_eq!(
            l.check(&argon2(1 << 30, 65, 1)),
            Err(KdfLimit::Argon2Work {
                max: 64 * 1024 * 1024
            })
        );
    }

    #[test]
    fn what_does_not_fit_the_implementation_is_refused_even_without_limits() {
        let l = KdfLimits::unlimited();

        assert_eq!(l.check(&argon2(1 << 30, 50, 4)), Ok(()));
        assert_eq!(l.check(&KdfConfig::Aes { rounds: u64::MAX }), Ok(()));

        // the largest memory whose KiB fit 32 bits, and one more KiB
        let max_memory = (u64::from(u32::MAX) + 1) * 1024 - 1;
        assert_eq!(l.check(&argon2(max_memory, 1, 1)), Ok(()));
        assert!(matches!(
            l.check(&argon2(max_memory + 1, 1, 1)),
            Err(KdfLimit::Argon2UnsupportedMemory { .. })
        ));
        assert!(matches!(
            l.check(&argon2(u64::MAX, 1, 1)),
            Err(KdfLimit::Argon2UnsupportedMemory { .. })
        ));

        assert_eq!(l.check(&argon2(1 << 20, u64::from(u32::MAX), 1)), Ok(()));
        assert!(matches!(
            l.check(&argon2(1 << 20, u64::from(u32::MAX) + 1, 1)),
            Err(KdfLimit::Argon2UnsupportedIterations { .. })
        ));
        assert!(matches!(
            l.check(&argon2(1 << 20, u64::MAX, 1)),
            Err(KdfLimit::Argon2UnsupportedIterations { .. })
        ));
    }

    #[test]
    fn work_does_not_overflow() {
        // the most Argon2 can be asked for: 2^32-1 KiB, 2^32-1 iterations
        let memory = (u64::from(u32::MAX) + 1) * 1024 - 1;
        let work = u64::from(u32::MAX) * u64::from(u32::MAX);

        let l = KdfLimits::unlimited().with_max_argon2_work(work);
        assert_eq!(l.check(&argon2(memory, u64::from(u32::MAX), 1)), Ok(()));
        let l = KdfLimits::unlimited().with_max_argon2_work(work - 1);
        assert_eq!(
            l.check(&argon2(memory, u64::from(u32::MAX), 1)),
            Err(KdfLimit::Argon2Work { max: work - 1 })
        );
    }

    #[test]
    fn builders_set_one_field() {
        let l = KdfLimits::default()
            .with_max_argon2_memory(1)
            .with_max_argon2_parallelism(2)
            .with_max_argon2_work(3)
            .with_max_aes_rounds(4);
        assert_eq!(
            (
                l.max_argon2_memory,
                l.max_argon2_parallelism,
                l.max_argon2_work,
                l.max_aes_rounds
            ),
            (1, 2, 3, 4)
        );

        let o = OpenLimits::from(l.clone())
            .with_max_decompressed_size(5)
            .with_max_group_depth(6);
        assert_eq!(o.kdf, l);
        assert_eq!((o.max_decompressed_size, o.max_group_depth), (5, 6));
    }
}
