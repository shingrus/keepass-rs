use std::convert::{TryFrom, TryInto};

use aes::Aes256;
use cipher::{BlockCipherEncrypt, KeyInit};
use hybrid_array::{typenum::U32, Array as GenericArray};
use sha2::{Digest, Sha256};

use super::CryptographyError;
use crate::limits::argon2_memory_kib;

pub(crate) trait Kdf {
    fn transform_key(
        &self,
        composite_key: &GenericArray<u8, U32>,
    ) -> Result<GenericArray<u8, U32>, CryptographyError>;
}

pub struct AesKdf {
    pub seed: Vec<u8>,
    pub rounds: u64,
}

impl Kdf for AesKdf {
    #[allow(clippy::indexing_slicing)] // Slicing is safe because composite_key is always 32 bytes
    fn transform_key(
        &self,
        composite_key: &GenericArray<u8, U32>,
    ) -> Result<GenericArray<u8, U32>, CryptographyError> {
        let seed_arr = self
            .seed
            .as_slice()
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;
        let cipher = Aes256::new(&seed_arr);
        let mut block1: GenericArray<u8, _> = composite_key[..16]
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;
        let mut block2: GenericArray<u8, _> = composite_key[16..]
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;
        for _ in 0..self.rounds {
            cipher.encrypt_block(&mut block1);
            cipher.encrypt_block(&mut block2);
        }

        let mut digest = Sha256::new();

        digest.update(block1);
        digest.update(block2);

        Ok(digest.finalize())
    }
}

pub struct Argon2Kdf {
    pub memory: u64,
    pub salt: Vec<u8>,
    pub iterations: u64,
    pub parallelism: u32,
    pub version: argon2::Version,
    pub variant: argon2::Variant,
}

/// The most lanes that are run in parallel, a thread each: files that ask for more are derived
/// sequentially. This is also the default of
/// [`KdfLimits::max_argon2_parallelism`](crate::limits::KdfLimits::max_argon2_parallelism), so
/// that a file within the default limits is always run in parallel.
const MAX_PARALLEL_LANES: u32 = 64;

/// Whether the lanes of an Argon2 key derivation get a thread each
///
/// The result of Argon2 depends on the number of lanes but not on how they are run. rust-argon2
/// starts one thread per lane (for every slice of every pass) in parallel mode, so it is parallel
/// for 2 up to [`MAX_PARALLEL_LANES`] lanes, and sequential for one lane (there is nothing to run
/// in parallel) and for more lanes than that (a crafted file could otherwise start thousands of
/// threads). The number of cores does not matter: with fewer cores than lanes the threads still
/// finish sooner than the same work one lane after the other (measured: with 16 lanes on a
/// machine with 10 cores, sequential is 6 times slower), and the files that other applications
/// write ask for 8 to 16 lanes, wherever they are opened, on a phone as well.
fn thread_mode(lanes: u32) -> argon2::ThreadMode {
    // Disable Argon2 multithreading on wasm32 targets to avoid panics on platforms without thread support.
    if cfg!(target_arch = "wasm32") {
        return argon2::ThreadMode::Sequential;
    }

    if lanes > 1 && lanes <= MAX_PARALLEL_LANES {
        argon2::ThreadMode::Parallel
    } else {
        argon2::ThreadMode::Sequential
    }
}

impl Argon2Kdf {
    fn transform_key_with_mode(
        &self,
        composite_key: &GenericArray<u8, U32>,
        thread_mode: argon2::ThreadMode,
    ) -> Result<GenericArray<u8, U32>, CryptographyError> {
        // Values that do not fit are errors: a cast would derive a different key.
        let mem_cost = argon2_memory_kib(self.memory).ok_or(CryptographyError::KdfParameterOutOfRange {
            parameter: "Argon2 memory",
        })?;
        let time_cost =
            u32::try_from(self.iterations).map_err(|_| CryptographyError::KdfParameterOutOfRange {
                parameter: "Argon2 iterations",
            })?;

        let config = argon2::Config {
            thread_mode,
            ad: &[],
            hash_length: 32,
            lanes: self.parallelism,
            mem_cost,
            secret: &[],
            time_cost,
            variant: self.variant,
            version: self.version,
        };

        let key = argon2::hash_raw(composite_key, &self.salt, &config)?;

        key.as_slice()
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))
    }
}

impl Kdf for Argon2Kdf {
    fn transform_key(
        &self,
        composite_key: &GenericArray<u8, U32>,
    ) -> Result<GenericArray<u8, U32>, CryptographyError> {
        self.transform_key_with_mode(composite_key, thread_mode(self.parallelism))
    }
}

#[cfg(test)]
mod tests {
    use argon2::{hash_raw, Config, ThreadMode, Variant, Version};
    use hybrid_array::{typenum::U32, Array as GenericArray};

    use super::{thread_mode, AesKdf, Argon2Kdf, Kdf};

    #[test]
    fn argon2_memory_is_interpreted_as_bytes() {
        let composite_key = GenericArray::<u8, U32>::from([7_u8; 32]);
        let salt = vec![9_u8; 32];
        let kdf = Argon2Kdf {
            memory: 64 * 1024,
            salt: salt.clone(),
            iterations: 1,
            parallelism: 1,
            version: Version::Version13,
            variant: Variant::Argon2id,
        };

        let expected = hash_raw(
            &composite_key,
            &salt,
            &Config {
                thread_mode: ThreadMode::Parallel,
                ad: &[],
                hash_length: 32,
                lanes: 1,
                mem_cost: 64,
                secret: &[],
                time_cost: 1,
                variant: Variant::Argon2id,
                version: Version::Version13,
            },
        )
        .expect("argon2 test vector should derive successfully");

        let actual = kdf
            .transform_key(&composite_key)
            .expect("argon2 kdf should derive successfully");

        assert_eq!(actual.as_slice(), expected.as_slice());
    }

    /// Parameters that the Argon2 implementation refuses must be errors (they come from the file),
    /// and so must a key derivation with a seed of the wrong size. Only parameters that fail
    /// before any memory is allocated are tried here.
    #[test]
    fn invalid_kdf_parameters_are_errors() {
        let composite_key = GenericArray::<u8, U32>::from([7_u8; 32]);
        let kdf = |memory: u64, iterations: u64, parallelism: u32, salt: usize| Argon2Kdf {
            memory,
            salt: vec![9_u8; salt],
            iterations,
            parallelism,
            version: Version::Version13,
            variant: Variant::Argon2id,
        };

        assert!(kdf(64 * 1024, 1, 1, 32).transform_key(&composite_key).is_ok());

        for (what, k) in [
            ("no lanes", kdf(64 * 1024, 1, 0, 32)),
            ("too many lanes", kdf(64 * 1024, 1, u32::MAX, 32)),
            ("no iterations", kdf(64 * 1024, 0, 1, 32)),
            ("no memory", kdf(0, 1, 1, 32)),
            ("too little memory", kdf(7 * 1024, 1, 1, 32)),
            ("too little memory for the lanes", kdf(64 * 1024, 1, 100, 32)),
            ("a salt of 0 bytes", kdf(64 * 1024, 1, 1, 0)),
            ("a salt of 7 bytes", kdf(64 * 1024, 1, 1, 7)),
        ] {
            assert!(k.transform_key(&composite_key).is_err(), "{}", what);
        }

        for seed in [0usize, 1, 31, 33, 64] {
            let aes = AesKdf {
                seed: vec![1; seed],
                rounds: 1,
            };
            assert!(
                aes.transform_key(&composite_key).is_err(),
                "AES seed of {} bytes",
                seed
            );
        }
    }
    fn argon2_kdf(
        memory: u64,
        iterations: u64,
        parallelism: u32,
        variant: Variant,
        version: Version,
    ) -> Argon2Kdf {
        Argon2Kdf {
            memory,
            salt: (0..32).collect(),
            iterations,
            parallelism,
            version,
            variant,
        }
    }

    /// The lanes are part of the result, the threads that run them are not
    #[test]
    fn the_key_does_not_depend_on_how_the_lanes_are_run() {
        let composite_key = GenericArray::<u8, U32>::from([3_u8; 32]);

        for variant in [Variant::Argon2d, Variant::Argon2id] {
            for version in [Version::Version10, Version::Version13] {
                for lanes in [1u32, 2, 3, 4, 7, 16] {
                    let kdf = argon2_kdf(256 * 1024, 2, lanes, variant, version);

                    let parallel = kdf
                        .transform_key_with_mode(&composite_key, ThreadMode::Parallel)
                        .unwrap();
                    let sequential = kdf
                        .transform_key_with_mode(&composite_key, ThreadMode::Sequential)
                        .unwrap();
                    let chosen = kdf.transform_key(&composite_key).unwrap();

                    assert_eq!(
                        parallel, sequential,
                        "{:?} {:?} {} lanes",
                        variant, version, lanes
                    );
                    assert_eq!(chosen, sequential, "{:?} {:?} {} lanes", variant, version, lanes);
                }
            }
        }

        // a different number of lanes is a different key
        let one = argon2_kdf(256 * 1024, 2, 1, Variant::Argon2id, Version::Version13);
        let two = argon2_kdf(256 * 1024, 2, 2, Variant::Argon2id, Version::Version13);
        assert_ne!(
            one.transform_key(&composite_key).unwrap(),
            two.transform_key(&composite_key).unwrap()
        );
    }

    #[test]
    fn lanes_up_to_the_most_are_run_in_parallel() {
        if cfg!(target_arch = "wasm32") {
            assert_eq!(thread_mode(8), ThreadMode::Sequential);
            return;
        }

        // one lane has nothing to run in parallel
        assert_eq!(thread_mode(0), ThreadMode::Sequential);
        assert_eq!(thread_mode(1), ThreadMode::Sequential);
        // whatever the number of cores
        assert_eq!(thread_mode(2), ThreadMode::Parallel);
        assert_eq!(thread_mode(8), ThreadMode::Parallel);
        assert_eq!(thread_mode(16), ThreadMode::Parallel);
        assert_eq!(thread_mode(64), ThreadMode::Parallel);
        // and more than that is not
        assert_eq!(thread_mode(65), ThreadMode::Sequential);
        assert_eq!(thread_mode(20_000), ThreadMode::Sequential);
        assert_eq!(thread_mode(u32::MAX), ThreadMode::Sequential);
    }

    /// The most lanes that are run in parallel is what the default limits allow
    #[test]
    fn the_default_limits_allow_only_lanes_that_are_run_in_parallel() {
        assert_eq!(
            super::MAX_PARALLEL_LANES,
            crate::limits::KdfLimits::default().max_argon2_parallelism
        );
    }

    /// A value that does not fit the implementation must be an error, not another key derivation
    #[test]
    fn values_that_do_not_fit_are_errors() {
        let composite_key = GenericArray::<u8, U32>::from([7_u8; 32]);
        let kdf = |memory: u64, iterations: u64| {
            argon2_kdf(memory, iterations, 1, Variant::Argon2id, Version::Version13)
        };

        // 2^32 iterations would be 0 as a u32; 2^32 KiB would be 0 KiB
        for k in [
            kdf(64 * 1024, u64::from(u32::MAX) + 1),
            kdf(64 * 1024, u64::MAX),
            kdf((u64::from(u32::MAX) + 1) * 1024, 1),
            kdf(u64::MAX, 1),
        ] {
            assert!(matches!(
                k.transform_key(&composite_key),
                Err(crate::crypt::CryptographyError::KdfParameterOutOfRange { .. })
            ));
        }
    }
}
