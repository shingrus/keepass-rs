use std::convert::TryInto;

use aes::Aes256;
use cipher::{BlockCipherEncrypt, KeyInit};
use hybrid_array::{typenum::U32, Array as GenericArray};
use sha2::{Digest, Sha256};

use super::CryptographyError;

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

impl Kdf for Argon2Kdf {
    fn transform_key(
        &self,
        composite_key: &GenericArray<u8, U32>,
    ) -> Result<GenericArray<u8, U32>, CryptographyError> {
        // Disable Argon2 multithreading on wasm32 targets to avoid panics on platforms without thread support.
        let thread_mode = if cfg!(target_arch = "wasm32") {
            argon2::ThreadMode::Sequential
        } else {
            argon2::ThreadMode::Parallel
        };

        let config = argon2::Config {
            thread_mode,
            ad: &[],
            hash_length: 32,
            lanes: self.parallelism,
            mem_cost: (self.memory / 1024) as u32,
            secret: &[],
            time_cost: self.iterations as u32,
            variant: self.variant,
            version: self.version,
        };

        let key = argon2::hash_raw(composite_key, &self.salt, &config)?;

        key.as_slice()
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))
    }
}

#[cfg(test)]
mod tests {
    use argon2::{hash_raw, Config, ThreadMode, Variant, Version};
    use hybrid_array::{typenum::U32, Array as GenericArray};

    use super::{AesKdf, Argon2Kdf, Kdf};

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
}
