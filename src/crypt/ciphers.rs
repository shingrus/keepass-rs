use std::convert::TryInto;

use aes::Aes256;
#[cfg(feature = "save_kdbx4")]
use cipher::block_padding::Pkcs7;
#[cfg(feature = "save_kdbx4")]
use cipher::BlockModeEncrypt;
use cipher::{block_padding::NoPadding, BlockModeDecrypt};
use hybrid_array::Array as GenericArray;
use salsa20::{
    cipher::{KeyIvInit, StreamCipher},
    Salsa20,
};

use crate::crypt::{calculate_sha256, CryptographyError};

pub(crate) trait Cipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError>;
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError>;

    /// The block size of the cipher in bytes, or 1 for stream ciphers.
    fn block_size(&self) -> usize {
        1
    }

    /// Decrypt `ciphertext` without removing any block-cipher padding.
    ///
    /// For block ciphers, `ciphertext` must be a whole number of blocks. Its first bytes decrypt to
    /// the same plaintext regardless of what the rest of the ciphertext contains, which makes it
    /// possible to check the key before the padding is looked at. Call [`Cipher::unpad`] on the
    /// result to complete the decryption. For stream ciphers (no padding) this is the same as
    /// [`Cipher::decrypt`].
    fn decrypt_raw(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        self.decrypt(ciphertext)
    }

    /// Remove the padding from the output of [`Cipher::decrypt_raw`]. A no-op for stream ciphers.
    fn unpad(&self, _plaintext: &mut Vec<u8>) -> Result<(), CryptographyError> {
        Ok(())
    }

    #[cfg(feature = "save_kdbx4")]
    /// The number of bytes expected by the cipher as an initialization vector.
    fn iv_size() -> usize
    where
        Self: Sized;

    #[cfg(feature = "save_kdbx4")]
    /// The number of bytes expected by the cipher as a key.
    fn key_size() -> usize
    where
        Self: Sized;
}

/// Reject ciphertext that is not a whole number of blocks.
fn check_block_aligned(ciphertext: &[u8], block_size: usize) -> Result<(), CryptographyError> {
    if block_size == 0 || !ciphertext.len().is_multiple_of(block_size) {
        return Err(CryptographyError::InvalidCiphertextLength);
    }
    Ok(())
}

/// Strip PKCS#7 padding from a buffer holding whole blocks of `block_size` bytes.
fn unpad_pkcs7(buf: &mut Vec<u8>, block_size: usize) -> Result<(), CryptographyError> {
    let pad = usize::from(*buf.last().ok_or(cipher::block_padding::Error)?);
    if pad == 0 || pad > block_size || pad > buf.len() {
        return Err(cipher::block_padding::Error.into());
    }
    let start = buf.len() - pad;
    if buf.iter().skip(start).any(|b| usize::from(*b) != pad) {
        return Err(cipher::block_padding::Error.into());
    }
    buf.truncate(start);
    Ok(())
}

#[cfg(feature = "save_kdbx4")]
type Aes256CbcEncryptor = cbc::Encryptor<Aes256>;
type Aes256CbcDecryptor = cbc::Decryptor<Aes256>;
pub(crate) struct AES256Cipher {
    key: Vec<u8>,
    iv: Vec<u8>,
}

impl AES256Cipher {
    pub(crate) fn new(key: &[u8], iv: &[u8]) -> Result<Self, CryptographyError> {
        Ok(AES256Cipher {
            key: Vec::from(key),
            iv: Vec::from(iv),
        })
    }
}

impl Cipher for AES256Cipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let cipher = Aes256CbcEncryptor::new_from_slices(&self.key, &self.iv)?;

        let ciphertext = cipher.encrypt_padded_vec::<Pkcs7>(plaintext);

        Ok(ciphertext)
    }
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let mut out = self.decrypt_raw(ciphertext)?;
        self.unpad(&mut out)?;
        Ok(out)
    }

    fn block_size(&self) -> usize {
        16
    }

    fn decrypt_raw(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        check_block_aligned(ciphertext, self.block_size())?;
        let cipher = Aes256CbcDecryptor::new_from_slices(&self.key[..], &self.iv[..])?;

        let mut out = ciphertext.to_vec();
        cipher.decrypt_padded::<NoPadding>(&mut out)?;
        Ok(out)
    }

    fn unpad(&self, plaintext: &mut Vec<u8>) -> Result<(), CryptographyError> {
        unpad_pkcs7(plaintext, self.block_size())
    }

    #[cfg(feature = "save_kdbx4")]
    fn iv_size() -> usize {
        16
    }

    #[cfg(feature = "save_kdbx4")]
    fn key_size() -> usize {
        32
    }
}

#[cfg(feature = "save_kdbx4")]
type TwofishCbcEncryptor = cbc::Encryptor<twofish::Twofish>;
type TwofishCbcDecryptor = cbc::Decryptor<twofish::Twofish>;
pub(crate) struct TwofishCipher {
    key: Vec<u8>,
    iv: Vec<u8>,
}

impl TwofishCipher {
    pub(crate) fn new(key: &[u8], iv: &[u8]) -> Result<Self, CryptographyError> {
        Ok(TwofishCipher {
            key: Vec::from(key),
            iv: Vec::from(iv),
        })
    }
}

impl Cipher for TwofishCipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let cipher = TwofishCbcEncryptor::new_from_slices(&self.key, &self.iv)?;

        let ciphertext = cipher.encrypt_padded_vec::<twofish::cipher::block_padding::Pkcs7>(plaintext);

        Ok(ciphertext)
    }

    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let mut out = self.decrypt_raw(ciphertext)?;
        self.unpad(&mut out)?;
        Ok(out)
    }

    fn block_size(&self) -> usize {
        16
    }

    fn decrypt_raw(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        check_block_aligned(ciphertext, self.block_size())?;
        let cipher = TwofishCbcDecryptor::new_from_slices(&self.key, &self.iv)?;

        let mut out = ciphertext.to_vec();
        cipher.decrypt_padded::<NoPadding>(&mut out)?;
        Ok(out)
    }

    fn unpad(&self, plaintext: &mut Vec<u8>) -> Result<(), CryptographyError> {
        unpad_pkcs7(plaintext, self.block_size())
    }

    #[cfg(feature = "save_kdbx4")]
    fn iv_size() -> usize {
        16
    }

    #[cfg(feature = "save_kdbx4")]
    fn key_size() -> usize {
        32
    }
}

pub(crate) struct Salsa20Cipher {
    cipher: salsa20::Salsa20,
}

impl Salsa20Cipher {
    pub(crate) fn new(key: &[u8]) -> Result<Self, CryptographyError> {
        let key = calculate_sha256(&[key]);
        let iv = GenericArray::from([0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A]);

        Ok(Salsa20Cipher {
            cipher: Salsa20::new(&key, &iv),
        })
    }
}

impl Cipher for Salsa20Cipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let mut buffer = Vec::from(plaintext);
        self.cipher.apply_keystream(&mut buffer);
        Ok(buffer)
    }
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let mut buffer = Vec::from(ciphertext);
        self.cipher.apply_keystream(&mut buffer);
        Ok(buffer)
    }

    #[cfg(feature = "save_kdbx4")]
    fn iv_size() -> usize {
        // or 16
        32
    }

    #[cfg(feature = "save_kdbx4")]
    fn key_size() -> usize {
        32
    }
}

pub(crate) struct ChaCha20Cipher {
    cipher: chacha20::ChaCha20,
}

impl ChaCha20Cipher {
    /// Create as an inner cipher by splitting up a SHA512 hash
    #[allow(clippy::indexing_slicing)] // Slicing is safe because SHA512 output is always 64 bytes
    pub(crate) fn new(key: &[u8]) -> Result<Self, CryptographyError> {
        let iv = crate::crypt::calculate_sha512(&[key]);

        let key = iv[0..32]
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;
        let nonce = iv[32..44]
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;

        Ok(ChaCha20Cipher {
            cipher: chacha20::ChaCha20::new(&key, &nonce),
        })
    }

    /// Create as an outer cipher by separately-specified key and iv
    pub(crate) fn new_key_iv(key: &[u8], iv: &[u8]) -> Result<Self, CryptographyError> {
        Ok(ChaCha20Cipher {
            cipher: chacha20::ChaCha20::new_from_slices(key, iv)?,
        })
    }
}

impl Cipher for ChaCha20Cipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let mut buffer = Vec::from(plaintext);
        self.cipher.apply_keystream(&mut buffer);
        Ok(buffer)
    }
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        let mut buffer = Vec::from(ciphertext);
        self.cipher.apply_keystream(&mut buffer);
        Ok(buffer)
    }

    #[cfg(feature = "save_kdbx4")]
    fn iv_size() -> usize {
        12
    }

    #[cfg(feature = "save_kdbx4")]
    fn key_size() -> usize {
        32
    }
}

pub(crate) struct PlainCipher;
impl PlainCipher {
    pub(crate) fn new(_: &[u8]) -> Result<Self, CryptographyError> {
        Ok(PlainCipher)
    }
}
impl Cipher for PlainCipher {
    #[cfg(feature = "save_kdbx4")]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        Ok(Vec::from(plaintext))
    }
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptographyError> {
        Ok(Vec::from(ciphertext))
    }

    #[cfg(feature = "save_kdbx4")]
    fn iv_size() -> usize {
        1
    }

    #[cfg(feature = "save_kdbx4")]
    fn key_size() -> usize {
        1
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};

    const KEY: [u8; 32] = [7; 32];
    const IV: [u8; 16] = [9; 16];

    fn aes_encrypt(plaintext: &[u8]) -> Vec<u8> {
        cbc::Encryptor::<Aes256>::new_from_slices(&KEY, &IV)
            .unwrap()
            .encrypt_padded_vec::<Pkcs7>(plaintext)
    }

    fn twofish_encrypt(plaintext: &[u8]) -> Vec<u8> {
        cbc::Encryptor::<twofish::Twofish>::new_from_slices(&KEY, &IV)
            .unwrap()
            .encrypt_padded_vec::<Pkcs7>(plaintext)
    }

    type EncryptFn = fn(&[u8]) -> Vec<u8>;
    type TestCipher = (&'static str, Box<dyn Cipher>, EncryptFn);

    fn ciphers() -> Vec<TestCipher> {
        vec![
            (
                "aes",
                Box::new(AES256Cipher::new(&KEY, &IV).unwrap()),
                aes_encrypt,
            ),
            (
                "twofish",
                Box::new(TwofishCipher::new(&KEY, &IV).unwrap()),
                twofish_encrypt,
            ),
        ]
    }

    /// Twofish used to return the buffer with the padding still attached.
    #[test]
    fn cbc_decrypt_strips_padding() {
        for len in [0usize, 1, 15, 16, 17, 23, 32, 100] {
            let plaintext: Vec<u8> = (0..len).map(|i| i as u8).collect();
            for (name, mut cipher, encrypt) in ciphers() {
                let ciphertext = encrypt(&plaintext);
                assert_eq!(
                    cipher.decrypt(&ciphertext).unwrap(),
                    plaintext,
                    "{} with plaintext length {}",
                    name,
                    len
                );
            }
        }
    }

    #[test]
    fn cbc_decrypt_raw_keeps_padding_and_unpad_removes_it() {
        let plaintext = b"hello, 21 bytes long";
        for (name, mut cipher, encrypt) in ciphers() {
            let ciphertext = encrypt(plaintext);
            let mut raw = cipher.decrypt_raw(&ciphertext).unwrap();
            assert_eq!(raw.len(), ciphertext.len(), "{}", name);
            assert_eq!(&raw[..plaintext.len()], &plaintext[..], "{}", name);
            cipher.unpad(&mut raw).unwrap();
            assert_eq!(raw, plaintext, "{}", name);
        }
    }

    #[test]
    fn cbc_decrypt_rejects_bad_padding_and_lengths() {
        for (name, mut cipher, encrypt) in ciphers() {
            let mut ciphertext = encrypt(b"some data of 20 bytes");
            assert_eq!(ciphertext.len(), 32, "{}", name);

            // not a whole number of blocks: a length error, not a padding error
            for len in [1, 15, 17, 31] {
                assert!(
                    matches!(
                        cipher.decrypt(&ciphertext[..len]),
                        Err(CryptographyError::InvalidCiphertextLength)
                    ),
                    "{} decrypt of {} bytes",
                    name,
                    len
                );
                assert!(
                    matches!(
                        cipher.decrypt_raw(&ciphertext[..len]),
                        Err(CryptographyError::InvalidCiphertextLength)
                    ),
                    "{} decrypt_raw of {} bytes",
                    name,
                    len
                );
            }

            // empty input has no padding block
            assert!(
                matches!(cipher.decrypt(&[]), Err(CryptographyError::InvalidPadding(_))),
                "{}",
                name
            );

            // Flipping the lowest bit of the last byte of the first block flips the same bit in
            // the last plaintext byte (the padding value), so the padding is invalid for sure.
            ciphertext[15] ^= 0x01;
            let mut raw = cipher.decrypt_raw(&ciphertext).unwrap();
            assert_eq!(raw.len(), ciphertext.len(), "{}", name);
            assert!(
                matches!(cipher.unpad(&mut raw), Err(CryptographyError::InvalidPadding(_))),
                "{}",
                name
            );
            assert!(
                matches!(
                    cipher.decrypt(&ciphertext),
                    Err(CryptographyError::InvalidPadding(_))
                ),
                "{}",
                name
            );
        }
    }

    #[test]
    fn unpad_pkcs7_edge_cases() {
        let mut ok = vec![1, 2, 3, 4, 4, 4, 4];
        unpad_pkcs7(&mut ok, 16).unwrap();
        assert_eq!(ok, vec![1, 2, 3]);

        for bad in [
            vec![],                 // empty
            vec![1, 2, 3, 0],       // zero pad
            vec![1, 2, 3, 17],      // longer than a block
            vec![1, 2, 3, 4, 3, 4], // inconsistent pad bytes
            vec![5, 5, 5],          // pad longer than data
        ] {
            assert!(unpad_pkcs7(&mut bad.clone(), 16).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn stream_cipher_raw_and_unpad_are_plain() {
        let ciphertext = vec![5u8; 40];
        let mut cipher = ChaCha20Cipher::new_key_iv(&KEY, &[1u8; 12]).unwrap();
        assert_eq!(cipher.block_size(), 1);
        let decrypted = cipher.decrypt(&ciphertext).unwrap();

        // a fresh cipher with the same key and nonce, since a stream cipher keeps its position
        let mut cipher = ChaCha20Cipher::new_key_iv(&KEY, &[1u8; 12]).unwrap();
        let mut raw = cipher.decrypt_raw(&ciphertext).unwrap();
        assert_eq!(raw, decrypted);
        cipher.unpad(&mut raw).unwrap();
        assert_eq!(raw, decrypted);
    }
}
