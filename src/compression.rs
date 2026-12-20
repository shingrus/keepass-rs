use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
#[cfg(feature = "save_kdbx4")]
use flate2::Compression as Flate2Compression;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
}

pub struct GZipCompression;

impl Compression for GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut encoder = GzEncoder::new(&mut res, Flate2Compression::default());
        encoder.write_all(in_buffer)?;
        encoder.flush()?;
        encoder.finish()?;
        Ok(res)
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut decoder = GzDecoder::new(in_buffer);
        decoder.read_to_end(&mut res)?;
        Ok(res)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    use flate2::{write::GzEncoder, Compression as Level};
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Level::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn gzip_round_trip() {
        let data = b"some data, some data, some data, some data".to_vec();
        assert_eq!(GZipCompression.decompress(&gzip(&data)).unwrap(), data);
    }

    /// Damaged gzip data is an error and never a panic
    #[test]
    fn damaged_gzip_is_an_error() {
        let compressed = gzip(&b"some data, some data, some data, some data".repeat(20));

        // every truncation is an error: the trailer (checksum and length) is missing
        for len in 0..compressed.len() {
            assert!(
                GZipCompression.decompress(&compressed[..len]).is_err(),
                "prefix of {} bytes",
                len
            );
        }

        // every flipped bit is either detected or harmless, but never a panic
        for i in 0..compressed.len() {
            for bit in 0..8 {
                let mut damaged = compressed.clone();
                damaged[i] ^= 1 << bit;
                let _ = GZipCompression.decompress(&damaged);
            }
        }

        assert!(GZipCompression.decompress(&[0x1f, 0x8b, 0x08]).is_err());
        assert!(GZipCompression.decompress(&[0xff; 64]).is_err());
        assert!(GZipCompression.decompress(&[]).is_err());
    }
}
