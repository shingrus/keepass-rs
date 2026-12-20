use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
#[cfg(feature = "save_kdbx4")]
use flate2::Compression as Flate2Compression;
use std::convert::TryFrom;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

/// Errors while decompressing
#[derive(Debug, thiserror::Error)]
pub(crate) enum DecompressError {
    /// The compressed data is damaged
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// The data is larger than the limit once decompressed
    #[error("the decompressed data is larger than {limit} bytes")]
    TooLarge {
        /// The limit that was exceeded, in bytes
        limit: u64,
    },
}

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;

    /// Decompress, producing at most `max_size` bytes
    fn decompress(&self, in_buffer: &[u8], max_size: u64) -> Result<Vec<u8>, DecompressError>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn decompress(&self, in_buffer: &[u8], max_size: u64) -> Result<Vec<u8>, DecompressError> {
        if u64::try_from(in_buffer.len()).map_or(true, |len| len > max_size) {
            return Err(DecompressError::TooLarge { limit: max_size });
        }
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
    fn decompress(&self, in_buffer: &[u8], max_size: u64) -> Result<Vec<u8>, DecompressError> {
        read_at_most(GzDecoder::new(in_buffer), max_size)
    }
}

/// The smallest step by which the buffer of [`read_at_most`] grows
const MIN_GROWTH: usize = 64 * 1024;

/// Read `reader` to its end, which may be at most `max_size` bytes from now
///
/// One byte more than allowed is read to find out whether the data fits. The buffer grows with
/// what is actually produced (nothing is allocated for the limit up front) and by a quarter at a
/// time rather than by doubling, as `Read::read_to_end` does: a buffer that doubles holds up to
/// twice the data when the data ends just after it grew. The result is shrunk to its length, so
/// that what is returned does not hold more than it uses.
fn read_at_most(mut reader: impl Read, max_size: u64) -> Result<Vec<u8>, DecompressError> {
    // what may be read, including the one byte that shows that it is too much
    let allowed = max_size.saturating_add(1);

    let mut res: Vec<u8> = Vec::new();
    let mut filled = 0usize;

    loop {
        if filled == res.len() {
            let remaining = allowed.saturating_sub(u64::try_from(filled).unwrap_or(u64::MAX));
            let growth = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min((res.len() / 4).max(MIN_GROWTH));
            if growth == 0 {
                break;
            }
            res.reserve_exact(growth);
            res.resize(filled.saturating_add(growth), 0);
        }

        let Some(free) = res.get_mut(filled..) else {
            break;
        };
        match reader.read(free) {
            Ok(0) => break,
            Ok(read) => filled = filled.saturating_add(read),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }

    if u64::try_from(filled).map_or(true, |len| len > max_size) {
        return Err(DecompressError::TooLarge { limit: max_size });
    }

    res.truncate(filled);
    res.shrink_to_fit();
    Ok(res)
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
        assert_eq!(GZipCompression.decompress(&gzip(&data), u64::MAX).unwrap(), data);
    }

    /// Damaged gzip data is an error and never a panic
    #[test]
    fn damaged_gzip_is_an_error() {
        let compressed = gzip(&b"some data, some data, some data, some data".repeat(20));

        // every truncation is an error: the trailer (checksum and length) is missing
        for len in 0..compressed.len() {
            assert!(
                GZipCompression.decompress(&compressed[..len], u64::MAX).is_err(),
                "prefix of {} bytes",
                len
            );
        }

        // every flipped bit is either detected or harmless, but never a panic
        for i in 0..compressed.len() {
            for bit in 0..8 {
                let mut damaged = compressed.clone();
                damaged[i] ^= 1 << bit;
                let _ = GZipCompression.decompress(&damaged, u64::MAX);
            }
        }

        assert!(GZipCompression.decompress(&[0x1f, 0x8b, 0x08], u64::MAX).is_err());
        assert!(GZipCompression.decompress(&[0xff; 64], u64::MAX).is_err());
        assert!(GZipCompression.decompress(&[], u64::MAX).is_err());
    }

    /// The limit is on what comes out, however little goes in
    #[test]
    fn decompressed_size_is_limited() {
        let data = vec![0u8; 100_000];
        let compressed = gzip(&data);
        assert!(compressed.len() < 1000);

        // exactly the limit fits, one byte less does not
        assert_eq!(GZipCompression.decompress(&compressed, 100_000).unwrap(), data);
        assert!(matches!(
            GZipCompression.decompress(&compressed, 99_999),
            Err(DecompressError::TooLarge { limit: 99_999 })
        ));
        assert!(matches!(
            GZipCompression.decompress(&compressed, 0),
            Err(DecompressError::TooLarge { limit: 0 })
        ));
        assert_eq!(GZipCompression.decompress(&gzip(b""), 0).unwrap(), b"");
        assert_eq!(
            GZipCompression.decompress(&compressed, u64::MAX).unwrap().len(),
            100_000
        );

        assert_eq!(NoCompression.decompress(b"abc", 3).unwrap(), b"abc");
        assert!(matches!(
            NoCompression.decompress(b"abc", 2),
            Err(DecompressError::TooLarge { limit: 2 })
        ));
    }

    /// What is returned does not hold much more than it uses, however the data ends
    #[test]
    fn decompressed_data_does_not_hold_more_than_it_uses() {
        // just after a doubling would have happened, and a size that is not a multiple of anything
        for len in [0usize, 1, 1000, 65_536, 65_537, 1 << 20, (1 << 20) + 1, 3_000_001] {
            let data = vec![7u8; len];
            let decompressed = GZipCompression.decompress(&gzip(&data), u64::MAX).unwrap();
            assert_eq!(decompressed, data);
            assert!(
                decompressed.capacity() <= len + len / 8 + 1,
                "{} bytes in a buffer of {}",
                len,
                decompressed.capacity()
            );

            // with a limit that is exactly the length, too
            let decompressed = GZipCompression.decompress(&gzip(&data), len as u64).unwrap();
            assert_eq!(decompressed.len(), len);
            assert!(decompressed.capacity() <= len + len / 8 + 1);
        }
    }

    /// A reader that gives a few bytes at a time and is interrupted now and then
    #[test]
    fn short_and_interrupted_reads_are_read_to_the_end() {
        struct Choppy<'a>(&'a [u8], usize);
        impl Read for Choppy<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.1 += 1;
                if self.1 % 3 == 0 {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let n = self.0.len().min(buf.len()).min(7);
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let data: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
        assert_eq!(read_at_most(Choppy(&data, 0), 100_000).unwrap(), data);
        assert!(matches!(
            read_at_most(Choppy(&data, 0), 99_999),
            Err(DecompressError::TooLarge { limit: 99_999 })
        ));
    }

    /// Damaged data is still an I/O error and not mistaken for a too large one
    #[test]
    fn damaged_data_is_not_too_large() {
        assert!(matches!(
            GZipCompression.decompress(&[0xff; 64], 10),
            Err(DecompressError::Io(_))
        ));
    }
}
