use crate::format::get_range;
use byteorder::{ByteOrder, LittleEndian};
use hex_literal::hex;
use hybrid_array::{typenum::U64, Array as GenericArray};
use thiserror::Error;

pub const HMAC_KEY_END: [u8; 1] = hex!("01");

/// Read from a HMAC block stream into a raw buffer
pub(crate) fn read_hmac_block_stream(
    data: &[u8],
    key: &GenericArray<u8, U64>,
) -> Result<Vec<u8>, BlockStreamError> {
    // keepassxc src/streams/HmacBlockStream.cpp

    let mut out = Vec::new();

    let mut pos = 0;
    let mut block_index: u64 = 0;

    // The stream ends with an empty block, whose HMAC covers its index: it is what shows that no
    // block was cut off at the end by someone without the key. A stream that merely stops, even
    // at the boundary between two blocks, is truncated.
    loop {
        let hmac = get_range(data, pos, 32).ok_or(BlockStreamError::Eof)?;
        let size_bytes = get_range(data, pos + 32, 4).ok_or(BlockStreamError::Eof)?;
        let size = LittleEndian::read_u32(size_bytes) as usize;
        let block = get_range(data, pos + 36, size).ok_or(BlockStreamError::Eof)?;

        // verify block hmac
        let hmac_block_key = get_hmac_block_key(block_index, key);
        let mut block_index_buf = [0u8; 8];
        LittleEndian::write_u64(&mut block_index_buf, block_index);

        #[allow(clippy::expect_used)] // Block stream key is always correctly sized, so this can't fail
        if hmac
            != crate::crypt::calculate_hmac(&[&block_index_buf, size_bytes, block], &hmac_block_key)
                .expect("Block stream key always correctly sized")
                .as_slice()
        {
            return Err(BlockStreamError::BlockHashMismatch { block_index });
        }

        pos += 36 + size;
        block_index += 1;

        if size == 0 {
            break;
        }

        out.extend_from_slice(block);
    }

    // anything after the terminating block is not part of the stream

    Ok(out)
}

#[cfg(feature = "save_kdbx4")]
/// Write a raw buffer as a HMAC block stream
pub(crate) fn write_hmac_block_stream(data: &[u8], key: &GenericArray<u8, U64>) -> Vec<u8> {
    let mut out = Vec::new();

    let mut pos = 0;
    let mut block_index = 0;

    while pos < data.len() {
        let size = data.len() - pos;

        #[allow(clippy::indexing_slicing)] // we check slice length at the beginning of the loop
        let block = &data[pos..(pos + size)];

        let mut size_bytes: Vec<u8> = vec![0; 4];
        LittleEndian::write_u32(&mut size_bytes, size as u32);

        // Generate block hmac
        let hmac_block_key = get_hmac_block_key(block_index, key);
        let mut block_index_buf = [0u8; 8];
        LittleEndian::write_u64(&mut block_index_buf, block_index);

        #[allow(clippy::expect_used)] // Block stream key is always correctly sized, so this can't fail
        let hmac = crate::crypt::calculate_hmac(&[&block_index_buf, &size_bytes, block], &hmac_block_key)
            .expect("Block stream key always correctly sized");

        pos += 36 + size;
        block_index += 1;

        out.extend_from_slice(&hmac);
        out.extend_from_slice(&size_bytes);
        out.extend_from_slice(block);
    }

    // the end of the HMAC block stream should be an empty block, but with a valid HMAC
    let hmac_block_key = get_hmac_block_key(block_index, key);
    let mut block_index_buf = [0u8; 8];
    LittleEndian::write_u64(&mut block_index_buf, block_index);

    let size_bytes = vec![0; 4];

    #[allow(clippy::expect_used)] // Block stream key is always correctly sized, so this can't fail
    let hmac = crate::crypt::calculate_hmac(&[&block_index_buf, &size_bytes, &[]], &hmac_block_key)
        .expect("Block stream key always correctly sized");

    out.extend_from_slice(&hmac);
    out.extend_from_slice(&size_bytes);

    out
}

pub(crate) fn get_hmac_block_key(block_index: u64, key: &GenericArray<u8, U64>) -> GenericArray<u8, U64> {
    let mut buf = [0u8; 8];
    LittleEndian::write_u64(&mut buf, block_index);
    crate::crypt::calculate_sha512(&[&buf, key])
}

/// Errors reading from the HMAC block stream
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BlockStreamError {
    /// The HMAC of a block did not match the expected value, indicating that the data may be
    /// corrupted or tampered with.
    #[error("Block hash mismatch for block {}", block_index)]
    BlockHashMismatch {
        /// The index of the block that failed the HMAC verification
        block_index: u64,
    },

    /// The end of the file was reached unexpectedly while reading a block, or before the empty
    /// block that ends the stream, indicating that the data may be incomplete or corrupted.
    #[error("unexpected end of file")]
    Eof,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn key() -> GenericArray<u8, U64> {
        GenericArray::from([7u8; 64])
    }

    /// One block of an HMAC block stream, with a size field that need not match the data
    fn block(index: u64, size_field: u32, data: &[u8]) -> Vec<u8> {
        let size_bytes = size_field.to_le_bytes();
        let mut index_bytes = [0u8; 8];
        LittleEndian::write_u64(&mut index_bytes, index);
        let hmac = crate::crypt::calculate_hmac(
            &[&index_bytes, &size_bytes, data],
            &get_hmac_block_key(index, &key()),
        )
        .unwrap();

        let mut out = hmac.to_vec();
        out.extend_from_slice(&size_bytes);
        out.extend_from_slice(data);
        out
    }

    fn stream() -> Vec<u8> {
        let mut out = block(0, 5, b"hello");
        out.extend(block(1, 3, b"abc"));
        out.extend(block(2, 0, b""));
        out
    }

    #[test]
    fn valid_stream_is_read() {
        assert_eq!(read_hmac_block_stream(&stream(), &key()).unwrap(), b"helloabc");

        // a stream of nothing but the terminating block
        assert_eq!(read_hmac_block_stream(&block(0, 0, b""), &key()).unwrap(), b"");
    }

    /// Every proper prefix is an error, at a block boundary as well: only the terminating empty
    /// block shows that the stream is complete
    #[test]
    fn truncated_streams_are_errors() {
        let stream = stream();
        for len in 0..stream.len() {
            let res = read_hmac_block_stream(&stream[..len], &key());
            assert!(
                matches!(res, Err(BlockStreamError::Eof)),
                "prefix of {} bytes: {:?}",
                len,
                res
            );
        }
        assert!(read_hmac_block_stream(&stream, &key()).is_ok());
    }

    #[test]
    fn a_stream_without_the_terminating_block_is_an_error() {
        let mut stream = block(0, 5, b"hello");
        stream.extend(block(1, 3, b"abc"));
        assert!(matches!(
            read_hmac_block_stream(&stream, &key()),
            Err(BlockStreamError::Eof)
        ));
        assert!(matches!(
            read_hmac_block_stream(&[], &key()),
            Err(BlockStreamError::Eof)
        ));
    }

    /// What the writer of this crate emits is a complete stream: it ends with the empty block
    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn the_writer_terminates_the_stream() {
        for data in [&b""[..], b"hello", &[7u8; 100_000][..]] {
            let written = write_hmac_block_stream(data, &key());

            // the last 36 bytes are the empty block
            assert_eq!(written[written.len() - 4..], [0, 0, 0, 0]);
            assert_eq!(read_hmac_block_stream(&written, &key()).unwrap(), data);

            // and nothing less than the whole is a stream
            for len in [0, 1, written.len() / 2, written.len() - 1, written.len() - 36] {
                assert!(
                    read_hmac_block_stream(&written[..len], &key()).is_err(),
                    "{} bytes",
                    len
                );
            }
        }
    }

    /// A block that claims to be up to 4 GiB long, in a stream of a few bytes
    #[test]
    fn huge_block_sizes_are_errors() {
        for size in [u32::MAX, u32::MAX - 1, 0x8000_0000, 1 << 24, 6] {
            let mut stream = block(0, size, b"short");
            let res = read_hmac_block_stream(&stream, &key());
            assert!(
                matches!(res, Err(BlockStreamError::Eof)),
                "size {}: {:?}",
                size,
                res
            );

            // also behind a valid block
            stream.splice(0..0, block(0, 3, b"abc"));
            let res = read_hmac_block_stream(&stream, &key());
            assert!(
                matches!(
                    res,
                    Err(BlockStreamError::Eof) | Err(BlockStreamError::BlockHashMismatch { .. })
                ),
                "size {} behind a block: {:?}",
                size,
                res
            );
        }
    }

    #[test]
    fn damaged_blocks_are_errors() {
        let stream = stream();
        for i in 0..stream.len() {
            let mut damaged = stream.clone();
            damaged[i] ^= 0x01;
            let res = read_hmac_block_stream(&damaged, &key());
            assert!(res.is_err(), "flipped byte {}: {:?}", i, res);
        }
    }
}
