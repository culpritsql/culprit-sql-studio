//! A single deterministic gzip member, split on Base64 quantum boundaries.
//! Concatenating the ordered strings yields a standard Base64-encoded gzip stream.
use super::{MAX_PREVIEW_BYTES, invalid};
use crate::analytical::projection::MAX_COLUMN_BYTES;
use base64::{Engine as _, prelude::BASE64_STANDARD};
use culprit_model::{Result, locate_error};
use flate2::{Compression, GzBuilder, bufread::GzDecoder};
use serde::{Deserialize, Serialize};
use std::io::Read;

// Allow for the preview's worst-case JSON escaping and the reference metadata.
const REFERENCE_RESERVE: usize = 6 * MAX_PREVIEW_BYTES + 2 * 1024;
const MAX_COMPRESSED_BYTES: usize = (MAX_COLUMN_BYTES - REFERENCE_RESERVE) / 4 * 3;
const CHUNK_BYTES: usize = 3 * 16 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(tag = "encoding", deny_unknown_fields)]
pub(super) enum Body {
    #[serde(rename = "gzip-base64-v1")]
    Gzip { compressed_bytes: usize, chunk_count: usize, chunks: Vec<String> },
    #[serde(rename = "recovery-only-oversized")]
    Oversized,
}

impl Body {
    pub(super) fn prepare(text: &str, limit: usize) -> Result<Self> {
        if text.len() > limit {
            return Ok(Self::Oversized);
        }
        let mut compressed = Vec::new();
        GzBuilder::new()
            .mtime(0)
            .operating_system(255)
            .read(text.as_bytes(), Compression::new(6))
            .take(MAX_COMPRESSED_BYTES as u64 + 1)
            .read_to_end(&mut compressed)
            .map_err(|_| locate_error!(invalid()))?;
        if compressed.len() > MAX_COMPRESSED_BYTES {
            return Ok(Self::Oversized);
        }
        let chunks: Vec<_> = compressed.chunks(CHUNK_BYTES).map(|chunk| BASE64_STANDARD.encode(chunk)).collect();
        Ok(Self::Gzip { compressed_bytes: compressed.len(), chunk_count: chunks.len(), chunks })
    }

    pub(super) fn restore(self, bytes: usize, limit: usize) -> Result<Option<String>> {
        let Self::Gzip { compressed_bytes, chunk_count, chunks } = self else {
            return Ok(None);
        };
        if !(MAX_PREVIEW_BYTES + 1..=limit).contains(&bytes)
            || !(1..=MAX_COMPRESSED_BYTES).contains(&compressed_bytes)
            || chunk_count != compressed_bytes.div_ceil(CHUNK_BYTES)
            || chunks.len() != chunk_count
        {
            return Err(locate_error!(invalid()));
        }
        let mut compressed = Vec::with_capacity(compressed_bytes);
        for chunk in chunks {
            let expected = (compressed_bytes - compressed.len()).min(CHUNK_BYTES);
            if chunk.len() != expected.div_ceil(3) * 4 {
                return Err(locate_error!(invalid()));
            }
            let decoded = BASE64_STANDARD.decode(chunk).map_err(|_| locate_error!(invalid()))?;
            if decoded.len() != expected {
                return Err(locate_error!(invalid()));
            }
            compressed.extend_from_slice(&decoded);
        }
        let mut decoder = GzDecoder::new(compressed.as_slice());
        let mut text = String::with_capacity(bytes);
        // Consume EOF for the gzip checksum, but stop at the very first excess byte.
        decoder.by_ref().take(bytes as u64 + 1).read_to_string(&mut text).map_err(|_| locate_error!(invalid()))?;
        if text.len() != bytes || !decoder.into_inner().is_empty() {
            return Err(locate_error!(invalid()));
        }
        Ok(Some(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_expansion_is_an_exact_limit_and_only_one_complete_gzip_member_is_allowed() {
        let text = "statement ".repeat(100_000);
        let length = text.len();
        let prepare = || Body::prepare(&text, length).unwrap();
        assert!(prepare().restore(length, length - 1).is_err());
        assert!(prepare().restore(MAX_PREVIEW_BYTES + 1, length).is_err());
        assert!(prepare().restore(length + 1, length + 1).is_err());
        let Body::Gzip { chunks, .. } = prepare() else { panic!() };
        let raw = BASE64_STANDARD.decode(chunks.concat()).unwrap();
        let mut bad_crc = raw.clone();
        bad_crc[raw.len() - 8] ^= 1;
        for bytes in [bad_crc, raw[..raw.len() - 1].to_vec(), [raw.as_slice(), b"trailer"].concat(), raw.repeat(2)] {
            let body = Body::Gzip {
                compressed_bytes: bytes.len(),
                chunk_count: 1,
                chunks: vec![BASE64_STANDARD.encode(bytes)],
            };
            assert!(body.restore(length, length).is_err());
        }
    }
}
