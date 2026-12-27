//! A plan batch keeps the original row order and bytes. Only the JSON string containing a complete plan may
//! come from a different object. Readers follow immutable references and never consult the writer's lookup table.
mod reader;
pub(super) use reader::open;

use super::{MAX_RANGE_BYTES, MAX_RANGE_RECORDS, MAX_RECORD_BYTES, integrity};
use culprit_model::{OriginalDigest, Result, locate_error};
use flate2::{Compression, Decompress, FlushDecompress, Status, write::ZlibEncoder};
use serde::{Deserialize, Serialize};
use std::io::Write;

/// A single large row may fill a page by itself. A page never holds more input than one maximum record.
pub const TARGET_PAGE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PAGE_ROWS: usize = 2_048;
pub const MAX_PAGES: usize = 2 * (MAX_RANGE_BYTES as usize / TARGET_PAGE_BYTES + MAX_RANGE_RECORDS / MAX_PAGE_ROWS + 1);
pub const MAX_DIRECTORY_BYTES: usize = MAX_PAGES * 80;
/// JSON quoting can double an already serialized envelope. Leave room for the references.
pub const MAX_PAGE_BYTES: usize = 2 * MAX_RECORD_BYTES + MAX_PAGE_ROWS * 256;
/// Allow the zlib framing and block headers of an incompressible pack.
pub const MAX_PACK_BYTES: usize = MAX_RECORD_BYTES + 64 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanBatch {
    pub pages: Vec<OriginalDigest>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanLine {
    pub prefix: String,
    pub body: Option<BodyLocation>,
    pub suffix: String,
}

/// A replacement of a damaged pack gets a new immutable address. Old observations retain their original reference.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct PlanPack {
    pub digest: OriginalDigest,
    pub generation: u32,
}

impl PlanPack {
    pub fn key(&self, scope: &str) -> String {
        format!("plan-bodies/{scope}/{}-{}.zlib", self.digest.as_str(), self.generation)
    }

    pub async fn read(&self, transport: &dyn super::ObjectReadTransport, scope: &str) -> Result<Vec<u8>> {
        if !self.digest.is_valid() {
            return Err(locate_error!(integrity(), "evidence.plan_body.address"));
        }
        let bytes = reader::load(transport, self.key(scope), &self.digest, MAX_PACK_BYTES).await?;
        expand(&bytes)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BodyLocation {
    pub pack: PlanPack,
    pub start: u32,
    pub length: u32,
}

impl BodyLocation {
    pub fn valid(&self) -> bool {
        self.pack.digest.is_valid()
            && self.length > 0
            && u64::from(self.start) + u64::from(self.length) <= MAX_RECORD_BYTES as u64
    }

    pub fn text<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8]> {
        if !self.valid() {
            return Err(locate_error!(integrity(), "evidence.plan_body.bounds"));
        }
        let start = self.start as usize;
        bytes
            .get(start..start + self.length as usize)
            .ok_or_else(|| locate_error!(integrity(), "evidence.plan_body.slice"))
    }
}

pub fn page_key(scope: &str, hash: &str) -> String {
    format!("plan-pages/{scope}/{hash}.json")
}

pub fn compress(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return Err(locate_error!(integrity(), "evidence.plan_body.input_size"));
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes).map_err(|_| locate_error!(integrity(), "evidence.plan_body.compress"))?;
    encoder.finish().map_err(|_| locate_error!(integrity(), "evidence.plan_body.finish"))
}

/// A short transfer must include the final checksum as well as all of the expected output.
fn expand(compressed: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = Decompress::new(true);
    let mut output = Vec::new();
    let mut block = vec![0; crate::delivery::object::RECOVERY_CHUNK_BYTES];
    loop {
        let start = decoder.total_in() as usize;
        let before = (start, output.len());
        let status = decoder
            .decompress(&compressed[start..], &mut block, FlushDecompress::None)
            .map_err(|_| locate_error!(integrity(), "evidence.plan_body.expand"))?;
        let size = decoder.total_out() as usize;
        if size > MAX_RECORD_BYTES {
            return Err(locate_error!(integrity(), "evidence.plan_body.expansion_size"));
        }
        let written = size - output.len();
        output.extend_from_slice(&block[..written]);
        let consumed = decoder.total_in() as usize;
        if status == Status::StreamEnd {
            if consumed != compressed.len() || output.is_empty() {
                return Err(locate_error!(integrity(), "evidence.plan_body.framing"));
            }
            return Ok(output);
        }
        if (consumed, size) == before {
            return Err(locate_error!(integrity(), "evidence.plan_body.incomplete"));
        }
    }
}

#[cfg(test)]
mod tests;
