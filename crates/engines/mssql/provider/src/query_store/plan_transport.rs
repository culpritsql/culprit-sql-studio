//! Inflate a single gzip member with a strict limit before the native read charges the row.
use culprit_model::Result;
use culprit_mssql_knowledge::row::invalid_data;
use flate2::bufread::GzDecoder;
use std::io::Read;

pub(crate) fn inflate(data: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut inflated = Vec::new();
    let mut decoder = GzDecoder::new(data);
    decoder.by_ref().take(size as u64 + 1).read_to_end(&mut inflated).map_err(|_| invalid_data())?;
    if !decoder.get_ref().is_empty() || inflated.len() != size {
        return Err(invalid_data());
    }
    Ok(inflated)
}

#[cfg(test)]
mod tests;
