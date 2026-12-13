//! Query Store sends large allowed plans as gzip. Restore the original text before accounting or retaining a row.
use crate::{
    read::{Parameter, boolean, invalid_data, optional_integer},
    value::{Rec, Val},
};
use culprit_model::Result;
#[cfg(test)]
use culprit_mssql_knowledge::query_store::reads::plan_transport::COMPRESS_FROM_BYTES;
pub(crate) use culprit_mssql_knowledge::query_store::reads::plan_transport::{ENCODED_COLUMN, Transfer};
use culprit_protocol::CollectionBudget;
use flate2::bufread::GzDecoder;
use std::io::Read;

pub(crate) struct Decoder {
    column: usize,
    limit: usize,
}
impl Decoder {
    pub(crate) fn for_columns<'a>(
        mut names: impl Iterator<Item = &'a str>,
        parameters: &[Parameter],
    ) -> Result<Option<Self>> {
        let Some(column) = names.position(|name| name == ENCODED_COLUMN) else { return Ok(None) };
        let [Parameter::Text(_), Parameter::Integer(limit)] = parameters else { return Err(invalid_data()) };
        let limit = usize::try_from(*limit).map_err(|_| invalid_data())?;
        Ok(Some(Self { column, limit: limit.min(CollectionBudget::upper_limits().max_plan_bytes as usize) }))
    }

    pub(crate) fn decode(&self, row: &mut Rec) -> Result<()> {
        let bytes = optional_integer(row, "source_bytes")?;
        let decoded = match row.columns().nth(self.column) {
            Some((_, Val::Bytes(data))) => {
                if boolean(row, "encrypted")? || boolean(row, "restricted")? {
                    return Err(invalid_data());
                }
                let size = bytes
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| *n <= self.limit && n.is_multiple_of(2))
                    .ok_or_else(invalid_data)?;
                Val::Text(decode_plan(data, size)?)
            }
            Some((_, Val::Null)) => Val::Null,
            _ => return Err(invalid_data()),
        };
        let (name, value) = row.column_mut(self.column).ok_or_else(invalid_data)?;
        *name = "payload".into();
        *value = decoded;
        Ok(())
    }
}

fn decode_plan(data: &[u8], size: usize) -> Result<String> {
    let mut inflated = Vec::new();
    let bytes = if size >= COMPRESS_FROM_BYTES {
        let mut decoder = GzDecoder::new(data);
        decoder.by_ref().take(size as u64 + 1).read_to_end(&mut inflated).map_err(|_| invalid_data())?;
        if !decoder.get_ref().is_empty() {
            return Err(invalid_data());
        }
        inflated.as_slice()
    } else {
        data
    };
    if bytes.len() != size {
        return Err(invalid_data());
    }
    char::decode_utf16(bytes.as_chunks::<2>().0.iter().copied().map(u16::from_le_bytes))
        .collect::<std::result::Result<String, _>>()
        .map_err(|_| invalid_data())
}

#[cfg(test)]
mod tests;
