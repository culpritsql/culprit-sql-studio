//! The layout selects the plan projection. The wire driver handles gzip decoding.
use super::layout::NativeLayout;
use crate::row::{NativeRow, Val, boolean, invalid_data, optional_integer};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub const COMPRESS_FROM_BYTES: usize = 32 * 1024;
pub const ENCODED_COLUMN: &str = "culprit_plan_bytes";

pub enum Transfer {
    Text,
    GzipLargePlans,
}
impl Transfer {
    pub fn for_layout(layout: Option<NativeLayout>) -> Self {
        // Boxed SQL Server with Query Store is 2016+. Azure SQL Database and Managed Instance also support COMPRESS.
        match layout.map(|layout| layout.edition) {
            Some(edition) if crate::platform::CATALOG_EDITIONS.contains(&edition) => Self::GzipLargePlans,
            _ => Self::Text,
        }
    }
    pub fn projection(self) -> (String, &'static str) {
        match self {
            Self::Text => ("p.query_plan".into(), "payload"),
            Self::GzipLargePlans => (
                format!(
                    "CASE WHEN DATALENGTH(p.query_plan)>={COMPRESS_FROM_BYTES} THEN COMPRESS(p.query_plan) ELSE CONVERT(varbinary(max),p.query_plan) END"
                ),
                ENCODED_COLUMN,
            ),
        }
    }
}

pub struct PlanColumn {
    column: usize,
    limit: usize,
}
impl PlanColumn {
    pub fn for_columns<'a>(names: impl Iterator<Item = &'a str>, parameters: &[SqlParameter]) -> Result<Option<Self>> {
        let mut encoded = names.enumerate().filter(|(_, name)| name.eq_ignore_ascii_case(ENCODED_COLUMN));
        let Some((column, _)) = encoded.next() else { return Ok(None) };
        if encoded.next().is_some() {
            return Err(invalid_data());
        }
        let [SqlParameter::Text(_), SqlParameter::Integer(limit)] = parameters else { return Err(invalid_data()) };
        let limit = usize::try_from(*limit).map_err(|_| invalid_data())?;
        Ok(Some(Self { column, limit: limit.min(CollectionBudget::upper_limits().max_plan_bytes as usize) }))
    }

    /// Restore the declared Query Store column before accounting. The transport supplies bounded gzip inflation.
    pub fn restore(&self, row: &mut NativeRow, inflate: impl FnOnce(&[u8], usize) -> Result<Vec<u8>>) -> Result<()> {
        self.require_projection(row)?;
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
                Val::Text(decode_plan(data, size, inflate)?)
            }
            Some((_, Val::Null)) => Val::Null,
            _ => return Err(invalid_data()),
        };
        let (name, value) = row.column_mut(self.column).ok_or_else(invalid_data)?;
        *name = "payload".into();
        *value = decoded;
        Ok(())
    }

    fn require_projection(&self, row: &NativeRow) -> Result<()> {
        if row.columns().nth(self.column).map(|(name, _)| name) != Some(ENCODED_COLUMN) {
            return Err(invalid_data());
        }
        let required = [ENCODED_COLUMN, "source_bytes", "encrypted", "restricted"];
        let occurrences = |field: &str| row.columns().filter(|(name, _)| *name == field).count();
        if occurrences("payload") != 0 || required.into_iter().any(|field| occurrences(field) != 1) {
            return Err(invalid_data());
        }
        Ok(())
    }
}

fn decode_plan(data: &[u8], size: usize, inflate: impl FnOnce(&[u8], usize) -> Result<Vec<u8>>) -> Result<String> {
    let inflated;
    let bytes = if size >= COMPRESS_FROM_BYTES {
        inflated = inflate(data, size)?;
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
mod tests {
    use super::*;
    fn encoded_column() -> PlanColumn {
        PlanColumn::for_columns(
            [ENCODED_COLUMN].into_iter(),
            &[SqlParameter::Text("<ids/>".into()), SqlParameter::Integer(COMPRESS_FROM_BYTES as i64)],
        )
        .unwrap()
        .unwrap()
    }

    #[test]
    fn ambiguous_metadata_cannot_select_an_encoded_body() {
        let parameters = [SqlParameter::Text("<ids/>".into()), SqlParameter::Integer(12)];
        assert!(PlanColumn::for_columns(["payload"].into_iter(), &parameters).unwrap().is_none());
        assert!(PlanColumn::for_columns([ENCODED_COLUMN, "CULPRIT_PLAN_BYTES"].into_iter(), &parameters).is_err());
    }

    #[test]
    fn ambiguous_projection_never_reaches_the_transport_or_mutates_the_row() {
        let decoder = encoded_column();
        for duplicate in [ENCODED_COLUMN, "encrypted", "Restricted", "source_bytes", "payload"] {
            let mut row = NativeRow::new([
                (ENCODED_COLUMN, Val::Bytes(vec![])),
                ("encrypted", Val::Bool(false)),
                ("restricted", Val::Bool(false)),
                ("source_bytes", Val::Int(COMPRESS_FROM_BYTES as i64)),
                (duplicate, Val::Null),
            ]);
            let before = row.clone();
            assert!(decoder.restore(&mut row, |_, _| panic!("ambiguous read reached transport")).is_err());
            assert!(row.columns().eq(before.columns()));
        }
    }
}
