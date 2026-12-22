//! Seek by SQL Server catalog identity. The row limit includes one overflow
//! witness across the entire capture, independent of transport batch sizes.
use crate::{
    catalog::capture::CatalogRead,
    row::{NativeRow, integer, invalid_data},
    session::StreamQuery,
    sql_parameter::{SqlParameter, limit_parameter},
};
use culprit_model::Result;

struct Seek {
    column: &'static str,
    after: (i64, i64),
}

const INDEX_PAGE_ROWS: usize = 100;
const METADATA_PAGE_ROWS: usize = 400;

pub(super) struct CatalogCursor {
    seek: Option<Seek>,
    remaining: usize,
    limit: usize,
    received: usize,
}

impl CatalogCursor {
    pub(super) fn new(read: CatalogRead, max_rows: u32) -> Self {
        let remaining = max_rows as usize + 1;
        let page = match read {
            CatalogRead::Indexes => Some(("index_id", INDEX_PAGE_ROWS)),
            CatalogRead::Columns => Some(("column_id", METADATA_PAGE_ROWS)),
            CatalogRead::Statistics => Some(("stats_id", METADATA_PAGE_ROWS)),
            _ => None,
        };
        let limit = page.map_or(remaining, |(_, size)| remaining.min(size));
        let seek = page.map(|(column, _)| Seek { column, after: (i64::from(i32::MIN), 0) });
        Self { seek, remaining, limit, received: 0 }
    }

    pub(super) fn statement(&self, sql: String) -> Result<StreamQuery> {
        let mut parameters = limit_parameter(self.limit)?;
        if let Some(key) = &self.seek {
            parameters.extend([SqlParameter::Integer(key.after.0), SqlParameter::Integer(key.after.1)]);
        }
        Ok(StreamQuery { sql, parameters, row_limit: self.limit })
    }

    pub(super) fn observe(&mut self, rows: &[NativeRow]) -> Result<()> {
        if rows.len() > self.limit - self.received {
            return Err(invalid_data());
        }
        if let Some(seek) = &mut self.seek {
            for row in rows {
                let key = (integer(row, "object_id")?, integer(row, seek.column)?);
                if key <= seek.after {
                    return Err(invalid_data());
                }
                seek.after = key;
            }
        }
        self.received += rows.len();
        Ok(())
    }

    pub(super) fn advance(&mut self) -> bool {
        if self.received < self.limit || self.remaining == self.limit {
            return false;
        }
        self.remaining -= self.received;
        self.limit = self.limit.min(self.remaining);
        self.received = 0;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;

    fn index(object: i64, id: i64) -> NativeRow {
        NativeRow::of(&[("object_id", Val::Int(object)), ("index_id", Val::Int(id))])
    }

    #[test]
    fn exact_boundary_requires_one_overflow_witness_and_rejects_a_repeated_key() {
        let mut cursor = CatalogCursor::new(CatalogRead::Indexes, INDEX_PAGE_ROWS as u32);
        let last = INDEX_PAGE_ROWS as i64;
        let rows: Vec<_> = (1..=last).map(|id| index(50, id)).collect();
        cursor.observe(&rows).unwrap();
        assert!(cursor.advance());
        let next = cursor.statement(String::new()).unwrap();
        assert_eq!(next.row_limit, 1);
        assert_eq!(next.parameters, [1, 50, last].map(SqlParameter::Integer));
        assert!(cursor.observe(&[index(50, last)]).is_err());
        cursor.observe(&[index(55, 1)]).unwrap();
        assert!(!cursor.advance());
    }
}
