//! Native SQL is shared by app projections and bounded export. No page scan or application statement execution.
use culprit_model::{Error, Result};
#[cfg(test)]
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, CollectionStop};
use culprit_read::ReadProgress;
use rusqlite::{Connection, Params, types::ValueRef};
use std::{borrow::Borrow, sync::atomic::Ordering};

use culprit_sqlite_knowledge::session::{NativeRow, Session};
pub(crate) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

pub(crate) struct CatalogReader<'a, C = &'a Connection> {
    conn: C,
    budget: &'a CollectionBudget,
    bytes: usize,
    rows: usize,
    accounting: crate::read::FileAccounting,
}
impl<'a> CatalogReader<'a> {
    pub(crate) fn new(
        conn: &'a Connection,
        budget: &'a CollectionBudget,
        accounting: crate::read::FileAccounting,
    ) -> Self {
        Self::with_connection(conn, budget, accounting)
    }
}
impl<'a, C: Borrow<Connection>> CatalogReader<'a, C> {
    pub(crate) fn with_connection(
        conn: C,
        budget: &'a CollectionBudget,
        accounting: crate::read::FileAccounting,
    ) -> Self {
        Self { conn, budget, bytes: 0, rows: 0, accounting }
    }
    #[cfg(test)]
    fn accounting(&self) -> (u32, Option<ClientReadMetrics>) {
        self.accounting.snapshot()
    }
    pub(crate) fn query(&mut self, sql: &str, params: impl Params) -> Result<Vec<NativeRow>> {
        Ok(self.execute_query(sql, Some(params))?.1)
    }
    pub(crate) fn query_with_null_parameters(&mut self, sql: &str) -> Result<(usize, Vec<NativeRow>)> {
        self.execute_query(sql, None::<()>)
    }
    fn execute_query(&mut self, sql: &str, params: Option<impl Params>) -> Result<(usize, Vec<NativeRow>)> {
        let progress = ReadProgress::default();
        self.accounting.clone().statement(sql, &progress, || {
            let mut statement = self.conn.borrow().prepare(sql).map_err(|error| crate::map_error(&error))?;
            let parameters = statement.parameter_count();
            let width = statement.column_count();
            let mut cursor = match params {
                Some(params) => statement.query(params),
                None => {
                    statement.query(rusqlite::params_from_iter(std::iter::repeat_n(rusqlite::types::Null, parameters)))
                }
            }
            .map_err(|error| crate::map_error(&error))?;
            let mut rows = vec![];
            while let Some(row) = cursor.next().map_err(|error| crate::map_error(&error))? {
                let mut values = vec![];
                for index in 0..width {
                    let value = match row.get_ref(index).map_err(|error| crate::map_error(&error))? {
                        ValueRef::Null => None,
                        ValueRef::Integer(value) => Some(value.to_string()),
                        ValueRef::Real(value) if value.is_finite() => Some(value.to_string()),
                        ValueRef::Text(value) => {
                            if value.len() > (self.budget.total_bytes as usize).saturating_sub(self.bytes) {
                                return Err(CollectionStop::ByteLimit.error());
                            }
                            Some(std::str::from_utf8(value).map_err(|_| invalid())?.to_string())
                        }
                        _ => return Err(invalid()),
                    };
                    let bytes = value.as_ref().map_or(1, String::len);
                    self.bytes = self.bytes.checked_add(bytes).ok_or_else(invalid)?;
                    progress.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
                    if self.bytes > self.budget.total_bytes as usize {
                        return Err(CollectionStop::ByteLimit.error());
                    }
                    values.push(value);
                }
                self.rows += 1;
                progress.row_arrived();
                if self.rows > self.budget.max_snapshot_rows as usize {
                    return Err(CollectionStop::RowLimit.error());
                }
                rows.push(values);
            }
            progress.drained.store(true, Ordering::Relaxed);
            Ok((parameters, rows))
        })
    }
}
impl CatalogReader<'_, &mut Connection> {
    pub(crate) fn monitor_progress(&mut self, stop: impl FnMut() -> bool + Send + 'static) -> rusqlite::Result<()> {
        self.conn.progress_handler(100, Some(stop))
    }
}

impl<C: Borrow<Connection>> Session for CatalogReader<'_, C> {
    fn query(&mut self, sql: &str, parameters: &[&str]) -> Result<Vec<NativeRow>> {
        self.query(sql, rusqlite::params_from_iter(parameters.iter().copied()))
    }
}

pub(crate) fn wal_bytes(path: &std::path::Path) -> Result<u64> {
    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    match std::fs::metadata(std::path::PathBuf::from(wal)) {
        Ok(metadata) => Ok(metadata.len()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(_) => Err(Error::internal(culprit_sqlite_knowledge::scan::wal_unreadable())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metadata_limits_cover_the_whole_read_and_record_failures_without_partial_results() {
        let conn = Connection::open_in_memory().unwrap();
        let cases = [
            (
                CollectionBudget { total_bytes: 4, ..Default::default() },
                "/* culprit */ SELECT 'private-value'",
                CollectionStop::ByteLimit,
            ),
            (
                CollectionBudget { max_snapshot_rows: 1, ..Default::default() },
                "/* culprit */ SELECT 1 UNION ALL SELECT 2",
                CollectionStop::RowLimit,
            ),
        ];
        for (budget, sql, stop) in cases {
            let mut reader = CatalogReader::new(&conn, &budget, crate::read::FileAccounting::new(budget.max_queries));
            assert_eq!(reader.query(sql, []).unwrap_err().detail, stop.error().detail);
            let (queries, metrics) = reader.accounting();
            assert_eq!(queries, 1);
            let metrics = metrics.unwrap();
            assert_eq!(metrics.active_tasks, 0);
            assert_eq!(metrics.templates[0].failures, 1);
            assert!(!serde_json::to_string(&metrics.templates).unwrap().contains("private-value"));
        }
        let budget = CollectionBudget { max_queries: 1, ..Default::default() };
        let mut reader = CatalogReader::new(&conn, &budget, crate::read::FileAccounting::new(budget.max_queries));
        reader.query("/* culprit */ SELECT 1", []).unwrap();
        assert_eq!(
            reader.query("/* culprit */ SELECT 2", []).unwrap_err().detail,
            CollectionStop::QueryLimit.error().detail
        );
        assert_eq!(reader.accounting().0, 1);
    }
}
