//! The columns that the tables have now. ClickHouse shows them to every user that may write or read them.
use super::ClickHouseReadStore;
use crate::{client::QueryRequest, response};
use culprit_evidence::analytical::write_store::{TableColumns, columns_by_table};
use culprit_model::Result;
use std::collections::BTreeMap;

const MAX_ROWS: usize = 10_000;

pub(crate) async fn columns(store: &ClickHouseReadStore) -> Result<TableColumns> {
    let tables = store.catalog.tables().map(|schema| format!("'{}'", schema.table())).collect::<Vec<_>>();
    let column = |name: &str| response::Column { name: name.into(), kind: "String".into() };
    let request = QueryRequest {
        text: format!(
            "SELECT table AS TableName, name AS ColumnName, type AS ColumnType FROM system.columns \
             WHERE database = currentDatabase() AND table IN ({})",
            tables.join(", ")
        ),
        parameters: BTreeMap::new(),
        columns: vec![column("TableName"), column("ColumnName"), column("ColumnType")],
        row_limit: MAX_ROWS,
        byte_limit: response::MAX_RESPONSE_BYTES,
    };
    columns_by_table(&store.query.query(request).await?.rows).ok_or_else(response::unreadable)
}
