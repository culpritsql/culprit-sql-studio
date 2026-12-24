//! The columns that the tables have now, by the right that also reads their rows.
use super::AdxReadStore;
use crate::{client::QueryRequest, response};
use culprit_evidence::analytical::write_store::{TableColumns, columns_by_table};
use culprit_model::Result;
use std::collections::BTreeMap;

const MAX_ROWS: usize = 10_000;

pub(crate) async fn columns(store: &AdxReadStore) -> Result<TableColumns> {
    // Kusto leaves a table that isn't there out of a fuzzy union, as long as one of its parts is there.
    let mut text =
        "union isfuzzy=true (datatable(TableName:string, ColumnName:string, ColumnType:string) [])".to_owned();
    for table in store.catalog.tables().map(|schema| schema.table()) {
        text.push_str(&format!(",\n({table} | getschema | project TableName=\"{table}\", ColumnName, ColumnType)"));
    }
    let column = |name: &str| response::Column { column_name: name.into(), column_type: "string".into() };
    let request = QueryRequest {
        text,
        parameters: BTreeMap::new(),
        columns: vec![column("TableName"), column("ColumnName"), column("ColumnType")],
        row_limit: MAX_ROWS,
        byte_limit: response::MAX_RESPONSE_BYTES,
    };
    columns_by_table(&store.query.query(request).await?.rows).ok_or_else(response::unreadable)
}
