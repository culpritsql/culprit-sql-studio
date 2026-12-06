use crate::client::Client;
use culprit_clickhouse_knowledge::reads::{ColumnRow, Columns, DeclaredRead, Identity, TableRow, Tables};
use culprit_model::catalog::{ColumnInfo, TableStat};
use culprit_model::{Coverage, Result, Source, message};

fn bounded<T>(coverage: &mut Coverage, source: &Source, result: Result<Vec<T>>, limit: usize) -> Vec<T> {
    let Some(mut rows) = coverage.read_rows(source, result) else {
        return vec![];
    };
    if rows.len() > limit {
        rows.truncate(limit);
        coverage.partial(source, message!("provider.clickhouse.truncated"));
    }
    for &capability in source.delivers {
        coverage.delivered(capability);
    }
    rows
}
pub async fn read(client: &Client, owner: &Identity, coverage: &mut Coverage) -> (Vec<TableStat>, Vec<ColumnInfo>) {
    let tables = Tables::READ;
    let columns = Columns::READ;
    let table_rows = client
        .rows::<TableRow>(tables.statements[0], vec![("row_limit", (tables.row_limit + 1).to_string())])
        .await
        .and_then(|rows| rows.into_iter().map(|row| row.stat(owner)).collect());
    let table_rows = bounded(coverage, &tables.source, table_rows, tables.row_limit as usize);
    let column_rows = client
        .rows::<ColumnRow>(columns.statements[0], vec![("row_limit", (columns.row_limit + 1).to_string())])
        .await
        .and_then(|rows| rows.into_iter().map(|row| row.info(owner)).collect());
    (table_rows, bounded(coverage, &columns.source, column_rows, columns.row_limit as usize))
}
