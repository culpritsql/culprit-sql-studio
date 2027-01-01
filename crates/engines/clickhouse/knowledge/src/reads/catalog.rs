//! The tables of the database and their columns.
use super::{
    DeclaredRead, Identity, Reach, Session,
    declaration::{ScanRead, Statement},
    invalid_response,
};
use culprit_model::{
    Capability, Coverage, Result, Source,
    catalog::{ColumnInfo, TableStat},
    catalog_key, message,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct Tables;

impl ScanRead for Tables {
    const RECIPE: Statement = Statement {
        source: "tables",
        words: Some(catalog_key!("provider.clickhouse.source.tables")),
        delivers: &[Capability::TableStats],
        right: "SHOW TABLES",
        sql: &[include_str!("sql/tables.sql")],
        max_rows: 1024,
        reach: Reach::STATE,
    };
    type Sent = TableRow;
}

pub struct Columns;

impl ScanRead for Columns {
    const RECIPE: Statement = Statement {
        source: "columns",
        words: Some(catalog_key!("provider.clickhouse.source.columns")),
        delivers: &[],
        right: "SHOW COLUMNS",
        sql: &[include_str!("sql/columns.sql")],
        max_rows: 8192,
        reach: Reach::STATE,
    };
    type Sent = ColumnRow;
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct TableRow {
    pub node: String,
    pub database: String,
    pub name: String,
    pub engine: String,
    pub total_rows: Option<u64>,
    pub total_bytes: Option<u64>,
    pub has_primary_key: u8,
}

impl TableRow {
    pub fn stat(self, owner: &Identity) -> Result<TableStat> {
        if self.node != owner.node || self.database != owner.database {
            return Err(invalid_response());
        }
        Ok(TableStat {
            schema: self.database,
            name: self.name,
            kind: Some(self.engine),
            rows: self.total_rows.map(|n| n as f64),
            total_bytes: self.total_bytes.map(|n| n as f64),
            has_primary_key: self.has_primary_key != 0,
            data_bytes: None,
            index_bytes: None,
            is_heap: None,
            seq_scans: None,
            seq_rows_read: None,
            index_scans: None,
            inserts: None,
            updates: None,
            deletes: None,
            dead_rows: None,
            modifications_since_analyze: None,
            last_vacuum: None,
            last_analyze: None,
            forwarded_records: None,
            xid_age: None,
            forwarded_fetches: None,
            storage: None,
            in_row_bytes: None,
            lob_bytes: None,
            overflow_bytes: None,
            partition_of: None,
            counters_since: None,
            counted_from: None,
            unfinished_index_operation: None,
            definition: None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ColumnRow {
    pub node: String,
    pub database: String,
    pub table: String,
    pub name: String,
    #[serde(rename = "type")]
    pub data_type: String,
    pub position: u32,
    pub default_kind: String,
}

impl ColumnRow {
    pub fn info(self, owner: &Identity) -> Result<ColumnInfo> {
        if self.node != owner.node || self.database != owner.database {
            return Err(invalid_response());
        }
        let nullable =
            self.data_type.starts_with("Nullable(") || self.data_type.starts_with("LowCardinality(Nullable(");
        Ok(ColumnInfo {
            schema: self.database,
            table: self.table,
            name: self.name,
            data_type: self.data_type,
            nullable,
            default: None,
            generated: matches!(self.default_kind.as_str(), "MATERIALIZED" | "ALIAS"),
            ordinal: self.position,
        })
    }
}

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
pub(super) async fn read(
    client: &impl Session,
    owner: &Identity,
    coverage: &mut Coverage,
) -> (Vec<TableStat>, Vec<ColumnInfo>) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::tests::fixture;

    #[test]
    fn a_table_and_a_column_belong_to_the_database_that_was_asked() {
        let owner = fixture();
        let others =
            [Identity { node: "other".into(), ..fixture() }, Identity { database: "other".into(), ..fixture() }];
        let table = |has_primary_key| TableRow {
            node: owner.node.clone(),
            database: owner.database.clone(),
            name: "events".into(),
            engine: "MergeTree".into(),
            total_rows: Some(1),
            total_bytes: Some(8),
            has_primary_key,
        };
        let column = |data_type: &str| ColumnRow {
            node: owner.node.clone(),
            database: owner.database.clone(),
            table: "events".into(),
            name: "amount".into(),
            data_type: data_type.into(),
            position: 1,
            default_kind: String::new(),
        };
        for other in &others {
            assert!(table(1).stat(other).is_err() && column("String").info(other).is_err());
        }
        assert_eq!([0, 1].map(|has| table(has).stat(&owner).unwrap().has_primary_key), [false, true]);
        let nullable = ["String", "Nullable(String)", "LowCardinality(Nullable(String))", "Array(Nullable(String))"]
            .map(|data_type| column(data_type).info(&owner).unwrap().nullable);
        assert_eq!(nullable, [false, true, true, false]);
    }
}
