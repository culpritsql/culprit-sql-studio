//! The tables of a file, each with the digest of the SQL that made it.
use super::{ObjectKind, SchemaRow, TABLES_WITH_KEYS, optional, schema_row};
use crate::{
    invalid,
    own_scans::FileAnalysis,
    reads::{FileRead, Recipe, SCHEMA_SOURCE, SharedRow},
    selected::{SelectedRow, zero_or_one},
    session::{FileSession, NativeRow},
};
use culprit_model::{EngineOwners, MeasurementScope, Result};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    saved_scan::ScanUse,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct TableRow {
    pub object: SchemaRow,
    /// Unknown for a virtual table, whose columns only its module knows.
    pub has_primary_key: Option<bool>,
}

impl SharedRow for TableRow {
    fn is_valid(&self) -> bool {
        self.object.is_valid() && self.object.kind == ObjectKind::Table
    }

    fn publish(self) -> impl IntoIterator<Item = SelectedRow> {
        let mut table = self.object.recorded();
        table.properties.extend(self.has_primary_key.map(|has_key| ("has_primary_key".into(), zero_or_one(has_key))));
        [SelectedRow::Catalog(table.measured(MeasurementScope::Database, vec![]))]
    }
}

fn decode(row: &NativeRow) -> Result<TableRow> {
    let object = schema_row(row)?;
    let has_primary_key = match optional(row, 7)? {
        Some("0") => Some(false),
        Some("1") => Some(true),
        None if object.virtual_table => None,
        _ => return Err(invalid()),
    };
    Ok(TableRow { object, has_primary_key })
}

pub struct Tables;

impl FileRead for Tables {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.tables"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: SCHEMA_SOURCE,
        max_rows: 10_000,
        sql: &[TABLES_WITH_KEYS],
    };
    type Row = TableRow;
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::Shared;

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<TableRow>>> {
        file.query(TABLES_WITH_KEYS, &[])?.iter().map(decode).collect::<Result<_>>().map(Some)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str =
        "CREATE TABLE orders(id INTEGER PRIMARY KEY, state TEXT CHECK (state <> 'value of a customer'));
        CREATE TABLE notes(note TEXT DEFAULT 'value of a customer');
        CREATE TABLE codes(code TEXT PRIMARY KEY) WITHOUT ROWID;
        CREATE VIRTUAL TABLE search USING fts5(title);";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "codes", "has_primary_key": "1", "without_rowid": "1" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        Digest,
        catalog::CatalogEvidence,
        plan::{DefinitionPayload, PayloadUnavailable},
    };

    #[test]
    fn a_capture_keeps_the_digest_of_the_sql_and_not_the_sql() {
        let sql = "CREATE TABLE orders (id INTEGER)";
        let cells = ["table", "orders", sql, "table", "0", "orders", "2", "0"];
        let row = decode(&cells.map(|cell| Some(cell.to_owned())).to_vec()).unwrap();
        let published: Vec<_> = row.publish().into_iter().collect();
        let [SelectedRow::Catalog(CatalogEvidence::Counters(point))] = published.as_slice() else { panic!() };
        assert!(point.is_valid());
        assert_eq!(point.catalog.identity, point.counters.identity);
        assert_eq!(point.catalog.identity.qualifiers["schema"], "main");
        assert_eq!(point.counters.properties["object_type"], "table");
        assert!(point.counters.counters.is_empty());
        let expression = point.catalog.definition.as_ref().unwrap();
        assert_eq!(expression.native_sha256, Some(Digest::sha256(sql.as_bytes()).into()));
        assert_eq!(expression.payload, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    }

    #[test]
    fn only_a_virtual_table_may_leave_open_whether_it_has_a_key() {
        let row = |table_kind: &str, key: Option<&str>| {
            let cells = ["table", "orders", "CREATE …", table_kind, "0", "orders", "2"];
            decode(&cells.into_iter().map(Some).chain([key]).map(|cell| cell.map(str::to_owned)).collect())
        };
        assert_eq!(row("table", Some("1")).unwrap().has_primary_key, Some(true));
        assert_eq!(row("table", Some("0")).unwrap().has_primary_key, Some(false));
        assert_eq!(row("virtual", None).unwrap().has_primary_key, None);
        assert!(row("table", None).is_err() && row("table", Some("2")).is_err());
    }

    #[test]
    fn nothing_but_a_table_is_a_row() {
        let cells = ["view", "open_orders", "CREATE …", "view", "0", "open_orders", "0", "0"];
        assert!(!decode(&cells.map(|cell| Some(cell.to_owned())).to_vec()).unwrap().is_valid());
    }
}
