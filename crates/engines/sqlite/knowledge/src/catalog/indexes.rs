//! The indexes of a file with their keys, each with the digest of the SQL that made it.
use super::{INDEX_KEYS, INDEXES, IndexKey, IndexRow, ObjectKind, SCHEMA, indexes, objects};
use crate::{
    own_scans::FileAnalysis,
    reads::{FileRead, Recipe, SCHEMA_SOURCE, SharedRow},
    selected::{SelectedRow, definition, zero_or_one},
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
pub struct IndexOfTable {
    pub index: IndexRow,
    /// Whether its table has no row IDs. The primary key of such a table is the table itself.
    pub without_rowid: Option<bool>,
    /// The file has none for an index that a constraint made. It is private like the one of a table.
    pub definition: Option<String>,
}

/// What `pragma_index_xinfo` said about the key.
fn native_key(key: IndexKey) -> NativeRow {
    let IndexKey { ordinal, column, column_id, descending, collation } = key;
    let is_key = zero_or_one(true);
    vec![
        Some(ordinal.to_string()),
        column,
        Some(zero_or_one(descending)),
        collation,
        Some(column_id.to_string()),
        Some(is_key),
    ]
}

impl SharedRow for IndexOfTable {
    fn is_valid(&self) -> bool {
        self.index.is_valid()
    }

    fn publish(self) -> impl IntoIterator<Item = SelectedRow> {
        let IndexRow { table, name, unique, origin, partial, keys } = self.index;
        let keys: Vec<_> = keys.into_iter().map(native_key).collect();
        let id = name.clone();
        let properties = [
            ("name", Some(name)),
            ("unique", Some(zero_or_one(unique))),
            ("origin", Some(origin.name().into())),
            ("partial", Some(zero_or_one(partial))),
            ("table_name", Some(table)),
            ("without_rowid", self.without_rowid.map(zero_or_one)),
            ("keys", Some(serde_json::json!(keys).to_string())),
        ];
        let index = definition("index", id, properties, self.definition.as_deref());
        [SelectedRow::Catalog(index.measured(MeasurementScope::Database, vec![]))]
    }
}

pub struct Indexes;

impl FileRead for Indexes {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.indexes"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: SCHEMA_SOURCE,
        max_rows: 10_000,
        sql: &[SCHEMA, INDEXES, INDEX_KEYS],
    };
    type Row = IndexOfTable;
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::Shared;

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<IndexOfTable>>> {
        let objects = objects(file)?;
        let mut rows = Vec::new();
        for table in objects.iter().filter(|object| object.kind == ObjectKind::Table) {
            for index in indexes(file, &table.name)? {
                let own = objects.iter().find(|object| object.kind == ObjectKind::Index && object.name == index.name);
                let definition = own.and_then(|own| own.definition.clone());
                rows.push(IndexOfTable { index, without_rowid: table.without_rowid, definition });
            }
        }
        Ok(Some(rows))
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = "CREATE TABLE orders(id INTEGER PRIMARY KEY, state TEXT, code TEXT UNIQUE);
        CREATE INDEX by_state ON orders(state COLLATE NOCASE DESC, code);
        CREATE INDEX lost_orders ON orders(lower(code)) WHERE state = 'value of a customer';
        CREATE TABLE codes(code TEXT PRIMARY KEY) WITHOUT ROWID;";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        let keys = r#"[["0","state","1","NOCASE","1","1"],["1","code","0","BINARY","2","1"]]"#;
        serde_json::json!({ "name": "by_state", "table_name": "orders", "keys": keys })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Answers;

    fn cells(row: &[Option<&str>]) -> NativeRow {
        row.iter().map(|cell| cell.map(str::to_owned)).collect()
    }

    #[test]
    fn an_index_that_a_constraint_made_has_no_sql_and_the_keys_are_as_the_file_has_them() {
        let table = cells(&[
            Some("table"),
            Some("orders"),
            Some("CREATE …"),
            Some("table"),
            Some("0"),
            Some("orders"),
            Some("2"),
        ]);
        let index = cells(&[Some("index"), Some("by_code"), Some("CREATE …"), None, None, Some("orders"), Some("3")]);
        let of_a_name = [Some("0"), Some("code"), Some("1"), Some("NOCASE"), Some("2"), Some("1")];
        let of_an_expression = [Some("1"), None, Some("0"), Some("BINARY"), Some("-2"), Some("1")];
        let keys = vec![cells(&of_a_name), cells(&of_an_expression)];
        let mut file = Answers(vec![
            vec![table, index],
            vec![
                cells(&[Some("by_code"), Some("0"), Some("c"), Some("1")]),
                cells(&[Some("sqlite_autoindex_orders_1"), Some("1"), Some("u"), Some("0")]),
            ],
            keys.clone(),
            vec![cells(&of_a_name)],
        ]);
        let [own, made] = Indexes::rows(&mut file).unwrap().unwrap().try_into().unwrap();
        assert!(own.definition.is_some() && made.definition.is_none());
        assert_eq!([&own.index.table, &made.index.table], ["orders", "orders"]);
        assert_eq!(own.index.keys.into_iter().map(native_key).collect::<Vec<_>>(), keys);
    }
}
