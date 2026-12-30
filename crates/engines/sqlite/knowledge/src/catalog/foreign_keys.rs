//! The foreign keys that the tables of a file declare, with one row for each column.
use super::{FOREIGN_KEYS, ForeignKeyRow, SCHEMA, foreign_keys, of_each_table};
use crate::{
    own_scans::FileAnalysis,
    reads::{FileRead, Recipe, SCHEMA_SOURCE, SharedRow},
    selected::{SelectedRow, definition},
    session::FileSession,
};
use culprit_model::{Result, catalog::CatalogEvidence};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    saved_scan::ScanUse,
};

impl SharedRow for ForeignKeyRow {
    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    fn publish(self) -> impl IntoIterator<Item = SelectedRow> {
        let (key, sequence) = (self.id.to_string(), self.ordinal.to_string());
        let id = serde_json::json!([self.table, key, sequence]).to_string();
        let properties = [
            ("id", Some(key)),
            ("sequence", Some(sequence)),
            ("parent_table", Some(self.parent_table)),
            ("column", Some(self.column)),
            ("parent_column", self.parent_column),
            ("on_delete", Some(self.on_delete)),
            ("on_update", Some(self.on_update)),
            ("match", self.match_rule),
        ];
        let column = definition("foreign-key-column", id, properties, None);
        [SelectedRow::Catalog(CatalogEvidence::Definition(Box::new(column)))]
    }
}

pub struct ForeignKeys;

impl FileRead for ForeignKeys {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.foreign-keys"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: SCHEMA_SOURCE,
        max_rows: 10_000,
        sql: &[SCHEMA, FOREIGN_KEYS],
    };
    type Row = ForeignKeyRow;
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::Shared;

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<ForeignKeyRow>>> {
        of_each_table(file, foreign_keys).map(Some)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = "CREATE TABLE shops(city TEXT, name TEXT, PRIMARY KEY (city, name));
        CREATE TABLE orders(id INTEGER PRIMARY KEY, city TEXT, shop TEXT, earlier INTEGER REFERENCES orders,
        FOREIGN KEY (city, shop) REFERENCES shops(city, name) ON DELETE CASCADE);";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "column": "shop", "parent_table": "shops", "parent_column": "name", "on_delete": "CASCADE" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Answers;

    #[test]
    fn each_column_of_a_key_is_a_row_and_a_parent_that_the_key_leaves_out_stays_unknown() {
        let table = ["table", "orders", "CREATE …", "table", "0", "orders", "2"];
        let column = |sequence: &str, column: &str, parent: Option<&str>| {
            let rules = [Some("NO ACTION"), Some("CASCADE"), Some("NONE")];
            let cells = [Some("0"), Some(sequence), Some("shops"), Some(column), parent].into_iter().chain(rules);
            cells.map(|cell| cell.map(str::to_owned)).collect::<Vec<_>>()
        };
        let mut file = Answers(vec![
            vec![table.map(|cell| Some(cell.to_owned())).into()],
            vec![column("0", "city", Some("city")), column("1", "shop", None)],
        ]);
        let rows = ForeignKeys::rows(&mut file).unwrap().unwrap();
        let published = rows.into_iter().flat_map(SharedRow::publish).map(|row| match row {
            SelectedRow::Catalog(CatalogEvidence::Definition(row)) => {
                (row.identity.id, row.properties.get("parent_column").cloned())
            }
            _ => panic!("a key is a definition"),
        });
        let expected = [(r#"["orders","0","0"]"#, Some("city")), (r#"["orders","0","1"]"#, None)];
        let expected = expected.map(|(id, parent)| (id.to_owned(), parent.map(str::to_owned)));
        assert_eq!(published.collect::<Vec<_>>(), expected);
    }
}
