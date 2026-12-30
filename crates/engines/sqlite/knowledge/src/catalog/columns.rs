//! The columns of every table of a file.
use super::{COLUMNS, ColumnRow, SCHEMA, columns, of_each_table};
use crate::{
    own_scans::FileAnalysis,
    reads::{FileRead, Recipe, SCHEMA_SOURCE, SharedRow},
    selected::{SelectedRow, definition, zero_or_one},
    session::FileSession,
};
use culprit_model::{Result, catalog::CatalogEvidence};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    saved_scan::ScanUse,
};

impl SharedRow for ColumnRow {
    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    /// Without the default, which is SQL and can have a value of the customer in it.
    fn publish(self) -> impl IntoIterator<Item = SelectedRow> {
        let ordinal = self.ordinal.to_string();
        let id = serde_json::json!([self.table, ordinal, null]).to_string();
        let properties = [
            ("ordinal", Some(ordinal)),
            ("name", Some(self.name)),
            ("declared_type", Some(self.declared_type)),
            ("not_null", Some(zero_or_one(self.not_null))),
            ("primary_key_order", Some(self.primary_key_position.to_string())),
            ("hidden", Some(self.hidden.to_string())),
        ];
        [SelectedRow::Catalog(CatalogEvidence::Definition(Box::new(definition("column", id, properties, None))))]
    }
}

pub struct Columns;

impl FileRead for Columns {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.columns"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: SCHEMA_SOURCE,
        max_rows: 25_000,
        sql: &[SCHEMA, COLUMNS],
    };
    type Row = ColumnRow;
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::Shared;

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<ColumnRow>>> {
        of_each_table(file, columns).map(Some)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str =
        "CREATE TABLE orders(id INTEGER PRIMARY KEY, state TEXT NOT NULL DEFAULT 'value of a customer',
        doubled INTEGER GENERATED ALWAYS AS (id * 2) STORED);
        CREATE TABLE notes(note);";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "doubled", "declared_type": "INTEGER", "hidden": "3", "ordinal": "2" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Answers;
    use culprit_protocol::CollectionStop;

    #[test]
    fn a_default_stays_in_the_file() {
        let row = ColumnRow {
            table: "orders".into(),
            ordinal: 1,
            name: "state".into(),
            declared_type: "TEXT".into(),
            not_null: true,
            default_expression: Some("'lost'".into()),
            primary_key_position: 0,
            hidden: 0,
        };
        for published in row.publish() {
            let SelectedRow::Catalog(CatalogEvidence::Definition(column)) = published else { panic!() };
            assert_eq!(column.identity.id, r#"["orders","1",null]"#);
            assert!(!format!("{column:?}").contains("lost"), "{column:?}");
        }
    }

    /// Only its module knows the columns, so the capture says that it has none rather than some.
    #[test]
    fn a_virtual_table_stops_the_read() {
        let cells = ["table", "search", "CREATE …", "virtual", "0", "search", "0"];
        let mut file = Answers(vec![vec![cells.map(|cell| Some(cell.to_owned())).into()]]);
        let error = Columns::rows(&mut file).unwrap_err();
        assert_eq!(error.detail, CollectionStop::SourceUnavailable.error().detail);
    }
}
