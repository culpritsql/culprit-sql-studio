//! Every table, index, view and trigger of a file, each with the digest of the SQL that made it.
use super::{SCHEMA, SchemaRow, objects};
use crate::{
    own_scans::FileAnalysis,
    reads::{FileRead, Recipe, SCHEMA_SOURCE, SharedRow},
    selected::SelectedRow,
    session::FileSession,
};
use culprit_model::{Result, catalog::CatalogEvidence, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    saved_scan::ScanUse,
};

impl SharedRow for SchemaRow {
    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    fn publish(self) -> impl IntoIterator<Item = SelectedRow> {
        [SelectedRow::Catalog(CatalogEvidence::Definition(Box::new(self.recorded())))]
    }
}

pub struct Objects;

impl FileRead for Objects {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.objects"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: SCHEMA_SOURCE,
        max_rows: 10_000,
        sql: &[SCHEMA],
    };
    type Row = SchemaRow;
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures);

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<SchemaRow>>> {
        objects(file).map(Some)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = "CREATE TABLE orders(id INTEGER PRIMARY KEY, state TEXT);
        CREATE INDEX lost_orders ON orders(id) WHERE state = 'value of a customer';
        CREATE VIEW lost AS SELECT id FROM orders WHERE state = 'value of a customer';
        CREATE TRIGGER no_loss BEFORE DELETE ON orders WHEN old.state = 'value of a customer'
        BEGIN SELECT raise(ABORT, 'value of a customer'); END;
        CREATE VIRTUAL TABLE search USING fts5(title);";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "view", "properties": { "name": "lost" } })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Answers;

    #[test]
    fn only_a_table_says_what_kind_of_table_it_is() {
        let object = |kind: &str, name: &str, table_kind: Option<&str>| {
            let cells = [Some(kind), Some(name), Some("CREATE …"), table_kind, None, Some("orders"), Some("0")];
            cells.map(|cell| cell.map(str::to_owned)).to_vec()
        };
        let mut file = Answers(vec![vec![
            object("table", "orders", Some("table")),
            object("table", "search", Some("virtual")),
            object("view", "lost", Some("view")),
        ]]);
        let kind = |row: SelectedRow| match row {
            SelectedRow::Catalog(CatalogEvidence::Definition(object)) => object.properties.get("table_kind").cloned(),
            _ => panic!("an object is a definition"),
        };
        let rows = Objects::rows(&mut file).unwrap().unwrap();
        let kinds: Vec<_> = rows.into_iter().flat_map(SharedRow::publish).map(kind).collect();
        assert_eq!(kinds, [Some("table".to_owned()), Some("virtual".to_owned()), None]);
    }
}
