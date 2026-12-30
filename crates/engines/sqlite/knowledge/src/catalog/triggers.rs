//! The triggers of a file, each with the digest of the SQL that made it.
use super::{ObjectKind, SCHEMA, SchemaRow, objects};
use crate::{
    own_scans::FileAnalysis,
    reads::{FileRead, Recipe, SCHEMA_SOURCE, SharedRow},
    selected::SelectedRow,
    session::FileSession,
};
use culprit_model::{EngineOwners, Result};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    saved_scan::ScanUse,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct TriggerRow(pub SchemaRow);

impl SharedRow for TriggerRow {
    fn is_valid(&self) -> bool {
        self.0.is_valid() && self.0.kind == ObjectKind::Trigger
    }

    fn publish(self) -> impl IntoIterator<Item = SelectedRow> {
        self.0.publish()
    }
}

pub struct Triggers;

impl FileRead for Triggers {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.triggers"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: SCHEMA_SOURCE,
        max_rows: 10_000,
        sql: &[SCHEMA],
    };
    type Row = TriggerRow;
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::Shared;

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<TriggerRow>>> {
        let triggers = objects(file)?.into_iter().filter(|object| object.kind == ObjectKind::Trigger);
        Ok(Some(triggers.map(TriggerRow).collect()))
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = "CREATE TABLE orders(id INTEGER PRIMARY KEY, state TEXT);
        CREATE TRIGGER no_loss BEFORE DELETE ON orders WHEN old.state = 'value of a customer'
        BEGIN SELECT raise(ABORT, 'value of a customer'); END;
        CREATE TRIGGER no_change BEFORE UPDATE ON orders BEGIN SELECT raise(IGNORE); END;";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "object_type": "trigger", "properties": { "name": "no_change", "table_name": "orders" } })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Answers;

    #[test]
    fn a_file_has_other_objects_and_none_of_them_is_a_trigger() {
        let object = |kind: &str| {
            let cells = [Some(kind), Some(kind), Some("CREATE …"), None, None, Some("orders"), Some("0")];
            cells.map(|cell| cell.map(str::to_owned)).to_vec()
        };
        let mut file = Answers(vec![["table", "index", "trigger", "view"].map(object).into()]);
        let rows = Triggers::rows(&mut file).unwrap().unwrap();
        assert_eq!(rows.iter().map(|row| row.0.name.as_str()).collect::<Vec<_>>(), ["trigger"]);
        let view = SchemaRow { kind: ObjectKind::View, ..rows[0].0.clone() };
        assert!(rows[0].is_valid() && !TriggerRow(view).is_valid());
    }
}
