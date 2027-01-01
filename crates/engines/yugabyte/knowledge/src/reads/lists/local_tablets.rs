//! The tablets that a node holds: of which table each is, and in which state.
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::{Answers, row};
use crate::{
    family::{declared::Recipe, rights::OPEN},
    own_scans::NodeAnalysis,
    reads::{
        NOT_MEASURED,
        declaration::{Asked, DeclaredRecipe, ListRead, PAGES, Whose, WithoutRows},
        native::{invalid, text},
    },
};
use culprit_model::{EngineOwners, MeasurementScope, Result, Source, locate_error, plan::digest};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, CheckedRow, CheckedRows, OnStandby, ReadId, ReadRow, Repeats, Shared, Texts},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::{ArrayParameter, Row},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
#[serde(deny_unknown_fields)]
pub struct YsqlLocalTablet {
    /// The node that holds this copy.
    pub node: String,
    pub tablet_id: String,
    pub table_id: String,
    pub schema: Option<String>,
    pub table: String,
    pub state: String,
}

impl ReadRow for YsqlLocalTablet {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Node;

    fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.node, &self.tablet_id))
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(invalid()))
    }

    fn is_valid(&self) -> bool {
        let named = |name: &String| !name.is_empty() && name.len() <= 2048;
        crate::statements::node_member(&self.node).is_some()
            && [&self.tablet_id, &self.table_id, &self.table, &self.state].into_iter().all(named)
            && self.schema.iter().all(named)
    }
}

const SOURCE: Source = Source { name: "local-tablets", reads: Source::BY_NAME, delivers: &[], needs: OPEN };

impl CheckedRow for YsqlLocalTablet {
    const SOURCE: &'static Source = &SOURCE;
    fn subject_key(&self) -> String {
        self.tablet_id.clone()
    }
}

pub struct LocalTablets;

impl DeclaredRecipe for LocalTablets {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.local-tablets"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(NOT_MEASURED),
        on_standby: OnStandby::Answers,
        sources: &[SOURCE.name],
        limit: PAGES,
        rights: OPEN,
    };
    const READ_BY: ScanUse<NodeAnalysis> =
        ScanUse::Read(NodeAnalysis::TheRowItself(CheckedRows::of::<YsqlLocalTablet>()));

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let tablet = |id, table| {
            row(&[
                ("tablet_id", Some(id)),
                ("table_id", Some("b1")),
                ("schema_name", Some("")),
                ("table_name", Some(table)),
                ("state", Some("RUNNING")),
            ])
        };
        vec![
            Answers::default().to(["pg_catalog.yb_local_tablets"], [tablet("a1", "orders"), tablet("a2", "customers")]),
        ]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"table": "customers", "state": "RUNNING"})
    }
}

impl ListRead for LocalTablets {
    type Row = YsqlLocalTablet;
    const WHOSE: Whose = Whose::Node;
    const WITHOUT_ROWS: WithoutRows = WithoutRows::NoneThere;
    const ALL_ROWS: Option<fn(&Row) -> Result<u64>> = None;

    /// The bounds of a tablet can hold values of a customer's key, so nobody reads them.
    fn sql(asked: &Asked<'_>) -> Result<String> {
        Ok(format!(
            "SELECT /* culprit */ tablet_id, table_id, ysql_schema_name AS schema_name, table_name, state
 FROM pg_catalog.yb_local_tablets WHERE namespace_name = current_database() ORDER BY tablet_id LIMIT {}",
            asked.rows
        ))
    }

    fn parameter() -> Option<ArrayParameter> {
        None
    }

    fn decode(row: &Row, asked: &Asked<'_>) -> Result<YsqlLocalTablet> {
        let tablet = YsqlLocalTablet {
            node: asked.node().to_owned(),
            tablet_id: text(row, "tablet_id")?,
            table_id: text(row, "table_id")?,
            schema: row.text("schema_name").filter(|name| !name.is_empty()),
            table: text(row, "table_name")?,
            state: text(row, "state")?,
        };
        tablet.is_valid().then_some(tablet).ok_or_else(|| locate_error!(invalid()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::recorded::{NODE, OTHER_NODE};

    #[test]
    fn two_nodes_hold_their_own_copy_of_a_tablet() {
        let copy = |node: &str| YsqlLocalTablet {
            node: node.into(),
            tablet_id: "a1".into(),
            table_id: "b1".into(),
            schema: None,
            table: "orders".into(),
            state: "RUNNING".into(),
        };
        let (first, second) = (copy(NODE), copy(OTHER_NODE));
        assert!(first.is_valid() && !copy("here").is_valid());
        assert_ne!(first.key().unwrap(), second.key().unwrap());
    }
}
