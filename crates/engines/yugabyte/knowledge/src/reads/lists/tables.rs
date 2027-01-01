//! The tables, with how many rows the planner expects in each.
use super::CATALOG_LIMIT;
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::{Answers, row};
use crate::{
    catalog_scan::{OriginalCatalogRow, OriginalRelation},
    family::{declared::Recipe, rights::OPEN},
    own_scans::NodeAnalysis,
    reads::{
        MEASURED_BY_HAND,
        declaration::{Asked, DeclaredRecipe, ListRead, Whose, WithoutRows},
    },
};
use culprit_model::{Result, releases::Releases};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::{ArrayParameter, Row},
};

pub struct Tables;

impl DeclaredRecipe for Tables {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.tables"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::WithoutNumbers(Releases::Every, MEASURED_BY_HAND),
        on_standby: OnStandby::Answers,
        sources: &["pg_class"],
        limit: CATALOG_LIMIT,
        rights: OPEN,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::Shared;

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let table = |oid, name| {
            row(&[
                ("native_id", Some(oid)),
                ("schema_name", Some("shop")),
                ("name", Some(name)),
                ("kind", Some("r")),
                ("has_pk", Some("f")),
                ("partition_of", None),
                ("persistence", Some("p")),
                ("owner_oid", Some("10")),
                ("row_estimate", Some("4000")),
                ("all_rows", Some("2")),
            ])
        };
        vec![Answers::default().to(["AS has_pk"], [table("23", "orders"), table("24", "customers")])]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"properties": {"name": "customers", "has_pk": "false"}})
    }
}

impl ListRead for Tables {
    type Row = OriginalCatalogRow;
    const WHOSE: Whose = Whose::KnownToNode;
    const WITHOUT_ROWS: WithoutRows = WithoutRows::NoneThere;
    const ALL_ROWS: Option<fn(&Row) -> Result<u64>> = Some(OriginalRelation::all_rows);

    fn sql(asked: &Asked<'_>) -> Result<String> {
        Ok(OriginalRelation::Table.sql(asked.rows))
    }

    fn parameter() -> Option<ArrayParameter> {
        None
    }

    fn decode(row: &Row, asked: &Asked<'_>) -> Result<OriginalCatalogRow> {
        OriginalRelation::Table.decode(row, asked.server.oid)
    }
}
