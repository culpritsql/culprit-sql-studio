//! The settings that change how this node plans, waits and keeps its statistics.
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::{recorded, scripted::Answers};
use crate::{
    family::{declared::Recipe, rights::OPEN, settings::SettingRow},
    own_scans::NodeAnalysis,
    reads::{
        NOT_MEASURED,
        declaration::{Asked, DeclaredRecipe, ListRead, PAGES, Whose, WithoutRows},
    },
    settings::READ,
};
use culprit_model::Result;
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::{ArrayParameter, Row},
};

pub struct Settings;

impl DeclaredRecipe for Settings {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.settings"),
        version: 3,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::NotYet(NOT_MEASURED),
        on_standby: OnStandby::Answers,
        sources: &["pg_settings"],
        limit: PAGES,
        rights: OPEN,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::Shared;

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![recorded::settings([("work_mem", "4096", Some("kB")), ("yb_enable_cbo", "on", None)])]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"name": "yb_enable_cbo", "value_in_use": "on"})
    }
}

impl ListRead for Settings {
    type Row = SettingRow;
    const WHOSE: Whose = Whose::SetOnNode;
    const WITHOUT_ROWS: WithoutRows = WithoutRows::NoneThere;
    const ALL_ROWS: Option<fn(&Row) -> Result<u64>> = None;

    fn sql(asked: &Asked<'_>) -> Result<String> {
        Ok(READ.sql(asked.rows))
    }

    fn parameter() -> Option<ArrayParameter> {
        Some(ArrayParameter::Text(READ.names().map(str::to_owned).collect()))
    }

    fn decode(row: &Row, _: &Asked<'_>) -> Result<SettingRow> {
        READ.decode(row)
    }
}
