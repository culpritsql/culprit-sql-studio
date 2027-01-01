//! The settings of a server.
use super::paged::{Recipe as Source, statements::statements};
use crate::{
    own_scans::ServerAnalysis,
    paged_capture::MysqlSnapshotKind,
    reads::{
        Approval, DeclaredRecipe, OnStandby, ReadId, Recipe, Repeats, SnapshotRead,
        capture::{
            profile::{Approved, CaptureProfile, check_release},
            recipes::rights::OPEN,
        },
        native::metadata::{CLOSING_IDENTITY_QUERIES, IDENTITY_QUERIES, Metadata},
        session::SESSION_SETUP_QUERIES,
    },
    settings::MAX_ROWS as MAX_SETTINGS_ROWS,
};
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, RecipePurpose, saved_scan::ScanUse};

pub struct Settings;

impl DeclaredRecipe for Settings {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.settings"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: OPEN,
        limit: bounded_budget,
        statements: statements::<Self>,
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let setting = |name: &str, value: &str| [("variable_name", name.into()), ("value", value.into())];
        let settings = [setting("max_connections", "500"), setting("sort_buffer_size", "262144")];
        crate::reads::Recording::of_both(|server| server.says("SHOW GLOBAL VARIABLES", settings.clone()))
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "max_connections", "value_in_use": "500" })
    }
}

impl SnapshotRead for Settings {
    const KIND: MysqlSnapshotKind = MysqlSnapshotKind::Settings;
    const RECIPES: &'static [Source] = &[Source::Settings];
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}

/// The setup, which server it is at both ends, and one SHOW.
const MAX_SETTINGS_QUERIES: u32 = SESSION_SETUP_QUERIES + IDENTITY_QUERIES + 1 + CLOSING_IDENTITY_QUERIES;
const MAX_PAGE_BYTES: u32 = 64 * 1024;
const MAX_TOTAL_BYTES: u32 = 256 * 1024;
const MAX_STATEMENT_MS: u32 = 1000;
const MAX_SOURCE_MS: u32 = 5000;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.intersection(&CollectionBudget::ordinary_read());
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_SETTINGS_ROWS);
    budget.page_rows = budget.page_rows.min(MAX_SETTINGS_ROWS).min(budget.max_snapshot_rows);
    budget.page_bytes = budget.page_bytes.min(MAX_PAGE_BYTES);
    budget.total_bytes = budget.total_bytes.min(MAX_TOTAL_BYTES);
    budget.page_bytes = budget.page_bytes.min(budget.total_bytes);
    budget.max_sql_bytes = budget.max_sql_bytes.min(budget.total_bytes);
    budget.max_plan_bytes = budget.max_plan_bytes.min(budget.total_bytes);
    budget.max_queries = budget.max_queries.min(MAX_SETTINGS_QUERIES);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(MAX_STATEMENT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(MAX_SOURCE_MS);
    budget
}

pub fn verify_metadata(metadata: &Metadata, approved: Approved, profile: Option<&dyn CaptureProfile>) -> Result<()> {
    check_release(approved, metadata.connection.flavor, &metadata.connection.version)?;
    if let Some(profile) = profile {
        profile.verify_metadata(metadata)?;
    }
    Ok(())
}
