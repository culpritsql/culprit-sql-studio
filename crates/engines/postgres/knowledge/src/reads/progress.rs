//! Bounds and native progress observation for a selected PostgreSQL backend.
use super::{
    asked_server::Selected,
    declaration::{DeclaredRecipe, Fills, OwnRead, TELEMETRY},
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    family::scripted::Answers,
    fixtures::{progress_rows, sessions},
};
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    maintenance_progress::{self, PROGRESS_VIEWS},
    own_scans::DatabaseAnalysis,
};
use copy::{COPY_MINIMUM_VERSION, COPY_SOURCE};
use culprit_model::{Result, derived_diagnosis::EvidenceUse, releases::Releases};
use culprit_protocol::{
    CollectionBudget, DatasetFields, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    request_work::MAX_CURRENT_REQUEST_WORK_SQL_BYTES,
    saved_scan::ScanUse,
};
pub(crate) mod analyze;
pub(crate) mod cluster;
pub(crate) mod copy;
pub(crate) mod index;
pub(crate) use index::{can_be_maintenance, read_wait};
pub(crate) mod maintenance;
pub mod reader;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod vacuum;

#[cfg(feature = "native-test-support")]
pub use {copy::read as read_copy, maintenance::read as read_maintenance};

/// The session's own setup, two database and member bounds, two actor points and up to four maintenance views.
pub const LIMIT: CollectionBudget =
    CollectionBudget { max_snapshot_rows: 1, page_rows: 1, max_queries: 11, ..TELEMETRY };

/// The same bounds and actor points around one selected COPY read.
const CURRENT_WORK_LIMIT: CollectionBudget =
    CollectionBudget { max_queries: 8, max_sql_bytes: MAX_CURRENT_REQUEST_WORK_SQL_BYTES as u32, ..LIMIT };

/// How far the maintenance command of one session is.
pub struct MaintenanceProgress;

impl DeclaredRecipe for MaintenanceProgress {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.maintenance-progress"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        // A person asks for it. It gets an approval with its numbers once a lock wait asks how far the CREATE INDEX or VACUUM
        // is that it waits for. Until then an approval would do nothing.
        approval: Approval::NotYet(
            "Maintenance opens no case by its duration alone, and the poll already shows whom it blocks.",
        ),
        on_standby: OnStandby::Answers,
        sources: PROGRESS_VIEWS,
        limit: LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Report);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, _: bool) -> Answers {
        sessions::selected(version).or(progress_rows::vacuum())
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "work": { "progress": { "heap_blks_total": "4711" } } })
    }
}

impl OwnRead for MaintenanceProgress {
    const FILLS: Fills = Fills::Dataset(DatasetFields::MaintenanceProgress);
    fn statements(_: &CollectionBudget, version: &u32) -> Result<Vec<String>> {
        let Selected { mut statements, database, actor } = Selected::on(*version)?;
        statements.extend(maintenance::statements(&database, &actor, *version)?);
        Ok(statements)
    }
}

/// How far one request is, as far as the server says it. Only a COPY has such a number.
pub struct CurrentRequestWork;

impl DeclaredRecipe for CurrentRequestWork {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.current-request-work"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::Measured(Releases::Every),
        on_standby: OnStandby::Answers,
        sources: &[COPY_SOURCE],
        limit: CURRENT_WORK_LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, _: bool) -> Answers {
        progress_rows::copy(version)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "progress": { "bytes_processed": "734003200" } })
    }
}

impl OwnRead for CurrentRequestWork {
    const FILLS: Fills = Fills::Dataset(DatasetFields::CurrentRequestWork);
    fn statements(_: &CollectionBudget, version: &u32) -> Result<Vec<String>> {
        let Selected { mut statements, database, actor } = Selected::on(*version)?;
        if *version >= COPY_MINIMUM_VERSION {
            let sql = maintenance_progress::selected_sql(COPY_SOURCE, copy::COPY_COLUMNS, &database, &actor)?.sql;
            statements.push(sql);
        }
        Ok(statements)
    }
}
