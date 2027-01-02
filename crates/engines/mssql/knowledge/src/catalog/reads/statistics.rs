//! The same native statistics rows feed app maintenance checks and background observations.
use super::capture::{CatalogRecipe, ObjectsOf, statements};
use crate::capture_recipes::{CaptureLimit, limits};
use crate::catalog::sql::CatalogWindow;
use crate::catalog::statistics::MssqlStatisticsSnapshot;
use crate::catalog::{EDITIONS, set_aside};
use crate::dataset::DatabaseAnalysis;
use crate::reads::{
    Cost, DatasetRead, DeclaredRecipe, OnStandby, Process, ReadId, ReadRow, Recipe, Repeats, Saved, Shared, Texts,
    WithoutRights,
};
use crate::row::{NativeRow, RowError, decode_rows, optional_text};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::SqlServerSession;
use crate::{read_sources, rights};
use culprit_model::{GrammarProfile, MeasurementScope, Result, catalog::StatisticsInfo, coverage::UnreadCount};
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
#[cfg(any(test, feature = "native-test-support"))]
use {super::capture::fixture::recording, crate::reads::Answers};

pub const APPLICATION_STATISTICS: usize = 10_000;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub fn select_sql() -> String {
    window_sql(CatalogWindow::All)
}

pub(crate) fn window_sql(window: CatalogWindow) -> String {
    let statement = crate::catalog::sql::statistics(&crate::sql_time::utc_local_iso("sp.last_updated"));
    [set_aside::named_objects(ObjectsOf::TABLES.types, window), statement].concat()
}

pub struct StatisticsRead {
    pub statistics: Vec<StatisticsInfo>,
    pub properties_complete: bool,
    pub unread_counts: Vec<UnreadCount>,
}
pub async fn application<R: SqlServerSession>(reader: &mut R) -> Result<StatisticsRead> {
    let rows = super::bounded_rows(reader, &select_sql(), APPLICATION_STATISTICS).await?;
    let (mut properties_complete, mut unread_counts) = (true, Vec::new());
    let statistics = decode_rows(&rows, &mut unread_counts, |row| {
        let native = MssqlStatisticsSnapshot::decode(row)?;
        properties_complete &= native.properties_available;
        Ok(native.into_statistics_info(optional_text(row, "display_updated_at")?))
    })?;
    Ok(StatisticsRead { statistics, properties_complete, unread_counts })
}

/// The statistics of every table, when each was updated, and how many rows changed since.
pub struct Statistics;

impl DeclaredRecipe for Statistics {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.statistics"),
        version: 6,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::List(limits::catalog_list),
        cost: Cost::ApprovedUnmeasured(
            "on overloaded servers one of its statements took 823 ms with 2022 and 2,000 tables, and 2.1 seconds with 2019 and 10,000",
        ),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, budget| Ok(statements::<Self>(budget)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![recording(fixture::row())]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "owner_statistics", "table_name": "Child", "rows_sampled": "2" })
    }
}

impl DatasetRead for Statistics {
    type Row = MssqlStatisticsSnapshot;
    const SAVED: Saved =
        Saved { source: read_sources::catalog::STATISTICS.id, capture: "statistics-state", process: Process::IfKnown };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
}

impl ReadRow for MssqlStatisticsSnapshot {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        MssqlStatisticsSnapshot::key(self)
    }
    fn is_valid(&self) -> bool {
        MssqlStatisticsSnapshot::is_valid(self)
    }
}

impl CatalogRecipe for Statistics {
    type Layout = ();
    type Row = MssqlStatisticsSnapshot;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES);
    fn layouts(_: &CollectionBudget) -> Vec<()> {
        vec![()]
    }
    fn query(_: &(), window: CatalogWindow) -> String {
        window_sql(window)
    }
    fn decode(row: &NativeRow, _: &(), _: &GrammarProfile) -> Result<MssqlStatisticsSnapshot, RowError> {
        MssqlStatisticsSnapshot::decode(row)
    }
    fn is_whole(row: &MssqlStatisticsSnapshot) -> bool {
        row.properties_available
    }
}

#[cfg(test)]
mod tests;
