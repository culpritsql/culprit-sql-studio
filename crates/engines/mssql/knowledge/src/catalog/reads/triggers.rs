//! One bounded native trigger reader for app metadata and background definitions. No trigger body is executed.
use super::capture::{CatalogRecipe, ObjectsOf, statements};
use crate::capture_recipes::{CaptureLimit, Most::AtMost, Uses, limits};
use crate::catalog::EDITIONS;
use crate::catalog::sql::CatalogWindow;
use crate::catalog::triggers::MssqlDmlTrigger;
use crate::dataset::DatabaseAnalysis;
use crate::reads::{
    Cost, DatasetRead, DeclaredRecipe, OnStandby, Process, ReadId, ReadRow, Recipe, Repeats, Saved, Shared, Texts,
    WithoutRights,
};
use crate::row::{NativeRow, RowError, invalid_data};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::SqlServerSession;
use crate::{read_sources, rights};
use culprit_model::{GrammarProfile, MeasurementScope, Result};
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
#[cfg(any(test, feature = "native-test-support"))]
use {super::capture::fixture::recording, crate::reads::Answers};

pub const MAX_APPLICATION_TRIGGERS: usize = 20_000;
pub use crate::catalog::sql::TriggerSelection as Selection;
pub use crate::catalog::sql::triggers as select_sql;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub async fn application(reader: &mut impl SqlServerSession) -> Result<Vec<MssqlDmlTrigger>> {
    let rows = super::bounded_rows(reader, &select_sql(Selection::ActiveTables), MAX_APPLICATION_TRIGGERS).await?;
    let triggers = rows.iter().map(MssqlDmlTrigger::decode).collect::<Result<Vec<_>>>()?;
    if triggers.iter().any(|trigger| trigger.disabled || trigger.parent_type != "U") {
        return Err(invalid_data());
    }
    Ok(triggers)
}

/// Every trigger of a table or a view, and what starts it.
pub struct Triggers;

impl DeclaredRecipe for Triggers {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.triggers"),
        version: 5,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::List(limits::catalog_list),
        // The highest number of the measured releases, at any size. Nobody counted the workers on 2017 with 10,000 tables and on
        // 2019 with 2,000.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(128),
            log_writes: AtMost(0),
            memory_grants: AtMost(0),
            ..Uses::UNMEASURED
        }),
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
        serde_json::json!({ "name": "tenant:audit", "parent_name": "items", "native_type": "TR" })
    }
}

impl DatasetRead for Triggers {
    type Row = MssqlDmlTrigger;
    const SAVED: Saved =
        Saved { source: read_sources::catalog::TRIGGERS.id, capture: "trigger-state", process: Process::IfKnown };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
}

impl ReadRow for MssqlDmlTrigger {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        self.identity.key()
    }
    fn is_valid(&self) -> bool {
        MssqlDmlTrigger::is_valid(self)
    }
}

impl CatalogRecipe for Triggers {
    type Layout = ();
    type Row = MssqlDmlTrigger;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::PARENT_TABLES_AND_VIEWS);
    fn layouts(_: &CollectionBudget) -> Vec<()> {
        vec![()]
    }
    fn query(_: &(), window: CatalogWindow) -> String {
        select_sql(Selection::AllDml(window))
    }
    fn decode(row: &NativeRow, _: &(), _: &GrammarProfile) -> Result<MssqlDmlTrigger, RowError> {
        Ok(MssqlDmlTrigger::decode(row)?)
    }
    fn is_whole(row: &MssqlDmlTrigger) -> bool {
        row.event_metadata_complete()
    }
}

#[cfg(test)]
mod tests;
