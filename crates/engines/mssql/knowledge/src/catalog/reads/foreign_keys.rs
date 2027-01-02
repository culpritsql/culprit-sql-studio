//! Native foreign keys retain ordered column identities and flags before projection into app relationships.
use super::capture::{CatalogRecipe, ObjectsOf, statements};
use crate::capture_recipes::{CaptureLimit, limits};
use crate::catalog::EDITIONS;
use crate::catalog::foreign_keys::MssqlForeignKey;
use crate::catalog::sql::{CatalogWindow, foreign_key_window};
use crate::dataset::DatabaseAnalysis;
use crate::reads::{
    Cost, DatasetRead, DeclaredRecipe, OnStandby, Process, ReadId, ReadRow, Recipe, Repeats, Saved, Shared, Texts,
    WithoutRights,
};
use crate::row::{NativeRow, RowError};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::SqlServerSession;
use crate::{read_sources, rights};
use culprit_model::{GrammarProfile, MeasurementScope, Result, catalog::ForeignKey};
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
#[cfg(any(test, feature = "native-test-support"))]
use {super::capture::fixture::recording, crate::reads::Answers};

const MAX_APPLICATION_KEYS: usize = 10_000;

pub use crate::catalog::sql::foreign_keys as select_sql;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub async fn application<R: SqlServerSession>(reader: &mut R) -> Result<Vec<ForeignKey>> {
    let rows = super::bounded_rows(reader, &select_sql(), MAX_APPLICATION_KEYS).await?;
    rows.iter().map(|row| MssqlForeignKey::decode(row).map(MssqlForeignKey::into_foreign_key)).collect()
}

/// Every foreign key with its columns, and whether the server trusts it.
pub struct ForeignKeys;

impl DeclaredRecipe for ForeignKeys {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.foreign-keys"),
        version: 5,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::List(limits::catalog_list),
        cost: Cost::ApprovedUnmeasured(
            "on an overloaded server with 2025 and 2,000 tables none of five reads was whole. The question about the database that \
             every read asks first took up to 1.9 seconds there, nearly all of it waiting while it was compiled",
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
        serde_json::json!({
            "name": "FK_child_parent",
            "columns": [{ "parent_column": "second", "referenced_column": "other", "ordinal": 2 }],
        })
    }
}

impl DatasetRead for ForeignKeys {
    type Row = MssqlForeignKey;
    const SAVED: Saved = Saved {
        source: read_sources::catalog::FOREIGN_KEYS.id,
        capture: "foreign-key-state",
        process: Process::IfKnown,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
}

impl ReadRow for MssqlForeignKey {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        self.identity.key()
    }
    fn is_valid(&self) -> bool {
        MssqlForeignKey::is_valid(self)
    }
}

impl CatalogRecipe for ForeignKeys {
    type Layout = ();
    type Row = MssqlForeignKey;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::PARENT_TABLES);
    fn layouts(_: &CollectionBudget) -> Vec<()> {
        vec![()]
    }
    fn query(_: &(), window: CatalogWindow) -> String {
        foreign_key_window(window)
    }
    fn decode(row: &NativeRow, _: &(), _: &GrammarProfile) -> Result<MssqlForeignKey, RowError> {
        Ok(MssqlForeignKey::decode(row)?)
    }
    fn is_whole(_: &MssqlForeignKey) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
