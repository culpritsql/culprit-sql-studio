//! One bounded catalog projection supplies app columns and versioned export definitions.
use super::capture::{CatalogRecipe, ObjectsOf, expression_limit, statements};
use crate::capture_recipes::{CaptureLimit, limits};
use crate::catalog::EDITIONS;
use crate::catalog::columns::{MssqlColumnDefinition, NativeColumn};
use crate::catalog::sql::{CatalogWindow, column_window};
use crate::dataset::DatabaseAnalysis;
use crate::reads::{
    Cost, DatasetRead, DeclaredRecipe, MaskedText, OnStandby, Process, ReadId, ReadRow, Recipe, Repeats, Saved, Shared,
    Texts, WithoutRights,
};
use crate::row::{NativeRow, RowError};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::SqlServerSession;
use crate::{read_sources, rights};
use culprit_model::{
    GrammarProfile, MeasurementScope, Result,
    catalog::{ColumnInfo, MAX_CATALOG_EXPRESSION_BYTES},
};
use culprit_protocol::{
    CollectionBudget, DefinitionContentKind, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse,
};
#[cfg(any(test, feature = "native-test-support"))]
use {
    super::capture::fixture::{recording, with_text},
    crate::reads::{Answers, CUSTOMER_VALUE},
    crate::row::{Val, replace},
};

const APPLICATION_COLUMNS: usize = 10_000;
pub use crate::catalog::sql::columns as select_sql;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub async fn application<R: SqlServerSession>(reader: &mut R) -> Result<Vec<ColumnInfo>> {
    let rows = super::bounded_rows(reader, &select_sql(MAX_CATALOG_EXPRESSION_BYTES), APPLICATION_COLUMNS).await?;
    rows.iter()
        .map(|row| {
            NativeColumn::decode(row, MAX_CATALOG_EXPRESSION_BYTES, reader.engine().grammar())
                .and_then(NativeColumn::project)
        })
        .collect()
}

/// Every column with its type, its default and its expression.
pub struct Columns;

impl DeclaredRecipe for Columns {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.columns"),
        version: 3,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::List(limits::catalog_list),
        cost: Cost::ApprovedUnmeasured(
            "a read of 10,000 tables took 3.5 seconds of processor time, so it has to become cheaper first",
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
        let default = with_text(fixture::row(), "default_value", "default_bytes", &format!("(N'{CUSTOMER_VALUE}')"));
        let computed = format!("([a]+N'{CUSTOMER_VALUE}')");
        let computed = with_text(fixture::row(), "computed_value", "computed_bytes", &computed);
        [default, replace(&computed, &[("is_computed", Val::Int(1))])].map(recording).into()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "table_name": "Child", "column_id": 3, "type_name": "nvarchar", "max_length": 80 })
    }
}

impl DatasetRead for Columns {
    type Row = MssqlColumnDefinition;
    const SAVED: Saved =
        Saved { source: read_sources::catalog::COLUMNS.id, capture: "column-state", process: Process::IfKnown };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
}

impl ReadRow for MssqlColumnDefinition {
    const TEXTS: Texts<Self> = Texts::Masked(&[
        MaskedText {
            kind: DefinitionContentKind::Expression,
            at: "default/payload",
            text: |column| column.default.as_ref().map(|default| &default.payload),
            mask: |column, grammar| column.default.iter_mut().for_each(|default| default.redact(grammar)),
        },
        MaskedText {
            kind: DefinitionContentKind::Expression,
            at: "computed/payload",
            text: |column| column.computed.as_ref().map(|computed| &computed.payload),
            mask: |column, grammar| column.computed.iter_mut().for_each(|computed| computed.redact(grammar)),
        },
    ]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        MssqlColumnDefinition::key(self)
    }
    fn is_valid(&self) -> bool {
        MssqlColumnDefinition::is_valid(self)
    }
}

impl CatalogRecipe for Columns {
    type Layout = usize;
    type Row = MssqlColumnDefinition;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES);
    fn layouts(budget: &CollectionBudget) -> Vec<usize> {
        vec![expression_limit(budget)]
    }
    fn query(limit: &usize, window: CatalogWindow) -> String {
        column_window(*limit, window)
    }
    fn decode(row: &NativeRow, limit: &usize, grammar: &GrammarProfile) -> Result<MssqlColumnDefinition, RowError> {
        Ok(NativeColumn::decode(row, *limit, grammar)?.definition)
    }
    fn is_whole(_: &MssqlColumnDefinition) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
