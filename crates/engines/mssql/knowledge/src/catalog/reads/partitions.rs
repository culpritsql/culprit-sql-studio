//! Bounded partition metadata, shared by the app and export. Raw converted values never enter serialized facts.
use super::capture::{CatalogRecipe, ObjectsOf, expression_limit, statements};
use crate::capture_recipes::{CaptureLimit, limits};
use crate::catalog::EDITIONS;
use crate::catalog::expression as catalog_expression;
use crate::catalog::partitions::{Boundary, MssqlPartitionBoundary};
use crate::catalog::sql::CatalogWindow;
use crate::dataset::DatabaseAnalysis;
use crate::reads::{
    Cost, DatasetRead, DeclaredRecipe, MaskedText, OnStandby, Process, ReadId, ReadRow, Recipe, Repeats, Saved, Shared,
    Texts, WithoutRights,
};
use crate::row::{NativeRow, RowError, invalid_data};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::SqlServerSession;
use crate::{read_sources, rights};
use culprit_model::{GrammarProfile, MeasurementScope, Result, catalog::MAX_CATALOG_EXPRESSION_BYTES};
use culprit_protocol::{
    CollectionBudget, DefinitionContentKind, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse,
};
#[cfg(any(test, feature = "native-test-support"))]
use {
    super::capture::fixture::{recording, with_text},
    crate::reads::{Answers, CUSTOMER_VALUE},
};
const MAX_APPLICATION_BOUNDARIES: usize = 20_000;
pub use crate::catalog::sql::PartitionSelection as Selection;

pub use crate::catalog::sql::partitions as select_sql;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub async fn application(reader: &mut impl SqlServerSession) -> Result<Vec<Boundary>> {
    let rows = super::bounded_rows(
        reader,
        &select_sql(Selection::BaseStorage, MAX_CATALOG_EXPRESSION_BYTES),
        MAX_APPLICATION_BOUNDARIES,
    )
    .await?;
    let mut values = rows
        .iter()
        .map(|row| Boundary::decode(row, MAX_CATALOG_EXPRESSION_BYTES, reader.engine().grammar()))
        .collect::<Result<Vec<_>>>()?;
    // The server would need query memory to sort the rows, and we need none for their numbers.
    values.sort_by_key(|value| (value.definition.table.object_id, value.definition.boundary_id));
    for value in &values {
        if value.definition.index_id > 1 {
            return Err(invalid_data());
        }
        if let Some(expression) = &value.definition.display_value {
            catalog_expression::require_available(expression)?;
        }
    }
    Ok(values)
}

/// Every boundary between two partitions.
pub struct Partitions;

impl DeclaredRecipe for Partitions {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.partitions"),
        version: 5,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::List(limits::catalog_list),
        cost: Cost::ApprovedUnmeasured(
            "with 10,000 partitions it stops at its limit, so the cost of a whole answer isn't known",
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
        let value = format!("N'{CUSTOMER_VALUE}'");
        vec![recording(with_text(fixture::row(), "boundary_value", "boundary_bytes", &value))]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "function_name": "pf_events", "fanout": 2, "parameter_type": "datetime2" })
    }
}

impl DatasetRead for Partitions {
    type Row = MssqlPartitionBoundary;
    const SAVED: Saved = Saved {
        source: read_sources::catalog::PARTITIONS.id,
        capture: "partition-boundary-state",
        process: Process::IfKnown,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
}

impl ReadRow for MssqlPartitionBoundary {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Expression,
        at: "display_value/payload",
        text: |boundary| boundary.display_value.as_ref().map(|value| &value.payload),
        mask: |boundary, grammar| {
            boundary.display_value.iter_mut().for_each(|value| value.redact_partition_bound(grammar))
        },
    }]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        MssqlPartitionBoundary::key(self)
    }
    fn is_valid(&self) -> bool {
        MssqlPartitionBoundary::is_valid(self)
    }
}

impl CatalogRecipe for Partitions {
    type Layout = usize;
    type Row = MssqlPartitionBoundary;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES);
    fn layouts(budget: &CollectionBudget) -> Vec<usize> {
        vec![expression_limit(budget)]
    }
    fn query(maximum_bytes: &usize, window: CatalogWindow) -> String {
        select_sql(Selection::AllIndexes(window), *maximum_bytes)
    }
    fn decode(
        row: &NativeRow,
        maximum_bytes: &usize,
        grammar: &GrammarProfile,
    ) -> Result<MssqlPartitionBoundary, RowError> {
        Ok(Boundary::decode(row, *maximum_bytes, grammar)?.definition)
    }
    fn is_whole(row: &MssqlPartitionBoundary) -> bool {
        row.value_identity_complete()
    }
}

#[cfg(test)]
mod tests;
