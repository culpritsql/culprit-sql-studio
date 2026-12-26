//! ClickHouse native facts (`ClickhouseFact`).

use culprit_clickhouse_knowledge::evidence::{ClickHouseInvestigation, ClickHouseObservation};
use culprit_protocol::collection_selection::SelectionTarget;

use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot};

#[cfg(test)]
mod tests;

use culprit_clickhouse_knowledge::evidence::ClickhouseFact;

impl EngineFact {
    pub(crate) fn is_recorded_execution_selection(&self, dataset: SnapshotDataset) -> bool {
        self.selection_recipe_kind(dataset) == Some(FocusedRecipeKind::RecordedExecution)
    }

    pub(crate) fn matches_recorded_execution_scope(&self, dataset: SnapshotDataset, scope: &DiagnosticScope) -> bool {
        matches!(self, Self::Clickhouse(fact)
            if fact.matches_operational_target(dataset == SnapshotDataset::Operational, &scope.target))
            && RecordedExecutionFocus::selector_for_scope(scope)
                == Some(RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution))
    }
}

impl From<culprit_clickhouse_knowledge::own_scopes::RecordedExecutionRecipe> for FocusedRecipeKind {
    fn from(_: culprit_clickhouse_knowledge::own_scopes::RecordedExecutionRecipe) -> Self {
        Self::RecordedExecution
    }
}

fn investigation_scope(focus: impl Into<Box<ClickHouseInvestigation>>) -> ClickhouseFact {
    ClickhouseFact::ClickHouseInvestigationScope { focus: focus.into() }
}

pub fn investigation_selection(focus: impl Into<Box<ClickHouseInvestigation>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(SnapshotDataset::Operational, investigation_scope(focus))
}

/// Construct a Core selection from the native focus without making knowledge depend on the union.
pub(crate) trait ClickHouseInvestigationSelection {
    fn selection(&self) -> CollectionSelection;
}

impl ClickHouseInvestigationSelection for ClickHouseInvestigation {
    fn selection(&self) -> CollectionSelection {
        investigation_selection(self.clone())
    }
}

impl TelemetryRecord {
    pub fn clickhouse_observation(&self) -> Option<&ClickHouseObservation> {
        let Self::Operational(row) = self else { return None };
        match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Clickhouse(
                culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(point),
            )) => Some(point),
            _ => None,
        }
    }
}

impl crate::QueryCosts {
    pub fn clickhouse(&self) -> Option<&culprit_clickhouse_knowledge::evidence::ClickHouseQueryResources> {
        self.own()
    }
}
