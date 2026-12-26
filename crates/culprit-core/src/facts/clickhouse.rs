//! ClickHouse native facts (`ClickhouseFact`).

use culprit_clickhouse_knowledge::evidence::{ClickHouseInvestigation, ClickHouseObservation};
use culprit_protocol::collection_selection::SelectionTarget;

use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot};

pub(crate) mod retained;
#[cfg(test)]
mod tests;
pub(crate) mod validation;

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

pub use validation::check_capture as check_operational_capture;

pub fn observations(snapshot: &Snapshot) -> impl Iterator<Item = &ClickHouseObservation> {
    snapshot.observations.iter().filter_map(|row| match &row.body {
        ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(point))) => Some(point.as_ref()),
        _ => None,
    })
}

pub fn scan_observation(point: ClickHouseObservation) -> Observation {
    Observation::server(
        culprit_clickhouse_knowledge::evidence::SCAN_OBSERVATION_SOURCE,
        ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(Box::new(point)))),
    )
}

pub fn set_observations(snapshot: &mut Snapshot, points: Vec<ClickHouseObservation>) {
    snapshot.observations.retain(|obs| {
        !matches!(&obs.body, ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(_))))
    });
    snapshot.observations.extend(points.into_iter().map(scan_observation));
}

/// Bind each native distribution to the exact original query position at snapshot assembly.
pub fn split_workload(
    captured: Option<culprit_clickhouse_knowledge::evidence::CapturedWorkload>,
) -> culprit_model::error::Result<(Option<culprit_model::workload::Workload>, crate::WorkloadNative)> {
    use crate::{NativeQueryCosts, QueryNative, WorkloadNative};

    let Some(captured) = captured else { return Ok((None, WorkloadNative::default())) };
    let positioned = captured.into_positioned()?;
    let queries = positioned
        .resources
        .into_iter()
        .map(|(position, distribution)| {
            (
                position,
                QueryNative { costs: Some(NativeQueryCosts::Clickhouse(Box::new(distribution))), ..Default::default() },
            )
        })
        .collect();
    let native = WorkloadNative { queries, ..Default::default() };
    native.validate(&positioned.workload)?;
    Ok((Some(positioned.workload), native))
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
