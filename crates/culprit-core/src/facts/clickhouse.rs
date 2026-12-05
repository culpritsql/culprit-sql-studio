//! ClickHouse native facts (`ClickhouseFact`).

use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot};

pub(crate) mod retained;

pub use culprit_clickhouse_knowledge::evidence::ClickhouseFact;

/// Bind the engine's payload to Core's authenticated capture and selection envelopes.
pub(super) trait CaptureEnvelope {
    fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>>;
    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection;
    fn scope_focus_key(&self) -> crate::Result<Option<String>>;
    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool;
    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool;
    fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        request: &CollectionRequest,
    ) -> bool;
    fn selection_recipe_kind(&self, dataset: SnapshotDataset) -> Option<FocusedRecipeKind>;
    fn is_valid_snapshot_selection(&self, subject: &CollectionSubject, dataset: SnapshotDataset) -> bool;
    fn is_recorded_execution_selection(&self, dataset: SnapshotDataset) -> bool;
    fn matches_recorded_execution_scope(&self, dataset: SnapshotDataset, scope: &DiagnosticScope) -> bool;
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool;
    fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool;
    fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool;
}

impl CaptureEnvelope for ClickhouseFact {
    fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        self.sample_definition()
            .map(|(suffix, payload)| DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: format!("{prefix}{suffix}").into(),
                payload,
            })
            .into_iter()
            .collect()
    }

    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection {
        match self {
            ClickhouseFact::ClickHouseInvestigationScope { .. } => {
                TelemetryCollection::Snapshot(SnapshotDataset::Operational)
            }
            _ => TelemetryCollection::Snapshot(snapshot.dataset),
        }
    }

    fn scope_focus_key(&self) -> crate::Result<Option<String>> {
        match self {
            ClickhouseFact::ClickHouseInvestigationScope { focus } => focus.key().map(Some),
            _ => Ok(None),
        }
    }

    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool {
        match self {
            ClickhouseFact::ClickHouseInvestigationScope { focus } => {
                snapshot.is_valid() && snapshot.dataset == SnapshotDataset::Operational && focus.is_valid()
            }
            _ => false,
        }
    }

    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool {
        match self {
            ClickhouseFact::ClickHouseInvestigationScope { .. } => {
                snapshot.dataset == SnapshotDataset::Operational
                    && !mssql_pool_operational_candidate(source)
                    && source.is_partition_qualified()
            }
            _ => false,
        }
    }

    fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        request: &CollectionRequest,
    ) -> bool {
        match (self, &request.selection) {
            (
                ClickhouseFact::ClickHouseInvestigationScope { focus },
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Operational,
                    source: None,
                    focus: None,
                    target: Some(target),
                    partition: None,
                },
            ) => matches!(
                target.as_ref(),
                EngineFact::Clickhouse(ClickhouseFact::ClickHouseInvestigationScope { focus: requested })
                    if focus == requested
                        && source.target == CollectionTarget::Database(requested.target.clone())
                        && source.observation.covers_request()
                        && snapshot.records <= request.budget.max_snapshot_rows
            ),
            _ => false,
        }
    }

    fn selection_recipe_kind(&self, dataset: SnapshotDataset) -> Option<FocusedRecipeKind> {
        match (dataset, self) {
            (SnapshotDataset::Operational, ClickhouseFact::ClickHouseInvestigationScope { .. }) => {
                Some(FocusedRecipeKind::RecordedExecution)
            }
            _ => None,
        }
    }

    fn is_valid_snapshot_selection(&self, subject: &CollectionSubject, dataset: SnapshotDataset) -> bool {
        match (subject, dataset, self) {
            (
                CollectionSubject::Database,
                SnapshotDataset::Operational,
                ClickhouseFact::ClickHouseInvestigationScope { focus },
            ) => focus.is_valid(),
            _ => false,
        }
    }

    fn is_recorded_execution_selection(&self, dataset: SnapshotDataset) -> bool {
        dataset == SnapshotDataset::Operational && matches!(self, ClickhouseFact::ClickHouseInvestigationScope { .. })
    }

    fn matches_recorded_execution_scope(&self, dataset: SnapshotDataset, scope: &DiagnosticScope) -> bool {
        match (dataset, self) {
            (SnapshotDataset::Operational, ClickhouseFact::ClickHouseInvestigationScope { focus }) => {
                focus.is_valid()
                    && scope.target.database() == Some(&focus.target)
                    && scope.recorded_execution_selector()
                        == Some(RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution))
            }
            _ => false,
        }
    }

    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool {
        match self {
            ClickhouseFact::Observation(point) => crate::telemetry::point_fits(point, source),
            ClickhouseFact::CurrentRequestWork(_) | ClickhouseFact::ClickHouseInvestigationScope { .. } => false,
        }
    }

    fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool {
        match self {
            ClickhouseFact::CurrentRequestWork(point) => clickhouse_request_work_fits_source(point, source),
            _ => false,
        }
    }

    fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool {
        match self {
            ClickhouseFact::CurrentRequestWork(point) => {
                profile == CurrentRequestWorkProfile::ClickHouseProcess
                    && clickhouse_request_work_matches_result(point, context, result)
            }
            _ => false,
        }
    }
}

/// Attach the native sample and its validated row key to the capture envelope.
pub fn capture_observation(source: &str, fact: ClickhouseFact) -> crate::Result<Observation> {
    let key = fact.capture_key(source)?;
    Ok(Observation::engine_sample(source, key, fact.into()))
}

pub fn check_operational_header(source: &CollectionDescription) -> crate::Result<()> {
    crate::telemetry::clickhouse_capture_header(source)
}

pub fn check_operational_record(source: &CollectionDescription, record: &TelemetryRecord) -> crate::Result<()> {
    crate::telemetry::clickhouse_capture_record(source, record)
}

pub fn check_operational_capture(
    source: &CollectionDescription,
    records: &[TelemetryRecord],
    roster: &crate::Roster,
) -> crate::Result<()> {
    crate::telemetry::check_capture(source, records, roster)
}

pub fn observations(snapshot: &Snapshot) -> impl Iterator<Item = &ClickHouseObservation> {
    snapshot.clickhouse_observations()
}

impl Snapshot {
    pub(crate) fn clickhouse_observations(&self) -> impl Iterator<Item = &ClickHouseObservation> {
        self.observations.iter().filter_map(|row| match &row.body {
            ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(point))) => Some(point.as_ref()),
            _ => None,
        })
    }
}

pub fn observations_mut(snapshot: &mut Snapshot) -> impl Iterator<Item = &mut ClickHouseObservation> {
    snapshot.observations.iter_mut().filter_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(point))) => Some(point.as_mut()),
        _ => None,
    })
}

pub fn scan_observation(point: ClickHouseObservation) -> Observation {
    Observation::server(
        "clickhouse",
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
pub(crate) fn split_workload(
    captured: Option<culprit_clickhouse_knowledge::evidence::CapturedWorkload>,
) -> crate::Result<(Option<culprit_model::workload::Workload>, crate::WorkloadNative)> {
    use crate::{QueryCostsNative, QueryNative, WorkloadNative};

    let Some(captured) = captured else { return Ok((None, WorkloadNative::default())) };
    let culprit_clickhouse_knowledge::evidence::CapturedWorkload { workload, mut resources } = captured;
    let mut native = WorkloadNative::default();
    let mut families = std::collections::BTreeSet::new();
    for (position, query) in workload.queries.iter().enumerate() {
        if !families.insert(query.id.as_str()) {
            return Err(CollectionStop::InvalidPage.error());
        }
        if let Some(distribution) = resources.remove(&query.id) {
            native.queries.insert(
                position,
                QueryNative {
                    costs: Some(QueryCostsNative { clickhouse: Some(Box::new(distribution)), ..Default::default() }),
                    ..Default::default()
                },
            );
        }
    }
    if !resources.is_empty() {
        return Err(CollectionStop::InvalidPage.error());
    }
    native.validate(&workload)?;
    Ok((Some(workload), native))
}

pub fn investigation_selection(focus: impl Into<Box<ClickHouseInvestigation>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Operational,
        ClickhouseFact::ClickHouseInvestigationScope { focus: focus.into() },
    )
}

mod report_projection;
pub(super) use report_projection::RequestWorkReport;
