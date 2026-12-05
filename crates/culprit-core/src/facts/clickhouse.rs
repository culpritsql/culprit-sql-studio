//! ClickHouse native facts (`ClickhouseFact`).

use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub(crate) mod retained;

/// Closed catalog of ClickHouse facts across live scans, captures, and warehouse storage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum ClickhouseFact {
    Observation(Box<ClickHouseObservation>),
    CurrentRequestWork(Box<ClickHouseCurrentRequestWorkObservation>),
    ClickHouseInvestigationScope { focus: Box<ClickHouseInvestigation> },
}

impl ClickhouseFact {
    pub(super) fn focused_analysis(&self) -> Option<crate::telemetry::FocusedAnalysis> {
        None
    }

    pub(super) fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        None
    }

    pub(crate) fn definition_key(&self) -> crate::Result<String> {
        Err(crate::telemetry::CollectionStop::InvalidPage.error())
    }

    pub(crate) fn is_valid_definition(&self) -> bool {
        false
    }

    pub(crate) fn redact_definition(&mut self, _profile: &crate::Profile) -> crate::Result<()> {
        Err(crate::telemetry::CollectionStop::InvalidPage.error())
    }

    pub(crate) fn as_cluster_health(&self) -> Option<&crate::operations::ClusterHealth> {
        None
    }

    pub(crate) fn as_multixact(&self) -> Option<&crate::operations::FreezeAge> {
        None
    }

    pub(crate) fn as_file_health(&self) -> Option<&crate::operations::SqliteFileHealth> {
        None
    }

    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::Observation(point) => point.is_valid(),
            Self::CurrentRequestWork(point) => point.is_valid(),
            Self::ClickHouseInvestigationScope { .. } => false,
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::Observation(point) => identity_key(&point.identity()).is_ok_and(|expected| expected == key),
            Self::CurrentRequestWork(point) => point.key().is_ok_and(|expected| expected == key),
            Self::ClickHouseInvestigationScope { .. } => false,
        }
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::Observation(point) => source == point.source_name(),
            Self::CurrentRequestWork(point) => point.is_valid(),
            Self::ClickHouseInvestigationScope { .. } => false,
        }
    }

    pub(crate) fn redact_sample(&mut self) {
        match self {
            Self::Observation(point) => {
                if let ClickHouseObservation::QueryFamily(row) = point.as_mut() {
                    row.redact_statement();
                }
            }
            Self::CurrentRequestWork(obs) => obs.redact(),
            Self::ClickHouseInvestigationScope { .. } => {}
        }
    }

    pub(crate) fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::Observation(point) => match point.as_ref() {
                ClickHouseObservation::QueryFamily(row) => vec![DefinitionReference {
                    kind: DefinitionContentKind::Sql,
                    pointer: format!("{prefix}/observation/sample").into(),
                    payload: &row.sample,
                }],
                _ => Vec::new(),
            },
            Self::CurrentRequestWork(value) => vec![DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: format!("{prefix}/statement").into(),
                payload: &value.statement,
            }],
            Self::ClickHouseInvestigationScope { .. } => Vec::new(),
        }
    }

    pub(crate) fn default_sample_scope(&self) -> crate::MeasurementScope {
        match self {
            Self::Observation(_) => crate::MeasurementScope::Server,
            Self::CurrentRequestWork(_) | Self::ClickHouseInvestigationScope { .. } => {
                crate::MeasurementScope::Database
            }
        }
    }

    pub(crate) fn jobs_from_source(
        &self,
        _source: &CollectionDescription,
        _observations: Vec<Observation>,
        _read_complete: bool,
    ) -> crate::Result<Self> {
        Err(CollectionStop::InvalidPage.error())
    }

    pub(crate) fn is_valid_jobs_read(&self) -> bool {
        false
    }

    pub(crate) fn jobs_context(&self) -> Option<&NativeReadContext> {
        None
    }

    pub(crate) fn is_valid_native_failures_read(&self) -> bool {
        false
    }

    pub(crate) fn native_failures_count(&self) -> Option<usize> {
        None
    }

    pub(crate) fn is_operational_health(&self) -> bool {
        false
    }

    pub(crate) fn is_jobs_fact(&self) -> bool {
        false
    }

    pub(crate) fn is_native_failures_fact(&self) -> bool {
        false
    }

    pub(crate) fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot> {
        None
    }

    pub(crate) fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot> {
        None
    }

    pub(crate) fn render_messages(&mut self) {}

    pub(crate) fn clear_recorded_text(&mut self) {}

    pub(crate) fn singleton_envelope(&self) -> Option<(&str, crate::MeasurementScope)> {
        None
    }

    pub(crate) fn is_sample_history_scope(&self, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn is_valid_sample_header(&self, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn sample_covers_request(&self, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn is_valid_sample_scope(&self, _source: &CollectionDescription, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn sample_coverage_state(&self, _header: &SampleHistoryHeader) -> crate::Result<crate::SourceState> {
        Err(CollectionStop::InvalidPage.error())
    }

    pub(crate) fn accepts_resource_sample(
        &self,
        _source: &CollectionDescription,
        _header: &SampleHistoryHeader,
        _row: &ResourceMeasurement,
    ) -> bool {
        false
    }

    pub(crate) fn is_valid_focused_blocking_scope(
        &self,
        _snapshot: &ActivitySnapshotDescription,
        _result: &ActivityBlockingFocusResult,
    ) -> bool {
        false
    }

    pub(crate) fn is_valid_activity_source_read_header(
        &self,
        _snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool {
        false
    }

    pub(crate) fn is_valid_activity_source_read_source(
        &self,
        _source: &CollectionDescription,
        _snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool {
        false
    }

    pub(crate) fn accepts_activity_row(&self, _row: &ActivityObservation) -> bool {
        false
    }

    pub(crate) fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection {
        match self {
            Self::ClickHouseInvestigationScope { .. } => TelemetryCollection::Snapshot(SnapshotDataset::Operational),
            _ => TelemetryCollection::Snapshot(snapshot.dataset),
        }
    }

    pub(crate) fn activity_blocking_result(&self) -> Option<&crate::telemetry::ActivityBlockingFocusResult> {
        None
    }

    pub(crate) fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        None
    }

    pub(crate) fn scope_diagnostic_focus(&self) -> Option<DiagnosticFocus> {
        None
    }

    pub(crate) fn scope_focus_key(&self) -> crate::Result<Option<String>> {
        match self {
            Self::ClickHouseInvestigationScope { focus } => focus.key().map(Some),
            _ => Ok(None),
        }
    }

    pub(crate) fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool {
        match self {
            Self::ClickHouseInvestigationScope { focus } => {
                snapshot.is_valid() && snapshot.dataset == SnapshotDataset::Operational && focus.is_valid()
            }
            _ => false,
        }
    }

    pub(crate) fn scope_database_writable(&self) -> Option<bool> {
        None
    }

    pub(crate) fn investigation_database_writable(&self, _is_shared_target: bool) -> Option<Option<bool>> {
        None
    }

    pub(crate) fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool {
        match self {
            Self::ClickHouseInvestigationScope { .. } => {
                snapshot.dataset == SnapshotDataset::Operational
                    && !mssql_pool_operational_candidate(source)
                    && source.is_partition_qualified()
            }
            _ => false,
        }
    }

    pub(crate) fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        request: &CollectionRequest,
    ) -> bool {
        match (self, &request.selection) {
            (
                Self::ClickHouseInvestigationScope { focus },
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Operational,
                    source: None,
                    focus: None,
                    target: Some(target),
                    partition: None,
                },
            ) => matches!(
                target.as_ref(),
                EngineFact::Clickhouse(Self::ClickHouseInvestigationScope { focus: requested })
                    if focus == requested
                        && source.target == CollectionTarget::Database(requested.target.clone())
                        && source.observation.covers_request()
                        && snapshot.records <= request.budget.max_snapshot_rows
            ),
            _ => false,
        }
    }

    pub(crate) fn selection_recipe_kind(&self, dataset: SnapshotDataset) -> Option<FocusedRecipeKind> {
        match (dataset, self) {
            (SnapshotDataset::Operational, Self::ClickHouseInvestigationScope { .. }) => {
                Some(FocusedRecipeKind::RecordedExecution)
            }
            _ => None,
        }
    }

    pub(crate) fn is_valid_snapshot_selection(&self, subject: &CollectionSubject, dataset: SnapshotDataset) -> bool {
        match (subject, dataset, self) {
            (
                CollectionSubject::Database,
                SnapshotDataset::Operational,
                Self::ClickHouseInvestigationScope { focus },
            ) => focus.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn selection_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        None
    }

    pub(crate) fn selection_requires_authenticated_parent(&self) -> bool {
        false
    }

    pub(crate) fn selection_diagnostic_focus(&self, _dataset: SnapshotDataset) -> Option<DiagnosticFocus> {
        None
    }

    pub(crate) fn is_recorded_execution_selection(&self, dataset: SnapshotDataset) -> bool {
        dataset == SnapshotDataset::Operational && matches!(self, Self::ClickHouseInvestigationScope { .. })
    }

    pub(crate) fn matches_recorded_execution_scope(&self, dataset: SnapshotDataset, scope: &DiagnosticScope) -> bool {
        match (dataset, self) {
            (SnapshotDataset::Operational, Self::ClickHouseInvestigationScope { focus }) => {
                focus.is_valid()
                    && scope.target.database() == Some(&focus.target)
                    && scope.recorded_execution_selector()
                        == Some(RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution))
            }
            _ => false,
        }
    }

    pub(crate) fn accepts_scoped_operational_row(
        &self,
        _source: &CollectionDescription,
        _snapshot: &StateSnapshotDescription,
        _row: &Observation,
    ) -> crate::Result<Option<bool>> {
        Ok(None)
    }

    pub(crate) fn fits_focused_request_memory_source(
        &self,
        _source: &CollectionDescription,
        _result: &ActivityRequestMemoryFocusResult,
    ) -> bool {
        false
    }

    pub(crate) fn fits_restricted_source_read(
        &self,
        _source: &CollectionDescription,
        _dataset: SnapshotDataset,
        _execution: &NativeReadContext,
    ) -> bool {
        false
    }

    pub(crate) fn is_change_capture_sample(&self) -> bool {
        false
    }

    pub(crate) fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::Observation(point) => point.fits_source(source),
            Self::CurrentRequestWork(_) | Self::ClickHouseInvestigationScope { .. } => false,
        }
    }

    pub(crate) fn fits_readable_secondary_recovery_request(
        &self,
        _request: &ActivityRequestFocus,
        _source: &CollectionDescription,
    ) -> bool {
        false
    }

    pub(crate) fn matches_readable_secondary_recovery_answer(&self, _answer: &ReadableSecondaryRecoveryAnswer) -> bool {
        false
    }

    pub(crate) fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition {
        crate::redact::clickhouse::withdraw_for_sharing(self)
    }

    pub(crate) fn redact_for_sharing(
        &mut self,
        _obs_source: &mut crate::SourceId,
        _sources: &mut [crate::SourceOutcome],
    ) -> crate::redact::FactShareDisposition {
        crate::redact::FactShareDisposition::Keep
    }

    pub(crate) fn is_withheld_replication_fact(&self) -> bool {
        false
    }

    pub(crate) fn redact_replication_for_sharing(&mut self) -> crate::Result<()> {
        Err(CollectionStop::InvalidPage.error())
    }

    pub(super) fn current_request_statement(&self) -> Option<&crate::telemetry::DefinitionPayload> {
        if let Self::CurrentRequestWork(point) = self { Some(&point.statement) } else { None }
    }

    pub(crate) fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::CurrentRequestWork(point) => point.fits_source_scope(source),
            _ => false,
        }
    }

    pub(crate) fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool {
        match self {
            Self::CurrentRequestWork(point) => {
                profile == CurrentRequestWorkProfile::ClickHouseProcess && point.matches_result(context, result)
            }
            _ => false,
        }
    }

    pub(crate) fn is_maintenance_progress_sample(&self) -> bool {
        false
    }

    pub(crate) fn fits_maintenance_progress_source(&self, _source: &CollectionDescription) -> bool {
        false
    }

    pub(crate) fn matches_maintenance_progress_snapshot(
        &self,
        _context: &NativeReadContext,
        _result: &FocusedRequestResult,
    ) -> bool {
        false
    }

    pub(crate) fn redact_maintenance_statement(&mut self, _redact_fn: fn(&mut NativeIdentity)) {}

    pub(crate) fn tuning_key(&self) -> String {
        String::new()
    }

    pub(crate) fn tuning_attribution_is_complete(&self) -> bool {
        false
    }

    pub(crate) fn is_valid_tuning_fact(&self) -> bool {
        false
    }

    pub fn investigation_selection(focus: impl Into<Box<ClickHouseInvestigation>>) -> CollectionSelection {
        investigation_selection(focus)
    }

    pub(crate) fn redact_tuning(&mut self, _grammar: &crate::dialect::GrammarProfile) {}
}

pub(super) fn native_failures_from_observations(
    _source: String,
    _observed_from: String,
    _observed_until: String,
    _resource: Option<SharedResourceIdentity>,
    _observations: &[Observation],
) -> crate::Result<ClickhouseFact> {
    Err(CollectionStop::InvalidPage.error())
}

/// Bind a declared native sample to the existing store discriminator and original row key.
pub fn capture_observation(source: &str, point: ClickHouseObservation) -> crate::Result<Observation> {
    if !point.is_valid() || point.source_name() != source {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(Observation::engine_sample(
        source,
        identity_key(&point.identity())?,
        ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(Box::new(point)))),
    ))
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

pub fn declared_partition(partition: &SourcePartition) -> culprit_protocol::SourcePartition {
    crate::telemetry::protocol_partition(partition)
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
pub fn split_workload(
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
