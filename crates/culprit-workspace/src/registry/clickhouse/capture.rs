//! Attach the admitted recipe and capture custody to the driver's native results.

use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{FocusedRequestBinding, FocusedRequestMembership, SharedResourceKind},
    time::SourceContinuity,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityPopulation, ActivitySnapshotDescription, CollectionSubject, NativeReadContext,
    SourceShutdown,
    activity::{ActivityCounters, RequestResourceCounters},
};

use std::sync::Arc;

use super::ClickHouseBinding;
use super::recipes::telemetry_recipes;
use culprit_clickhouse_provider::{
    ActivityFocus, ActivityFrame, ActivitySamples, CURRENT_REQUEST_WORK, Capture, CaptureReader, CaptureSelection,
    CapturedFact, ClickHouseInvestigation, CurrentRequestBinding, CurrentRequestWork, FocusedSample,
    OperationalCapture,
};
use culprit_core::{
    Observation, TelemetryProvider,
    facts::{ClickhouseFact, EngineFact, clickhouse::check_operational_capture},
    read_adapter::{FrozenObservation, FrozenSource, ObservationReader},
    telemetry::*,
};
use culprit_model::{Error, ErrorCode, MeasurementScope, ResolvedEngine, Result, Roster, message};
use culprit_read::ReadApproval;

const SOURCE: &str = CURRENT_REQUEST_WORK.source();

#[async_trait::async_trait]
impl TelemetryProvider for ClickHouseBinding {
    fn telemetry_source(
        &self,
        input: culprit_core::TelemetryRequest<'_>,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        use culprit_core::TelemetryRequest;
        match input {
            TelemetryRequest::Ordinary(request) => self.capture(request, None),
            TelemetryRequest::Profiled { profile, .. } if profile.qualification().is_some() => {
                Err(culprit_model::error::Error::new(
                    culprit_model::error::ErrorCode::Unsupported,
                    culprit_model::t!("collection.unsupported"),
                ))
            }
            TelemetryRequest::Profiled { request, profile } => {
                if !profile.matches_request(request)
                    || !telemetry_recipes()
                        .iter()
                        .any(|recipe| recipe.accepts(request) && profile.matches_recipe(recipe))
                {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let profile = profile.clone();
                let approval: ReadApproval = Arc::new(move || profile.approval_is_active());
                self.capture(request, Some(approval))
            }
        }
    }

    async fn telemetry_resources(&self, request: &ResourceDiscoveryRequest) -> Result<Vec<CollectionResource>> {
        request.budget.validate()?;
        if request.kind != SharedResourceKind::Node {
            return Err(Error::new(ErrorCode::Unsupported, message!("collection.unsupported")));
        }
        let (identity, observed_at) = self.0.discover_node(&request.budget).await?;
        let resources = vec![CollectionResource {
            identity,
            observed_at,
            collections: vec![TelemetryCollection::Snapshot(SnapshotDataset::Operational)],
        }];
        request.validate_result(&resources)?;
        Ok(resources)
    }
}

impl ClickHouseBinding {
    fn capture(&self, request: &CollectionRequest, approval: Option<ReadApproval>) -> Result<Box<dyn TelemetrySource>> {
        request.validate()?;
        if !telemetry_recipes().iter().any(|recipe| recipe.accepts(request)) {
            return Err(Error::new(ErrorCode::Unsupported, message!("collection.unsupported")));
        }
        let native = self.0.capture_reader(selection(request), &request.budget, approval)?;
        Ok(Box::new(FrozenSource::new(Reader { native, owner: self.0.engine() }, request)?))
    }
}

fn selection(request: &CollectionRequest) -> CaptureSelection {
    if let CollectionSubject::Shared { resource } = &request.subject {
        return CaptureSelection::Node(resource.clone());
    }
    if matches!(&request.selection, CollectionSelection::Activity { focus: None }) {
        return CaptureSelection::Activity(None);
    }
    if let Some(focus) = activity_focus(&request.selection) {
        return CaptureSelection::Activity(Some(Box::new(ActivityFocus {
            target: focus.target.clone(),
            partition: focus.partition.clone(),
            actor: focus.original.key.clone(),
            scope: focus.original.scope,
            statement_identity: focus.statement_identity.clone(),
            epoch: focus.epoch.clone(),
        })));
    }
    CaptureSelection::Operational(investigation_focus(&request.selection).cloned().map(Box::new))
}

fn activity_focus(selection: &CollectionSelection) -> Option<&ActivityRequestFocus> {
    match selection {
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::CurrentRequestWork,
            source: None,
            focus: Some(SnapshotSelectionFocus::Request(focus)),
            target: None,
            partition: None,
        } => Some(focus),
        _ => None,
    }
}

fn investigation_focus(selection: &CollectionSelection) -> Option<&ClickHouseInvestigation> {
    match selection {
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::Operational,
            source: None,
            focus: None,
            target: Some(target),
            partition: None,
        } => match target.as_ref() {
            EngineFact::Clickhouse(ClickhouseFact::ClickHouseInvestigationScope { focus }) => Some(focus.as_ref()),
            _ => None,
        },
        _ => None,
    }
}

struct Reader {
    native: CaptureReader,
    owner: ResolvedEngine,
}

#[async_trait::async_trait]
impl ObservationReader for Reader {
    async fn observe(&mut self, request: &CollectionRequest) -> Result<FrozenObservation> {
        match self.native.observe().await? {
            Capture::Operational(captured) => {
                operational(captured, investigation_focus(&request.selection), self.owner)
            }
            Capture::Activity(captured) => match activity_focus(&request.selection) {
                Some(focus) => focused(captured, focus),
                None => Ok(activity(captured.activity())),
            },
        }
    }

    async fn verify(&mut self, description: &CollectionDescription) -> Result<bool> {
        self.native.verify(&description.partition).await
    }

    fn query_count(&self) -> u32 {
        self.native.query_count()
    }

    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        None
    }

    async fn close(&mut self) -> SourceShutdown {
        self.native.close().await
    }
}

fn operational(
    captured: OperationalCapture,
    focus: Option<&ClickHouseInvestigation>,
    owner: ResolvedEngine,
) -> Result<FrozenObservation> {
    let records = captured.records.into_iter().map(bind_sample).collect::<Vec<_>>();
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        observed_from: captured.observed_from,
        observed_until: captured.observed_until,
        records: records.len() as u32,
        sources: captured.sources,
    };
    let observation = match focus {
        Some(focus) => SourceObservation::engine_snapshot(
            snapshot,
            ClickhouseFact::ClickHouseInvestigationScope { focus: Box::new(focus.clone()) },
        ),
        None => SourceObservation::plain_snapshot(snapshot),
    };
    let description = CollectionDescription {
        partition: captured.partition,
        target: captured.target,
        source: captured.source.into(),
        continuity: SourceContinuity::Unverified,
        observation,
    };
    let roster = Roster::new([owner.spec()], &[&owner.id()]).expect("the admitted source has one profile");
    check_operational_capture(&description, &records, &roster)?;
    Ok(FrozenObservation { description, records })
}

fn bind_sample(sample: CapturedFact) -> TelemetryRecord {
    let (source, key, fact) = sample.into_parts();
    TelemetryRecord::Operational(Observation::engine_sample(source, key, fact.into()))
}

fn activity(captured: ActivitySamples) -> FrozenObservation {
    let records: Vec<_> = captured.points.into_iter().map(activity_row).map(TelemetryRecord::from).collect();
    let n = records.len() as u32;
    // The reader's native visibility can omit other users. A missing row cannot prove recovery.
    let mut coverage = StateSourceCoverage::observed(SOURCE.into(), n, false);
    if captured.capped {
        coverage.stopped = Some(CollectionStop::RowLimit);
    }
    let snapshot = ActivitySnapshotDescription {
        epoch: captured.epoch,
        database_writable: None,
        observed_from: captured.context.observed_from.clone(),
        observed_until: captured.context.observed_until.clone(),
        at: captured.context.observed_until.clone(),
        scope: MeasurementScope::Node,
        population: ActivityPopulation::InitialQueriesInCurrentDatabase,
        native_rows: captured.native_rows,
        observations: n,
        coverage,
    };
    freeze(captured.context, SourceObservation::plain_activity(snapshot), records)
}

fn focused(frame: ActivityFrame, focus: &ActivityRequestFocus) -> Result<FrozenObservation> {
    if !focused_request_original_scope_matches(focus, frame.context()) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let FocusedSample { context, binding, sample } = frame.focused(&focus.original.key, &focus.statement_identity)?;
    let records: Vec<_> = sample.into_iter().map(bind_sample).collect();
    let count = records.len() as u32;
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::CurrentRequestWork,
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        records: count,
        sources: vec![StateSourceCoverage::observed(SOURCE.into(), count, true)],
    };
    let result = FocusedRequestResult {
        focus: Some(Box::new(focus.clone())),
        database_writable: None,
        binding: match binding {
            CurrentRequestBinding::Matched => FocusedRequestBinding::Matched,
            CurrentRequestBinding::ParticipantChanged => FocusedRequestBinding::ParticipantChanged,
            CurrentRequestBinding::ParticipantMissing => FocusedRequestBinding::ParticipantMissing,
        },
        membership: if count == 0 { FocusedRequestMembership::NotObserved } else { FocusedRequestMembership::Observed },
    };
    let observation = SourceObservation::current_request_work(
        CurrentRequestWorkProfile::ClickHouseProcess,
        snapshot,
        Box::new(result),
    );
    Ok(freeze(context, observation, records))
}

fn freeze(
    context: NativeReadContext,
    observation: SourceObservation,
    records: Vec<TelemetryRecord>,
) -> FrozenObservation {
    FrozenObservation {
        description: CollectionDescription {
            target: context.target,
            partition: context.partition,
            source: SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation,
        },
        records,
    }
}

fn activity_row(row: CurrentRequestWork) -> ActivityObservation {
    let work = row.work;
    ActivityObservation {
        key: row.actor,
        statement_identity: Some(row.statement_identity),
        session_context: None,
        scope: row.scope.into(),
        state: "running".into(),
        database: Some(row.database),
        blocking_status: ActivityBlockingStatus::Unknown,
        waiting_on_lock: None,
        idle: false,
        command: None,
        last_request_age_ms: None,
        open_transactions: None,
        transaction_age_ms: None,
        elapsed_ms: Some((work.elapsed_us.get() / 1000).to_string()),
        session_counters: ActivityCounters::default(),
        request_counters: Some(ActivityCounters {
            resources: Some(Box::new(RequestResourceCounters {
                elapsed_us: work.elapsed_us.into(),
                read_rows: work.read_rows.into(),
                read_bytes: work.read_bytes.into(),
                written_rows: work.written_rows.into(),
                written_bytes: work.written_bytes.into(),
                memory_bytes: work.memory_bytes.map(Into::into),
                cpu_us: work.cpu_us.map(Into::into),
            })),
            ..Default::default()
        }),
        wait: None,
        query_hash: None,
        client: None,
        statement: row.statement,
        statement_maintenance: None,
    }
}
