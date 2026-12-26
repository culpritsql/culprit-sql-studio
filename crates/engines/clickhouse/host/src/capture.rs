//! Attach the admitted recipe and capture custody to the driver's native results.

use culprit_model::{error_detail::CollectionStop, identity::SharedResourceKind};
use culprit_protocol::{CollectionSubject, ResourceDiscoveryRequest, SourceShutdown};
use std::sync::Arc;

use super::ClickHouseBinding;
use super::recipes::telemetry_recipes;
use culprit_clickhouse_knowledge::evidence::{CURRENT_REQUEST_WORK, ClickhouseFact};
use culprit_clickhouse_provider::{
    ActivityFocus, Capture, CaptureReader, CaptureSelection, CapturedFact, ClickHouseInvestigation, OperationalCapture,
};
use culprit_core::{
    Observation,
    adapter_capture::{activity_frame, current_work_frame, current_work_snapshot},
    facts::{EngineFact, clickhouse::check_operational_capture},
    read_adapter::FrozenObservation,
    telemetry::*,
};
use culprit_model::{Engine, Error, ErrorCode, Result, Roster, message};
use culprit_provider_contract::{TelemetryProvider, TelemetryRequest};
use culprit_read::{FrozenSource, ObservationReader, ReadApproval};

#[async_trait::async_trait]
impl TelemetryProvider for ClickHouseBinding {
    fn journal_sessions(&self, journal: Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
        self.0.journal_sessions(journal);
    }
    async fn check_lost_read(
        &self,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        self.0.lost_read(sessions).await
    }
    fn telemetry_source(&self, input: TelemetryRequest<'_>) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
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
    fn capture(&self, request: &CollectionRequest, approval: Option<ReadApproval>) -> Result<Box<TelemetrySource>> {
        request.validate()?;
        if !telemetry_recipes().iter().any(|recipe| recipe.accepts(request)) {
            return Err(Error::new(ErrorCode::Unsupported, message!("collection.unsupported")));
        }
        let native = self.0.capture_reader(selection(request), &request.budget, approval)?;
        Ok(Box::new(FrozenSource::new(Reader { native, owner: self.0.engine() }, request)?))
    }
}

pub(super) fn selection(request: &CollectionRequest) -> CaptureSelection {
    if let CollectionSubject::Shared { resource } = &request.subject {
        return CaptureSelection::Node(resource.clone());
    }
    if matches!(&request.selection, CollectionSelection::Activity { focus: None, .. }) {
        return CaptureSelection::Activity(None);
    }
    if let Some(focus) = request.selection.database_request_focus(SnapshotDataset::CurrentRequestWork) {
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

struct Reader {
    native: CaptureReader,
    owner: Engine,
}

#[async_trait::async_trait]
impl ObservationReader<BuiltinCaptureFiles> for Reader {
    async fn observe(&mut self, request: &CollectionRequest) -> Result<FrozenObservation> {
        match self.native.observe().await? {
            Capture::Operational(captured) => {
                operational(captured, investigation_focus(&request.selection), self.owner)
            }
            Capture::Activity(captured) => {
                bind_activity(captured, request.selection.database_request_focus(SnapshotDataset::CurrentRequestWork))
            }
        }
    }

    async fn verify(&mut self, _: &CollectionDescription) -> Result<bool> {
        self.native.verify().await
    }

    fn query_count(&self) -> u32 {
        self.native.query_count()
    }

    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        None
    }

    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        // Its driver measures no statements, so there is nothing to name.
        None
    }

    async fn close(&mut self) -> SourceShutdown {
        self.native.close().await
    }
}

fn operational(
    captured: OperationalCapture,
    focus: Option<&ClickHouseInvestigation>,
    owner: Engine,
) -> Result<FrozenObservation> {
    let records = captured.records.into_iter().map(bind_sample).collect::<Vec<_>>();
    let snapshot = StateSnapshotDescription::of_rows(
        SnapshotDataset::Operational,
        [captured.observed_from, captured.observed_until],
        records.len(),
        captured.sources,
    )?;
    let observation = operational_observation(snapshot, focus);
    let description = CollectionDescription::of_read(captured.target, captured.partition, captured.source, observation);
    let roster = Roster::new([owner.spec()], &[&owner.id()]).expect("the admitted source has one profile");
    check_operational_capture(&description, &records, &roster)?;
    Ok(FrozenObservation { description, records })
}

fn bind_sample(sample: CapturedFact) -> TelemetryRecord {
    let (source, key, fact) = sample.into_parts();
    TelemetryRecord::Operational(Observation::engine_sample(source, key, fact.into()))
}

fn investigation_focus(selection: &CollectionSelection) -> Option<&ClickHouseInvestigation> {
    match selection {
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::Operational,
            input: Some(SnapshotInput::Target(target)),
        } => match target.as_ref() {
            EngineFact::Clickhouse(ClickhouseFact::ClickHouseInvestigationScope { focus }) => Some(focus.as_ref()),
            _ => None,
        },
        _ => None,
    }
}

fn bind_activity(
    frame: culprit_clickhouse_knowledge::reads::ActivityFrame,
    focus: Option<&ActivityRequestFocus>,
) -> Result<FrozenObservation> {
    let Some(focus) = focus else {
        return activity_frame(
            frame.activity(),
            CURRENT_REQUEST_WORK.owner(),
            CURRENT_REQUEST_WORK.source(),
            std::convert::identity,
        );
    };
    if !focus.matches_original_scope(frame.context()) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let statement = focus.request_origin().recorded_statement()?;
    let read = frame.focused(&focus.original.key, statement)?;
    let snapshot = current_work_snapshot(read, Some(Box::new(focus.clone())), |sample, source| {
        let (native, key, fact) = sample.into_parts();
        if native != source.as_str() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(Observation::engine_sample(source, key, fact.into()))
    })?;
    Ok(current_work_frame(snapshot))
}

fn operational_observation(
    snapshot: StateSnapshotDescription,
    focus: Option<&ClickHouseInvestigation>,
) -> SourceObservation {
    match focus {
        Some(focus) => {
            let scope = ClickhouseFact::ClickHouseInvestigationScope { focus: Box::new(focus.clone()) };
            SourceObservation::engine_snapshot(snapshot, scope)
        }
        None => SourceObservation::plain_snapshot(snapshot),
    }
}
