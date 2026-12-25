//! Attach the admitted recipe and capture custody to the driver's native results.

use culprit_model::{error_detail::CollectionStop, identity::SharedResourceKind, time::SourceContinuity};
use culprit_protocol::{CollectionSubject, ResourceDiscoveryRequest, SourceShutdown};
use std::sync::Arc;

use super::ClickHouseBinding;
use super::recipes::telemetry_recipes;
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_clickhouse_provider::{
    ActivityFocus, Capture, CaptureReader, CaptureSelection, CapturedFact, ClickHouseInvestigation, OperationalCapture,
};
use culprit_core::{
    Observation,
    facts::clickhouse::{bind_activity, check_operational_capture, investigation_focus, operational_observation},
    read_adapter::FrozenObservation,
    telemetry::*,
};
use culprit_model::{Engine, Error, ErrorCode, Result, Roster, message};
use culprit_read::{FrozenSource, ObservationReader, ReadApproval};

#[async_trait::async_trait]
impl TelemetryProvider for ClickHouseBinding {
    fn telemetry_rights(&self, recipe: &str) -> &'static [culprit_model::error::DeclaredRight] {
        culprit_clickhouse_provider::rights_of(recipe)
    }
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
    if matches!(&request.selection, CollectionSelection::Activity { focus: None }) {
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
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        observed_from: captured.observed_from,
        observed_until: captured.observed_until,
        records: records.len() as u32,
        sources: captured.sources,
    };
    let observation = operational_observation(snapshot, focus);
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
