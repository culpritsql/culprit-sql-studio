//! Explicit external sources reuse ordinary fleet admission, immutable capture files and delivery.

use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::CollectionStop,
    identity::{SharedResourceIdentity, SharedResourceKind},
    plan::digest,
    time::SourceContinuity,
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, FileFeedRange, SourcePartition, SourceWorkState,
    collector_fleet::MonitoringPolicy, connection_control::CollectorCaptureOutcome,
};
#[cfg(any(test, feature = "test-support"))]
pub mod fixture;
mod postgres;
mod segments;
#[cfg(all(test, feature = "postgres"))]
mod tests;
use super::{
    CollectorConfig, SavedSource, SourceHost, SourcePublication, SourceWorkers,
    config::{CollectionKey, collection_key},
};
use crate::collector::{
    fleet::{FleetCaptureOutcome, FleetSourceAdmission},
    outbox::Outbox,
};
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_core::telemetry::*;
use culprit_model::{EngineId, Error, error::Result, plan::NativeLogLimits};
use culprit_protocol::connection_control::AttemptPurpose;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, PathBuf};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileFeedConfig {
    pub target: String,
    pub stream: String,
    pub inventory: PathBuf,
    pub decoder: Decoder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "engine", content = "format", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Decoder {
    Postgres(postgres::Format),
}

struct DecodedPage {
    records: Vec<TelemetryRecord>,
    bytes: usize,
}

struct SourceSpec {
    engine: EngineId,
    kind: SharedResourceKind,
    enabled: bool,
    dataset: SnapshotDataset,
    row_source: &'static str,
}

impl Decoder {
    fn source(self) -> &'static SourceSpec {
        match self {
            Self::Postgres(_) => &postgres::SOURCE,
        }
    }
    fn decode(self, bytes: &[u8], eof: bool, limits: NativeLogLimits, epoch: &str) -> Result<DecodedPage> {
        match self {
            Self::Postgres(format) => postgres::decode(format, bytes, eof, limits, epoch),
        }
    }
}

impl FileFeedConfig {
    fn collection(&self) -> TelemetryCollection {
        TelemetryCollection::Snapshot(self.decoder.source().dataset)
    }

    fn id(&self, resource: &SharedResourceIdentity) -> Result<String> {
        Ok(digest(
            &serde_json::to_vec(&("file-stream-v1", resource, &self.stream, self.decoder)).map_err(|_| invalid())?,
        ))
    }

    fn target<'a>(&self, config: &'a CollectorConfig) -> Result<(&'a FleetTarget, &'a SharedResourceIdentity)> {
        let target = config.inventory.targets.iter().find(|t| t.id == self.target).ok_or_else(invalid)?;
        let CollectionSubject::Shared { resource } = &target.subject else {
            return Err(invalid());
        };
        if !self.decoder.source().enabled
            || !self.inventory.is_absolute()
            || self.inventory.file_name().is_none()
            || self.inventory.components().any(|part| matches!(part, Component::ParentDir))
            || !label(&self.stream)
            || !resource.is_valid()
            || resource.engine != self.decoder.source().engine
            || resource.kind != self.decoder.source().kind
            || target.schedules.iter().filter(|s| s.collection.collection() == self.collection()).count() != 1
        {
            return Err(invalid());
        }
        Ok((target, resource))
    }
}

pub(super) fn validate_assignments(config: &CollectorConfig) -> Result<()> {
    let mut routes = BTreeSet::new();
    let mut streams = BTreeSet::new();
    for feed in &config.file_feeds {
        let (target, resource) = feed.target(config)?;
        let route = collection_key(&target.connection, &target.subject, feed.collection())?;
        if !routes.insert(route) || !streams.insert(feed.id(resource)?) {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(super) fn file_only_route(config: &CollectorConfig, connection: &str) -> bool {
    if config.file_feeds.is_empty() || !matches!(config.monitoring, MonitoringPolicy::Explicit) {
        return false;
    }
    config
        .inventory
        .targets
        .iter()
        .filter(|target| target.connection == connection && target.shard == config.shard)
        .all(|target| {
            target.schedules.iter().all(|schedule| {
                config
                    .file_feeds
                    .iter()
                    .any(|feed| feed.target == target.id && feed.collection() == schedule.collection.collection())
            })
        })
}
/// The files say nothing about a connection to another engine.
fn of_engine(route: SavedSource, resource: &SharedResourceIdentity) -> Result<SavedSource> {
    if route.engine == resource.engine {
        return Ok(route);
    }
    let (expected, found) = (resource.engine.as_str(), route.engine.as_str());
    Err(Error::invalid(culprit_model::t!("collector.file_feed.other_engine", expected = expected, found = found)))
}
fn label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}
fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

#[derive(Default)]
pub(super) struct Assignments {
    file_only: BTreeSet<String>,
    feeds: BTreeMap<CollectionKey, BoundFeed>,
}

#[derive(Clone)]
pub struct BoundFeed {
    pub config: FileFeedConfig,
    resource: SharedResourceIdentity,
    pub route: SavedSource,
    pub id: String,
}

impl Assignments {
    /// A feed whose saved connection can't be read, or is another engine's, joins the `unusable` ones.
    pub fn resolve(
        config: &CollectorConfig,
        host: &impl SourceHost,
        unusable: &mut BTreeMap<String, Error>,
    ) -> Result<Self> {
        let mut assignments = Self::default();
        for feed in &config.file_feeds {
            let (target, resource) = feed.target(config)?;
            if target.shard != config.shard || unusable.contains_key(&target.connection) {
                continue;
            }
            let route = match host.saved_source(&target.connection).and_then(|route| of_engine(route, resource)) {
                Ok(route) => route,
                Err(error) => {
                    unusable.insert(target.connection.clone(), error);
                    continue;
                }
            };
            let id = feed.id(resource)?;
            if file_only_route(config, &target.connection) {
                assignments.file_only.insert(target.connection.clone());
            }
            let key = collection_key(&target.connection, &target.subject, feed.collection())?;
            assignments.feeds.insert(key, BoundFeed { config: feed.clone(), resource: resource.clone(), route, id });
        }
        Ok(assignments)
    }

    pub async fn restore(
        &self,
        outbox: &mut Outbox,
        recovery: &crate::collector::delivery::object_store::ObjectRecoveryStore,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        for feed in self.feeds.values() {
            if cancellation.is_cancelled() {
                return Ok(());
            }
            outbox.restore_file_feed(&feed.id, recovery).await?;
        }
        Ok(())
    }

    pub fn file_only(&self, connection: &str) -> bool {
        self.file_only.contains(connection)
    }

    pub(super) async fn capture(
        &self,
        host: &impl SourceHost,
        connection: &str,
        request: &CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: &FleetSourceAdmission<'_>,
    ) -> Option<FleetCaptureOutcome<BuiltinCaptureFiles>> {
        if self.feeds.is_empty() || admission.investigation.is_some() || admission.profile.is_some() {
            return None;
        }
        let key = collection_key(connection, &request.subject, request.collection()).ok()?;
        let feed = self.feeds.get(&key)?;
        if request.selection != CollectionSelection::plain_snapshot(feed.config.decoder.source().dataset) {
            return None;
        }
        let mut source_work = SourceWorkState::NotStarted;
        let result = async {
            let authority = host.publication(connection, &feed.route)?;
            let workers = host.workers();
            feed.capture(workers, connection, request, outbox, cancellation, admission, &mut source_work, authority)
                .await
        }
        .await;
        let (result, diagnostic) = match result {
            Ok(capture) => (Ok(capture.manifest), capture.diagnostic),
            Err(error) => (Err(error), None),
        };
        Some(FleetCaptureOutcome { result, diagnostic, source_work, attempt: None })
    }
}

impl BoundFeed {
    #[allow(clippy::too_many_arguments)] // The feed shares source admission and settlement with the fleet.
    async fn capture(
        &self,
        workers: &impl SourceWorkers,
        connection: &str,
        request: &CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: &FleetSourceAdmission<'_>,
        source_work: &mut SourceWorkState,
        authority: impl SourcePublication,
    ) -> Result<crate::collector::capture::CaptureResult> {
        if cancellation.is_cancelled() {
            return Err(CollectionStop::Cancelled.error());
        }
        if admission.route_revision.as_deref() != Some(&self.route.revision) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let previous = outbox.file_feed_position(&self.id).await?;
        let route = crate::collector::outbox::CaptureRoute { id: &self.route.id, generation: &self.route.generation };
        let started = std::time::Instant::now();
        let (revision, engine) = (&self.route.revision, self.route.engine.clone());
        let lease = outbox
            .reserve_saved_connection(connection, request, route, revision, engine, AttemptPurpose::FileFeed)
            .await?;
        let limits = limits(&request.budget);
        let window = match admission.start.admit(&request.budget).await {
            Ok(window) => window,
            Err(error) => {
                lease.withdraw().await?;
                return Err(error);
            }
        };
        let feed = self.clone();
        let stop = cancellation.clone();
        // Joining this worker closes every source handle before the outbox starts writing.
        *source_work = SourceWorkState::Active;
        let result = workers
            .run(move || {
                window.check_start()?;
                if stop.is_cancelled() {
                    return Err(CollectionStop::Cancelled.error());
                }
                authority.recheck()?;
                let page = segments::read(&feed, previous, limits)?;
                if tokio::time::Instant::now() >= window.finish_before() {
                    return Err(CollectionStop::TimedOut.error());
                }
                if stop.is_cancelled() {
                    return Err(CollectionStop::Cancelled.error());
                }
                Ok((page, authority))
            })
            .await;
        *source_work = SourceWorkState::Quiescent;
        match result {
            Ok(((source, records), authority)) if !cancellation.is_cancelled() => {
                lease.finish_file_page(source, records, authority).await
            }
            other => {
                let error = other.err().unwrap_or_else(|| CollectionStop::Cancelled.error());
                if CollectionStop::from_error(&error) == CollectionStop::AdmissionExpired {
                    *source_work = SourceWorkState::NotStarted;
                    lease.withdraw().await?;
                    return Err(error);
                }
                let outcome = CollectorCaptureOutcome::Failed { code: error.code };
                lease.finish_observed(outcome, started.elapsed().as_secs_f64() * 1000.0).await?;
                Err(error)
            }
        }
    }

    fn description(
        &self,
        range: FileFeedRange,
        epoch: &str,
        started: chrono::DateTime<chrono::Utc>,
        count: usize,
    ) -> Result<CollectionDescription> {
        let count = u32::try_from(count).map_err(|_| invalid())?;
        let spec = self.config.decoder.source();
        Ok(CollectionDescription {
            source: range.source_id(),
            target: CollectionTarget::Shared(self.resource.clone()),
            partition: SourcePartition::InstanceLocal {
                member: Some(self.resource.clone()),
                epoch: Some(epoch.into()),
            },
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::Snapshot {
                snapshot: StateSnapshotDescription {
                    dataset: spec.dataset,
                    records: count,
                    observed_from: started.to_rfc3339(),
                    observed_until: culprit_collector::clock::now().to_rfc3339(),
                    sources: vec![StateSourceCoverage::collected(spec.row_source.into(), count)],
                },
                header: Some(SnapshotCaptureHeader::FileFeed(Box::new(range))),
                scope: None,
            },
        })
    }
}

fn limits(budget: &CollectionBudget) -> NativeLogLimits {
    let defaults = NativeLogLimits::default();
    let input_bytes = defaults.input_bytes.min(budget.total_bytes as usize);
    let record_bytes = defaults.record_bytes.min(input_bytes);
    NativeLogLimits {
        input_bytes,
        record_bytes,
        field_bytes: defaults.field_bytes.min(record_bytes),
        records: defaults.records.min(budget.max_snapshot_rows.min(budget.page_rows) as usize),
    }
}
