//! Bounded current facts. Each native source retains its own availability and visibility contract.
use super::MAX_BUFFERED_FAMILY_ROWS;
use super::{point, progress::Progress, subject};
use crate::{
    conn::Pool,
    read::{NativeRead, ReadError, ReadSession, invalid_data},
};
use culprit_core::{ErrorCode, Result, telemetry::*};
use culprit_mssql_knowledge::{operations::current::OperationalBatch, read_sources::STATE_RECORD_ENVELOPE_BYTES};
use std::sync::Arc;
#[cfg(test)]
mod database_counters;
mod local_operational;
pub(crate) mod pool_operational;
pub use pool_operational::bounded_budget as pool_operational_budget;
#[cfg(test)]
mod pool_current;
#[cfg(test)]
mod process_cpu;
#[cfg(test)]
mod settings;
#[cfg(test)]
mod suspect_pages;
#[cfg(test)]
mod wait_counters;

fn plain_dataset(selection: &CollectionSelection) -> Result<SnapshotDataset> {
    match selection {
        CollectionSelection::Snapshot { dataset, source: None, focus: None, target: None, partition: None } => {
            Ok(*dataset)
        }
        _ => Err(invalid_data()),
    }
}

fn database_authority(dataset: SnapshotDataset, subject: &CollectionSubject) -> Result<subject::DatabaseAuthority> {
    use subject::DatabaseAuthority;
    subject::is_shared(subject)?;
    if dataset != SnapshotDataset::Operational {
        return Err(invalid_data());
    }
    if matches!(subject, CollectionSubject::Database) {
        return Ok(DatabaseAuthority::LocalFiles);
    }
    Ok(DatabaseAuthority::AzureOnly)
}

fn native_budget(request: &CollectionRequest) -> CollectionBudget {
    if pool_operational::selected(request) { pool_operational_budget(&request.budget) } else { request.budget.clone() }
}
pub fn operational_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(36),
        max_snapshot_rows: requested.max_snapshot_rows.min(512),
        page_rows: requested.page_rows.min(128),
        page_bytes: requested.page_bytes.min(256 * 1024),
        total_bytes: requested.total_bytes.min(4 * 1024 * 1024),
        max_pages: requested.max_pages.min(64),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}
pub(super) use super::native_clock::clock;

pub(super) struct StateSource<R = ReadSession> {
    request: CollectionRequest,
    host: String,
    port: u16,
    io: R,
    description: Option<CollectionDescription>,
    identity: Option<subject::Identity>,
    database_authority: subject::DatabaseAuthority,
    rows: Vec<TelemetryRecord>,
    offset: usize,
    progress: Progress,
    profile: Option<culprit_core::read_adapter::SourceProfileGuard>,
    profile_observed_from: Option<String>,
    builtin_policy: Option<BuiltinRecipeSafety>,
}
impl StateSource {
    pub(super) fn new(pool: Arc<Pool>, request: &CollectionRequest, host: String, port: u16) -> Result<Self> {
        Self::with_io(ReadSession::collection(pool, native_budget(request))?, request, host, port)
    }
    pub(super) fn for_profile(
        pool: Arc<Pool>,
        request: &CollectionRequest,
        host: String,
        port: u16,
        admission: &SourceProfileAdmission,
    ) -> Result<Self> {
        request.validate()?;
        let expected_budget = match &request.selection {
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Operational,
                source: None,
                focus: None,
                target: None,
                partition: None,
            } => operational_budget(&request.budget),
            _ => return Err(invalid_data()),
        };
        if expected_budget != request.budget {
            return Err(culprit_model::Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        let profile = culprit_core::read_adapter::SourceProfileGuard::new(request, admission)?;
        let builtin_policy = profile.builtin_policy().cloned();
        let io = ReadSession::collection(pool, request.budget.clone())?.with_profile(profile.native_guard());
        let mut source = Self::with_io(io, request, host, port)?;
        source.profile = Some(profile);
        source.builtin_policy = builtin_policy;
        Ok(source)
    }
}

pub(super) fn profile_source(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
    admission: &SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    Ok(Box::new(StateSource::for_profile(pool, request, host, port, admission)?))
}

fn verify_state_safety(identity: &subject::Identity, policy: &BuiltinRecipeSafety) -> Result<()> {
    match identity {
        subject::Identity::Database { .. }
        | subject::Identity::Pool(_)
        | subject::Identity::PoolCurrent(_)
        | subject::Identity::PoolNative(_) => {
            crate::builtin_safety::verify_activity(policy, crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE, 12)
        }
        subject::Identity::LocalDatabase(owner) => {
            crate::builtin_safety::verify_activity(policy, owner.activity.edition, owner.activity.major)
        }
        subject::Identity::Instance(owner) => {
            crate::builtin_safety::verify_activity(policy, owner.engine_edition(), owner.major)
        }
        _ => Err(CollectionStop::SourceChanged.error()),
    }
}
impl<R: NativeRead> StateSource<R> {
    fn with_io(io: R, request: &CollectionRequest, host: String, port: u16) -> Result<Self> {
        request.validate()?;
        let dataset = plain_dataset(&request.selection)?;
        let database_authority = database_authority(dataset, &request.subject)?;
        let mut request = request.clone();
        if pool_operational::selected(&request) {
            request.budget = native_budget(&request);
            request.budget.validate()?;
        }
        Ok(Self {
            request,
            host,
            port,
            io,
            description: None,
            identity: None,
            database_authority,
            rows: vec![],
            offset: 0,
            progress: Progress::New,
            profile: None,
            profile_observed_from: None,
            builtin_policy: None,
        })
    }
    async fn clock(&mut self) -> Result<(String, bool)> {
        self.check_local_transport()?;
        let result = clock(&mut self.io).await;

        if let Err(changed) = self.check_local_transport() {
            return Err(result.err().unwrap_or(changed));
        }
        result
    }
    async fn read_families(
        &mut self,
        families: &[point::Family],
        metadata_visible: bool,
    ) -> Result<Vec<StateSourceCoverage>> {
        let mut outcomes = Vec::new();
        for family in families {
            let source = family.source().name.to_string();
            if self.local_operational_profile() && !local_operational::allows(*family) {
                outcomes.push(StateSourceCoverage::unavailable(source, ErrorCode::Unsupported, None));
                continue;
            }
            match family.availability(metadata_visible) {
                Ok(point::Availability::NotApplicable) => {
                    outcomes.push(StateSourceCoverage::not_applicable(source));
                    continue;
                }
                Ok(point::Availability::MissingMetadata) => {
                    outcomes.push(StateSourceCoverage::unavailable(source, ErrorCode::PermissionDenied, None));
                    continue;
                }
                Err(error) => {
                    outcomes.push(source_failure(source, error)?);
                    continue;
                }
                Ok(point::Availability::Available) => {}
            }
            let remaining = self.admit().await?;
            let result =
                family.read(&mut self.io, remaining.min(MAX_BUFFERED_FAMILY_ROWS), self.identity.as_ref()).await;

            if let Err(changed) = self.check_local_transport() {
                return Err(result.err().unwrap_or(changed));
            }
            if self.local_operational_profile() {
                local_operational::validate(self.identity.as_ref().ok_or_else(invalid_data)?, *family, &result)?;
            }
            let outcome = record_family(*family, result, remaining, &mut self.rows)?;
            outcomes.push(outcome);
        }
        Ok(outcomes)
    }
    fn local_operational_profile(&self) -> bool {
        self.request.selection == CollectionSelection::plain_snapshot(SnapshotDataset::Operational)
            && matches!(self.identity, Some(subject::Identity::LocalDatabase(_)))
    }
    fn check_local_transport(&self) -> Result<()> {
        if let Some(profile) = &self.profile {
            profile.check_connection(self.io.connection_generation())?;
        }
        if matches!(self.request.collection(), TelemetryCollection::Snapshot(SnapshotDataset::Operational))
            && let Some(subject::Identity::LocalDatabase(owner)) = &self.identity
        {
            owner.check_transport(self.io.connection_generation())?;
        }
        Ok(())
    }
    async fn admit(&mut self) -> Result<usize> {
        let remaining = (self.request.budget.max_snapshot_rows as usize).saturating_sub(self.rows.len());
        if remaining == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        // Ordinary instance statistics are an explicitly selected bounded source family. They do not execute
        // application work or optional enrichment; Azure database reads retain their native pressure guard.
        self.check_local_transport()?;
        self.identity.as_ref().ok_or_else(invalid_data)?.admit(&mut self.io).await?;
        self.check_local_transport()?;
        Ok(remaining)
    }
}
/// One family-result policy for current native point sources. A protocol/admission fence stops the
/// original owner; other failures keep this family's unavailability without erasing independent facts.
pub(super) fn record_family(
    family: point::Family,
    result: Result<Option<OperationalBatch>>,
    remaining: usize,
    rows: &mut Vec<TelemetryRecord>,
) -> Result<StateSourceCoverage> {
    let source = family.source().name.to_owned();
    match result {
        Ok(None) => Ok(StateSourceCoverage::not_applicable(source)),
        Ok(Some(batch)) => {
            let complete_scope = batch.complete_scope;
            let error_code = batch.error_code;
            let values = match culprit_core::facts::mssql::bind_operational_batch(batch) {
                Ok(rows) => rows,
                Err(error) => return source_failure(source, error),
            };
            if values.len() > remaining {
                return Err(CollectionStop::RowLimit.error());
            }
            let count = values.len().try_into().map_err(|_| invalid_data())?;
            let mut outcome = StateSourceCoverage::observed(source, count, complete_scope);
            outcome.error_code = error_code;
            rows.extend(values.into_iter().map(TelemetryRecord::Operational));
            Ok(outcome)
        }
        Err(error) => source_failure(source, error),
    }
}
pub(super) use crate::read::source_failure;
#[async_trait::async_trait]
impl<R: NativeRead> TelemetrySource for StateSource<R> {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        if self.progress != Progress::New {
            return Err(invalid_data());
        }
        self.progress = Progress::Failed;
        if let Some(profile) = &self.profile {
            profile.ensure_active()?;
        }
        let dataset = plain_dataset(&self.request.selection)?;
        if pool_operational::selected(&self.request) {
            let CollectionSubject::Shared { resource } = &self.request.subject else {
                return Err(invalid_data());
            };
            let captured = pool_operational::read(&mut self.io, resource, &self.request.budget).await?;
            if let Err(mismatch) = captured.read.source.matches_request(&self.request) {
                return Err(invalid_data().with_diagnostic_from(&mismatch));
            }
            let identity = subject::Identity::PoolNative(Box::new(captured.owner));
            if let Some(policy) = self.builtin_policy.as_ref().or_else(|| self.profile.as_ref()?.builtin_policy()) {
                verify_state_safety(&identity, policy)?;
            }
            if let Some(profile) = &self.profile {
                let snapshot = captured.read.source.observation.snapshot().ok_or_else(invalid_data)?;
                let context = identity.read_context(&snapshot.observed_from, &snapshot.observed_until)?;
                profile.bind_native(&context, self.io.connection_generation())?;
                self.profile_observed_from = Some(context.observed_from);
            }
            self.rows = captured.read.observations.into_iter().map(TelemetryRecord::Operational).collect();
            self.identity = Some(identity);
            let source = captured.read.source;
            self.description = Some(source.clone());
            self.progress = Progress::Ready;
            return Ok(source);
        }
        let shared = subject::is_shared(&self.request.subject)?;
        let families = if shared { point::shared_families() } else { point::families() };
        let detail = if !shared && dataset == SnapshotDataset::Operational {
            culprit_mssql_knowledge::database_identity::GovernanceProjection::ConfiguredLogRates
        } else {
            culprit_mssql_knowledge::database_identity::GovernanceProjection::Identity
        };
        let read = subject::read_detail(
            &mut self.io,
            &self.request.subject,
            &self.host,
            self.port,
            detail,
            self.database_authority,
        )
        .await?;
        if let Some(policy) = self.builtin_policy.as_ref().or_else(|| self.profile.as_ref()?.builtin_policy()) {
            verify_state_safety(&read.identity, policy)?;
        }
        let target = read.identity.target();
        self.identity = Some(read.identity);
        let (mut observed_from, metadata_visible, properties) =
            if !shared && dataset == SnapshotDataset::Operational && !self.local_operational_profile() {
                let read = crate::database_properties::read(&mut self.io).await?;
                if target.database().is_none_or(|database| database.database != read.database) {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let source = match read.properties {
                    Ok(point) => {
                        if self.rows.len() >= self.request.budget.max_snapshot_rows as usize {
                            return Err(CollectionStop::RowLimit.error());
                        }
                        self.rows.push(TelemetryRecord::Operational(
                            culprit_core::facts::mssql::bind_database_property(point)?,
                        ));
                        StateSourceCoverage::collected(DATABASE_PROPERTIES_SOURCE.into(), 1)
                    }
                    Err(error) => source_failure(DATABASE_PROPERTIES_SOURCE.into(), error)?,
                };
                (canonical_time(&read.observed_at)?, read.metadata_visible, Some(source))
            } else {
                let (at, visible) = self.clock().await?;
                let properties = self.local_operational_profile().then(|| {
                    StateSourceCoverage::unavailable(DATABASE_PROPERTIES_SOURCE.into(), ErrorCode::Unsupported, None)
                });
                (at, visible, properties)
            };
        if let Some(profile) = &self.profile
            && self.profile_observed_from.is_none()
        {
            let identity = self.identity.as_ref().ok_or_else(invalid_data)?;
            let context = identity.read_context(&observed_from, &observed_from)?;
            profile.bind_native(&context, self.io.connection_generation())?;
            self.profile_observed_from = Some(context.observed_from);
        }
        let mut sources = self.read_families(&families, metadata_visible).await?;
        if detail == culprit_mssql_knowledge::database_identity::GovernanceProjection::ConfiguredLogRates {
            sources.push(match read.configured_log_rates {
                Ok(Some(point)) => {
                    if let Some(at) = &point.observed_at
                        && canonical_time(at)? < observed_from
                    {
                        observed_from = at.clone();
                    }
                    if self.rows.len() >= self.request.budget.max_snapshot_rows as usize {
                        return Err(CollectionStop::RowLimit.error());
                    }
                    self.rows.push(TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
                        CONFIGURED_LOG_RATES_SOURCE,
                        point.key()?,
                        culprit_core::facts::MssqlFact::ConfiguredLogRateLimits(Box::new(point)).into(),
                    )));
                    StateSourceCoverage::observed(CONFIGURED_LOG_RATES_SOURCE.into(), 1, false)
                }
                Ok(None) => {
                    StateSourceCoverage::unavailable(CONFIGURED_LOG_RATES_SOURCE.into(), ErrorCode::Unsupported, None)
                }
                Err(error) => source_failure(CONFIGURED_LOG_RATES_SOURCE.into(), error)?,
            });
        }
        self.check_local_transport()?;
        let (observed_until, final_metadata_visible) = self.clock().await?;
        self.check_local_transport()?;
        if !final_metadata_visible {
            for (source, family) in sources.iter_mut().zip(&families) {
                if family.requires_metadata()
                    && matches!(source.state, culprit_model::SourceState::Collected | culprit_model::SourceState::Empty)
                {
                    source.state = culprit_model::SourceState::Partial;
                    source.complete_scope = false;
                    source.error_code = Some(ErrorCode::PermissionDenied);
                }
            }
        }
        if let Some(source) = properties {
            sources.push(source);
        }
        if !self.identity.as_ref().ok_or_else(invalid_data)?.accepts_observation_bounds(&observed_from, &observed_until)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let description = CollectionDescription {
            partition: self.identity.as_ref().ok_or_else(invalid_data)?.partition()?,
            target,
            source: if shared { "shared-operational-state" } else { "operational-state" }.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset,
                observed_from,
                observed_until,
                records: self.rows.len() as u32,
                sources,
            }),
        };
        if let Err(mismatch) = description.matches_request(&self.request) {
            return Err(invalid_data().with_diagnostic_from(&mismatch));
        }
        self.description = Some(description.clone());
        self.progress = Progress::Ready;
        Ok(description)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.io.source_metrics().map(culprit_core::facts::mssql::bind_reader_work)
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        if !matches!(self.progress, Progress::Ready | Progress::Reading) {
            return Err(invalid_data());
        }
        self.progress = Progress::Failed;
        if let Some(profile) = &self.profile {
            profile.check_connection(self.io.connection_generation())?;
        }
        let snapshot = self
            .description
            .as_ref()
            .and_then(|description| description.observation.snapshot())
            .ok_or_else(invalid_data)?;
        let expected = if self.offset == 0 { None } else { Some(self.offset.to_string()) };
        if stream != snapshot.dataset.stream() || cursor != expected.as_deref() {
            return Err(invalid_data());
        }
        let mut records = vec![];
        let mut bytes = 0usize;
        while self.offset < self.rows.len() && records.len() < self.request.budget.page_rows as usize {
            let record = &self.rows[self.offset];
            let size = serde_json::to_vec(record).map_err(|_| invalid_data())?.len() + STATE_RECORD_ENVELOPE_BYTES;
            if bytes + size > self.request.budget.page_bytes as usize {
                if records.is_empty() {
                    return Ok(CollectionRead::Stopped(CollectionStop::ByteLimit));
                }
                break;
            }
            bytes += size;
            records.push(record.clone());
            self.offset += 1;
        }
        let complete = self.offset == self.rows.len();
        self.progress = if complete { Progress::Complete } else { Progress::Reading };
        Ok(CollectionRead::Page { records, next_cursor: (!complete).then(|| self.offset.to_string()) })
    }
    async fn finish(&mut self) -> Result<culprit_core::telemetry::SourceCompletion> {
        if self.progress != Progress::Complete {
            return Err(invalid_data());
        }
        self.progress = Progress::Failed;
        if let Some(profile) = &self.profile {
            profile.ensure_active()?;
        }
        self.check_local_transport()?;
        let owner = self.identity.as_ref().ok_or_else(invalid_data)?;
        let identity = owner.recheck(&mut self.io, &self.host, self.port).await?;
        let until = &self
            .description
            .as_ref()
            .and_then(|source| source.observation.snapshot())
            .ok_or_else(invalid_data)?
            .observed_until;
        let confirmed = owner.confirmed_by(&identity, until);
        if confirmed && let Some(profile) = &self.profile {
            let final_context = match (owner, &identity) {
                (subject::Identity::LocalDatabase(before), subject::Identity::LocalDatabase(after)) => {
                    before.completed(after)?
                }
                _ => {
                    let from = self.profile_observed_from.as_deref().ok_or_else(invalid_data)?;
                    identity.read_context(from, until)?
                }
            };
            profile.verify_final(&final_context, self.io.connection_generation())?;
        }
        self.progress = Progress::Finished;
        Ok(culprit_core::telemetry::SourceCompletion::verified_if(confirmed))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.progress = Progress::Closed;
        self.io.close().await
    }
}

#[cfg(test)]
mod memory_failure_tests;
#[cfg(test)]
mod native_tests;
#[cfg(test)]
mod shared_tests;
#[cfg(test)]
pub(super) mod tests;

#[cfg(test)]
mod numa_node_tests;
