//! Bounded current facts. Each native source retains its own availability and visibility contract.
use super::{point, progress::Progress, subject};
use crate::{
    conn::Pool,
    read::{NativeRead, ReadError, ReadSession, integer, invalid_data, stops_remaining_reads, text},
};
use culprit_core::telemetry::MssqlDataset;
use culprit_core::{ErrorCode, Result, telemetry::*};
use std::sync::Arc;
const CLOCK: &str = r#"SELECT /* culprit */ CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DEFINITION') AS metadata_visibility"#;
const ENVELOPE_ALLOWANCE: usize = 4096;
const MAX_BUFFERED_FAMILY_ROWS: usize = 10_000;
const SNAPSHOT_CLOCK_QUERIES: u32 = 2;
#[cfg(test)]
mod database_counters;
mod local_operational;
mod local_point;
pub(crate) mod pool_operational;
pub(super) use pool_operational::bounded_budget as pool_operational_budget;
mod pool_current;
mod wait_counters;
pub(super) use pool_current::bounded_budget as pool_current_budget;
pub(super) use wait_counters::bounded_budget as wait_counter_budget;
mod numa_nodes;
mod process_cpu;
pub(super) use numa_nodes::bounded_budget as numa_nodes_budget;
pub(super) use process_cpu::bounded_budget as process_cpu_budget;
mod pool_settings;
mod settings;
pub(super) use pool_settings::bounded_budget as pool_settings_budget;
pub(super) mod suspect_pages;
mod tuning;
pub(super) use local_point::bounded_budget as local_point_budget;
pub(super) use settings::bounded_budget as settings_budget;
pub(super) use tuning::bounded_budget as tuning_budget;

fn native_budget(request: &CollectionRequest) -> CollectionBudget {
    if pool_operational::selected(request) {
        pool_operational_budget(&request.budget)
    } else if request.selection
        == CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::MissingIndexes))
    {
        super::streamed::catalog_budget(&request.budget)
    } else if wait_counters::instance_selected(request) {
        wait_counter_budget(&request.budget)
    } else if pool_current::selected(request) {
        pool_current_budget(&request.budget)
    } else if request.selection == CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::ProcessCpu))
    {
        process_cpu_budget(&request.budget)
    } else if request.selection == CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::NumaNodes))
    {
        numa_nodes_budget(&request.budget)
    } else if pool_settings::selected(request) {
        pool_settings_budget(&request.budget)
    } else if request.selection
        == CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::MemoryFailures))
    {
        memory_failure_budget(&request.budget)
    } else if request.selection == CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::Tuning)) {
        tuning_budget(&request.budget)
    } else if request.selection
        == CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::DatabasePerformanceCounters))
    {
        local_point_budget(&request.budget)
    } else if request.selection
        == CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::SuspectPages))
    {
        suspect_pages::bounded_budget(&request.budget)
    } else if request.selection == CollectionSelection::plain_snapshot(SnapshotDataset::Settings) {
        settings_budget(&request.budget)
    } else {
        request.budget.clone()
    }
}
pub(super) fn operational_budget(requested: &CollectionBudget) -> CollectionBudget {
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
pub(super) fn memory_failure_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(
        requested,
        crate::memory_failures::bounded_budget(requested, SNAPSHOT_CLOCK_QUERIES),
    )
}

pub(super) async fn clock<R: NativeRead>(reader: &mut R) -> Result<(String, bool)> {
    let rows = reader.query(CLOCK, vec![], 1).await.map_err(ReadError::into_error)?;
    let row = rows.first().ok_or_else(invalid_data)?;
    Ok((canonical_time(&text(row, "observed_at")?)?, integer(row, "metadata_visibility")? == 1))
}

pub(super) struct StateSource<R = ReadSession> {
    request: CollectionRequest,
    host: String,
    port: u16,
    io: R,
    description: Option<CollectionDescription>,
    identity: Option<subject::Identity>,
    database_authority: subject::DatabaseAuthority,
    point_generation: Option<u64>,
    rows: Vec<TelemetryRecord>,
    pool_settings_point: Option<MssqlPoolSettingsPoint>,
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
                dataset: SnapshotDataset::Settings,
                source: None,
                focus: None,
                target: None,
                partition: None,
            } => {
                request.subject.require_database()?;
                settings_budget(&request.budget)
            }
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Operational,
                source: None,
                focus: None,
                target: None,
                partition: None,
            } => operational_budget(&request.budget),
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Mssql(MssqlDataset::MemoryFailures),
                source: None,
                focus: None,
                target: None,
                partition: None,
            } => memory_failure_budget(&request.budget),
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Mssql(MssqlDataset::WaitCounters),
                source: None,
                focus: None,
                target: None,
                partition: None,
            } => wait_counter_budget(&request.budget),
            _ => return Err(invalid_data()),
        };
        if expected_budget != request.budget {
            return Err(culprit_core::Error::new(ErrorCode::Unsupported, culprit_core::t!("collection.unsupported")));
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

fn profile_read_context(
    identity: &subject::Identity,
    observed_from: &str,
    observed_until: &str,
) -> Result<NativeReadContext> {
    let (target, partition, from, database_writable) = match identity {
        subject::Identity::LocalDatabase(owner) => (
            owner.activity.database.clone().into(),
            owner.source_partition()?,
            owner.activity.at.as_str(),
            owner.activity.writable,
        ),
        subject::Identity::Database { database, .. } => {
            (database.clone().into(), SourcePartition::Target, observed_from, Some(true))
        }
        subject::Identity::Instance(owner) => (
            CollectionTarget::Shared(owner.identity.clone()),
            SourcePartition::InstanceLocal {
                member: Some(owner.identity.clone()),
                epoch: Some(owner.capture_epoch()?),
            },
            observed_from,
            None,
        ),
        subject::Identity::Pool(owner) => {
            (CollectionTarget::Shared(owner.identity.clone()), SourcePartition::Target, observed_from, None)
        }
        subject::Identity::PoolCurrent(owner) => {
            (CollectionTarget::Shared(owner.point.pool.clone()), SourcePartition::Target, observed_from, None)
        }
        subject::Identity::PoolNative(owner) => {
            (CollectionTarget::Shared(owner.current.point.pool.clone()), SourcePartition::Target, observed_from, None)
        }
        _ => return Err(CollectionStop::SourceChanged.error()),
    };
    let context = NativeReadContext {
        target,
        partition,
        observed_from: from.to_owned(),
        observed_until: observed_until.to_owned(),
        database_writable,
    };
    context.is_valid().then_some(context).ok_or_else(invalid_data)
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
        let dataset = pool_settings::dataset(&request.selection)?;
        if !pool_settings::selected(request)
            && dataset == SnapshotDataset::Settings
            && matches!(&request.subject, CollectionSubject::Shared { .. })
        {
            return Err(invalid_data());
        }
        subject::validate_dataset(&request.subject, dataset)?;
        let database_authority = subject::DatabaseAuthority::for_source(dataset, &request.subject)?;
        let mut request = request.clone();
        if pool_operational::selected(&request)
            || pool_current::selected(&request)
            || wait_counters::instance_selected(&request)
            || matches!(
                dataset,
                SnapshotDataset::Mssql(MssqlDataset::ProcessCpu)
                    | SnapshotDataset::Mssql(MssqlDataset::NumaNodes)
                    | SnapshotDataset::Mssql(MssqlDataset::Tuning)
                    | SnapshotDataset::Settings
                    | SnapshotDataset::Mssql(MssqlDataset::DatabasePerformanceCounters)
                    | SnapshotDataset::Mssql(MssqlDataset::SuspectPages)
                    | SnapshotDataset::Mssql(MssqlDataset::MissingIndexes)
            )
        {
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
            point_generation: None,
            rows: vec![],
            pool_settings_point: None,
            offset: 0,
            progress: Progress::New,
            profile: None,
            profile_observed_from: None,
            builtin_policy: None,
        })
    }
    async fn clock(&mut self) -> Result<(String, bool)> {
        self.check_instance_wait_transport()?;
        self.check_local_transport()?;
        let result = clock(&mut self.io).await;
        if let Err(changed) = self.check_instance_wait_transport() {
            return Err(result.err().unwrap_or(changed));
        }
        if let Err(changed) = self.check_local_transport() {
            return Err(result.err().unwrap_or(changed));
        }
        result
    }
    fn check_instance_wait_transport(&self) -> Result<()> {
        if wait_counters::instance_selected(&self.request) {
            wait_counters::check_transport(self.point_generation, self.io.connection_generation())?;
        }
        Ok(())
    }
    async fn read_families(
        &mut self,
        families: &[point::Family],
        metadata_visible: bool,
    ) -> Result<Vec<StateSourceCoverage>> {
        let mut outcomes = Vec::new();
        let tuning_layout = if families.iter().any(|family| matches!(family, point::Family::Tuning(_))) {
            self.admit().await?;
            let result = crate::query_store::tuning::Layout::read(&mut self.io).await;
            if let Err(error) = &result
                && stops_remaining_reads(error)
            {
                return Err(error.clone());
            }
            Some(result)
        } else {
            None
        };
        for family in families {
            let source = family.source().name.to_string();
            if self.local_operational_profile() && !local_operational::allows(*family) {
                outcomes.push(StateSourceCoverage::unavailable(source, ErrorCode::Unsupported, None));
                continue;
            }
            match family.availability(metadata_visible, tuning_layout.as_ref(), self.identity.as_ref()) {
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
            let result = family
                .read(
                    &mut self.io,
                    remaining.min(MAX_BUFFERED_FAMILY_ROWS),
                    tuning_layout.as_ref(),
                    self.identity.as_ref(),
                )
                .await;
            if let Err(changed) = self.check_instance_wait_transport() {
                return Err(result.err().unwrap_or(changed));
            }
            if let Err(changed) = self.check_local_transport() {
                return Err(result.err().unwrap_or(changed));
            }
            if self.local_operational_profile() {
                local_operational::validate(self.identity.as_ref().ok_or_else(invalid_data)?, *family, &result)?;
            }
            if let Ok(point::ReadOutcome::Observed(batch)) = &result
                && let Some(point) = &batch.pool_settings_point
                && self.pool_settings_point.replace(point.clone()).is_some()
            {
                return Err(invalid_data());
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
        if matches!(
            self.request.collection(),
            TelemetryCollection::Snapshot(SnapshotDataset::Operational | SnapshotDataset::Settings)
        ) && let Some(subject::Identity::LocalDatabase(owner)) = &self.identity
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
        self.check_instance_wait_transport()?;
        // Ordinary instance statistics are an explicitly selected bounded source family. They do not execute
        // application work or optional enrichment; Azure database reads retain their native pressure guard.
        self.check_local_transport()?;
        self.identity.as_ref().ok_or_else(invalid_data)?.admit(&mut self.io).await?;
        self.check_instance_wait_transport()?;
        self.check_local_transport()?;
        Ok(remaining)
    }
}
/// One family-result policy for current native point sources. A protocol/admission fence stops the
/// original owner; other failures keep this family's unavailability without erasing independent facts.
pub(super) fn record_family(
    family: point::Family,
    result: Result<point::ReadOutcome>,
    remaining: usize,
    rows: &mut Vec<TelemetryRecord>,
) -> Result<StateSourceCoverage> {
    let source = family.source().name.to_owned();
    match result {
        Ok(point::ReadOutcome::NotApplicable) => Ok(StateSourceCoverage::not_applicable(source)),
        Ok(point::ReadOutcome::Observed(batch)) => {
            if batch.values.len() > remaining {
                return Err(CollectionStop::RowLimit.error());
            }
            let count = batch.values.len().try_into().map_err(|_| invalid_data())?;
            let mut outcome = StateSourceCoverage::observed(source, count, batch.complete_scope);
            outcome.error_code = batch.error_code;
            rows.extend(batch.values);
            Ok(outcome)
        }
        Err(error) => source_failure(source, error),
    }
}
pub(super) fn source_failure(source: String, error: culprit_core::Error) -> Result<StateSourceCoverage> {
    let stopped = CollectionStop::from_error(&error);
    if stops_remaining_reads(&error) {
        return Err(error);
    }
    Ok(StateSourceCoverage::unavailable(source, error.code, Some(stopped)))
}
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
        let dataset = pool_settings::dataset(&self.request.selection)?;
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
                let context = profile_read_context(&identity, &snapshot.observed_from, &snapshot.observed_until)?;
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
        let families = if pool_current::selected(&self.request) {
            vec![point::Family::WaitCounters]
        } else if pool_settings::selected(&self.request) {
            vec![point::Family::PoolSettings]
        } else if shared {
            point::shared_families(dataset)?
        } else {
            point::families(dataset)?
        };
        let detail = if !shared && dataset == SnapshotDataset::Operational {
            culprit_mssql_knowledge::database_identity::GovernanceProjection::ConfiguredLogRates
        } else {
            culprit_mssql_knowledge::database_identity::GovernanceProjection::Identity
        };
        let read = if pool_current::selected(&self.request) {
            pool_current::subject(&mut self.io, &self.request.subject).await?
        } else if pool_settings::selected(&self.request) {
            pool_settings::read_subject(&mut self.io, &self.request.subject, &self.host, self.port).await?
        } else {
            subject::read_detail(
                &mut self.io,
                &self.request.subject,
                &self.host,
                self.port,
                detail,
                self.database_authority,
            )
            .await?
        };
        if let Some(policy) = self.builtin_policy.as_ref().or_else(|| self.profile.as_ref()?.builtin_policy()) {
            verify_state_safety(&read.identity, policy)?;
        }
        if dataset == SnapshotDataset::Settings {
            settings::require_profile(&read.identity)?;
            if let Some(profile) = &self.profile {
                match &read.identity {
                    subject::Identity::LocalDatabase(owner) => {
                        if let Some(policy) = profile.builtin_policy() {
                            crate::builtin_safety::verify_settings(policy, owner)?;
                        }
                        let context = owner.completed(owner)?;
                        profile.bind_native(&context, self.io.connection_generation())?;
                        self.profile_observed_from = Some(context.observed_from);
                    }
                    subject::Identity::Database { .. } => {}
                    _ => {
                        return Err(culprit_core::Error::new(
                            culprit_core::ErrorCode::Unsupported,
                            culprit_core::t!("collection.unsupported"),
                        ));
                    }
                }
            }
        }
        if matches!(
            dataset,
            SnapshotDataset::Mssql(MssqlDataset::DatabasePerformanceCounters)
                | SnapshotDataset::Mssql(MssqlDataset::SuspectPages)
        ) {
            if dataset == SnapshotDataset::Mssql(MssqlDataset::SuspectPages) {
                suspect_pages::require_profile(&read.identity)?;
            } else {
                local_point::require_profile(&read.identity)?;
            }
        }
        if dataset == SnapshotDataset::Mssql(MssqlDataset::ProcessCpu)
            && !matches!(&read.identity,subject::Identity::Instance(owner) if [2,3,4].contains(&owner.engine_edition()))
        {
            return Err(culprit_core::Error::new(
                culprit_core::ErrorCode::Unsupported,
                culprit_core::t!("collection.unsupported"),
            ));
        }
        let target = read.identity.target();
        if matches!(
            dataset,
            SnapshotDataset::Mssql(MssqlDataset::NumaNodes) | SnapshotDataset::Mssql(MssqlDataset::ProcessCpu)
        ) || wait_counters::instance_selected(&self.request)
        {
            self.point_generation = Some(
                self.io
                    .connection_generation()
                    .filter(|generation| *generation > 0)
                    .ok_or_else(|| CollectionStop::SourceUnavailable.error())?,
            );
        }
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
                        self.rows.push(TelemetryRecord::Operational(crate::database_properties::observation(point)?));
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
            let context = profile_read_context(identity, &observed_from, &observed_from)?;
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
        let closing =
            pool_current::closing(self.identity.as_ref().ok_or_else(invalid_data)?, &mut self.io, &observed_from)
                .await?;
        let (observed_until, final_metadata_visible, pool_authority) = match closing {
            Some((at, visible, authority)) => (at, visible, Some(authority)),
            None => {
                let (at, visible) = self.clock().await?;
                (at, visible, None)
            }
        };
        self.check_local_transport()?;
        if !final_metadata_visible {
            for (source, family) in sources.iter_mut().zip(&families) {
                if family.requires_metadata()
                    && matches!(source.state, culprit_core::SourceState::Collected | culprit_core::SourceState::Empty)
                {
                    source.state = culprit_core::SourceState::Partial;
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
            source: if pool_current::selected(&self.request) {
                MSSQL_POOL_CURRENT_SOURCE
            } else if dataset == SnapshotDataset::Mssql(MssqlDataset::ProcessCpu) {
                MSSQL_CPU_PROFILE_SOURCE
            } else if dataset == SnapshotDataset::Mssql(MssqlDataset::NumaNodes) {
                MSSQL_NUMA_NODES_SOURCE
            } else if pool_settings::selected(&self.request) {
                MSSQL_POOL_SETTINGS_SOURCE
            } else if shared {
                if dataset == SnapshotDataset::Mssql(MssqlDataset::MemoryFailures) {
                    "shared-memory-failure-state"
                } else if dataset == SnapshotDataset::Mssql(MssqlDataset::WaitCounters) {
                    "shared-wait-counter-state"
                } else {
                    "shared-operational-state"
                }
            } else {
                match dataset {
                    SnapshotDataset::Operational => "operational-state",
                    SnapshotDataset::Mssql(MssqlDataset::DatabasePerformanceCounters) => {
                        "database-performance-counter-state"
                    }
                    SnapshotDataset::Mssql(MssqlDataset::SuspectPages) => {
                        culprit_core::telemetry::SUSPECT_PAGES_CAPTURE
                    }
                    SnapshotDataset::Mssql(MssqlDataset::WaitCounters) => "wait-counter-state",
                    SnapshotDataset::Replication => culprit_core::telemetry::MSSQL_REPLICATION_STATE_SOURCE,
                    SnapshotDataset::Settings => "settings-state",
                    SnapshotDataset::Mssql(MssqlDataset::PlanCacheSummary) => "plan-cache-state",
                    SnapshotDataset::Mssql(MssqlDataset::MissingIndexes) => "missing-index-state",
                    SnapshotDataset::Mssql(MssqlDataset::Tuning) => "tuning-state",
                    SnapshotDataset::Mssql(MssqlDataset::ProcessCpu)
                    | SnapshotDataset::Mssql(MssqlDataset::NumaNodes)
                    | SnapshotDataset::Mssql(MssqlDataset::HyperscaleLogComponents)
                    | SnapshotDataset::StatementCounters
                    | SnapshotDataset::Mysql(_)
                    | SnapshotDataset::StatementDefinitions
                    | SnapshotDataset::Sequences
                    | SnapshotDataset::Cleanup
                    | SnapshotDataset::Mssql(MssqlDataset::StatementGrants)
                    | SnapshotDataset::Mssql(MssqlDataset::CacheEntryMemory)
                    | SnapshotDataset::Mssql(MssqlDataset::IndexOperations)
                    | SnapshotDataset::Tables
                    | SnapshotDataset::ForeignKeys
                    | SnapshotDataset::Columns
                    | SnapshotDataset::Statistics
                    | SnapshotDataset::Indexes
                    | SnapshotDataset::CheckConstraints
                    | SnapshotDataset::Mssql(MssqlDataset::QueryCompilation)
                    | SnapshotDataset::Mssql(MssqlDataset::WorkerStarvation)
                    | SnapshotDataset::Postgres(_)
                    | SnapshotDataset::Mssql(MssqlDataset::CurrentExecutionProfile)
                    | SnapshotDataset::ReadableSecondaryRecovery
                    | SnapshotDataset::Mssql(MssqlDataset::CompilerAdmission)
                    | SnapshotDataset::MaintenanceProgress
                    | SnapshotDataset::CurrentRequestWork
                    | SnapshotDataset::Mssql(MssqlDataset::CachedRuntime)
                    | SnapshotDataset::Objects
                    | SnapshotDataset::Triggers
                    | SnapshotDataset::Partitions
                    | SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions)
                    | SnapshotDataset::RetainedPlans
                    | SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory) => {
                        return Err(invalid_data());
                    }
                    SnapshotDataset::Mssql(MssqlDataset::MemoryFailures)
                    | SnapshotDataset::NativeFailures
                    | SnapshotDataset::Jobs
                    | SnapshotDataset::Mssql(MssqlDataset::ColumnstoreRowgroups)
                    | SnapshotDataset::Mssql(MssqlDataset::TableMemory)
                    | SnapshotDataset::Mssql(MssqlDataset::FullTextPopulations)
                    | SnapshotDataset::Mssql(MssqlDataset::Cdc)
                    | SnapshotDataset::Mssql(MssqlDataset::ChangeFeed)
                    | SnapshotDataset::Mssql(MssqlDataset::BackupHistory)
                    | SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets)
                    | SnapshotDataset::Mssql(MssqlDataset::TaskSpace)
                    | SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters)
                    | SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders) => return Err(invalid_data()),
                }
            }
            .into(),
            continuity: SourceContinuity::Unverified,
            observation: if self.profile.is_some()
                && dataset == SnapshotDataset::Settings
                && matches!(self.identity, Some(subject::Identity::LocalDatabase(_)))
            {
                let subject::Identity::LocalDatabase(owner) = self.identity.as_ref().ok_or_else(invalid_data)? else {
                    return Err(invalid_data());
                };
                let format = if owner.activity.edition == crate::probe::ENGINE_EDITION_MANAGED_INSTANCE {
                    NativeSettingsFormat::AzureSqlManagedInstanceSettings
                } else {
                    NativeSettingsFormat::MssqlSettings
                };
                let partition = owner.source_partition()?;
                SourceObservation::snapshot_acquisition(
                    StateSnapshotDescription {
                        dataset,
                        observed_from: observed_from.clone(),
                        observed_until: observed_until.clone(),
                        records: self.rows.len() as u32,
                        sources,
                    },
                    Box::new(NativeReadContext {
                        target: owner.activity.database.clone().into(),
                        partition,
                        observed_from,
                        observed_until,
                        database_writable: owner.activity.writable,
                    }),
                    Some(NativeSettingsContext { format, version: owner.activity.major.to_string() }),
                )
            } else {
                pool_settings::observation(
                    StateSnapshotDescription {
                        dataset,
                        observed_from,
                        observed_until,
                        records: self.rows.len() as u32,
                        sources,
                    },
                    self.identity.as_ref().ok_or_else(invalid_data)?,
                    self.pool_settings_point.clone(),
                )?
            },
        };
        let mut description = description;
        if let Some(authority) = pool_authority {
            let snapshot = description.observation.snapshot().ok_or_else(invalid_data)?.clone();
            description.observation = SourceObservation::engine_snapshot(
                snapshot,
                culprit_core::facts::MssqlFact::MssqlPoolCurrentScope { authority: Box::new(authority) },
            );
            mssql_pool_current_authority(&description)?;
        }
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
        self.io.read_metrics()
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
            let size = serde_json::to_vec(record).map_err(|_| invalid_data())?.len() + ENVELOPE_ALLOWANCE;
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
        self.check_instance_wait_transport()?;
        self.check_local_transport()?;
        let owner = self.identity.as_ref().ok_or_else(invalid_data)?;
        let (identity, final_at) = if self.point_generation.is_some() {
            owner.recheck_clock(&mut self.io, &self.host, self.port).await?
        } else {
            (owner.recheck(&mut self.io, &self.host, self.port).await?, None)
        };
        let until = &self
            .description
            .as_ref()
            .and_then(|source| source.observation.snapshot())
            .ok_or_else(invalid_data)?
            .observed_until;
        let description = self.description.as_ref().ok_or_else(invalid_data)?;
        let confirmed = self.point_generation.is_none_or(|generation| {
            self.io.connection_generation() == Some(generation)
                && final_at.as_deref().is_some_and(|at| ObservationBounds::new(until, at).is_some())
        }) && owner.confirmed_by(&identity, until)
            && pool_settings::confirmed_by(description, &identity);
        if confirmed && let Some(profile) = &self.profile {
            let final_context = match (owner, &identity) {
                (subject::Identity::LocalDatabase(before), subject::Identity::LocalDatabase(after)) => {
                    before.completed(after)?
                }
                _ => {
                    let from = self.profile_observed_from.as_deref().ok_or_else(invalid_data)?;
                    profile_read_context(&identity, from, final_at.as_deref().unwrap_or(until))?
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
mod tests;

#[cfg(test)]
mod numa_node_tests;
