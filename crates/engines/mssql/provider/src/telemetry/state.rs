//! Operational DMV families share one selected subject, bounded reader and final native authority.
use super::{MAX_BUFFERED_FAMILY_ROWS, native_clock, point, subject};
use crate::{
    SourceReadMetrics,
    activity::ActivityApproval,
    conn::Pool,
    read::{NativeRead, ReadSession, invalid_data, source_failure},
};
use culprit_model::{Error, ErrorCode, Result, StateSourceCoverage, time::canonical_time};
use culprit_mssql_knowledge::{
    activity::profile::supports_builtin_census,
    catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
    database_identity::GovernanceProjection,
    operations::current::{OperationalBatch, OperationalFrame, OperationalPopulation},
    resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
#[cfg(test)]
mod database_counters;
mod local_operational;
pub(crate) mod pool_operational;
pub use pool_operational::bounded_budget as pool_operational_budget;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use pool_operational::pool_operational_fixture;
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

#[cfg(test)]
mod memory_failure_tests;
#[cfg(test)]
mod shared_tests;
#[cfg(test)]
pub(super) mod tests;

#[cfg(test)]
mod numa_node_tests;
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

pub(super) use culprit_mssql_knowledge::session::clock;
#[cfg(test)]
mod fixtures;
#[cfg(test)]
use crate::read::ReadError;
#[cfg(test)]
use culprit_model::{
    DatabaseIdentity, EngineId, FileKind, MeasurementScope, NativeIdentity, ResetMarker, SharedResourceIdentity,
    SharedResourceKind, SourceState, resources::FileScope, wire_leaves::valid_digest,
};
#[cfg(test)]
use culprit_protocol::{CollectionTarget, SourcePartition};
#[cfg(test)]
use fixtures::{NativeOperational, native_budget};
pub type OperationalCapture = Box<dyn NativeFrozenCapture<Frame = OperationalFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    subject: &CollectionSubject,
    caller: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
) -> Result<OperationalCapture> {
    subject::is_shared(subject)?;
    if profile.is_some() && operational_budget(caller) != *caller {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let budget =
        if pool_operational::is_pool(subject) { pool_operational_budget(caller) } else { operational_budget(caller) };
    let mut io = ReadSession::collection(pool, budget.clone())?;
    if let Some(profile) = &profile {
        io = io.with_profile(profile.guard().clone());
    }
    Ok(Box::new(OperationalReader::new(io, subject.clone(), budget, host, port, profile)))
}
struct Observed {
    owner: subject::Identity,
    until: String,
    profile_from: Option<String>,
}
struct OperationalReader<R> {
    io: R,
    subject: CollectionSubject,
    budget: CollectionBudget,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
    observed: Option<Observed>,
}
impl<R: NativeRead> OperationalReader<R> {
    fn new(
        io: R,
        subject: CollectionSubject,
        budget: CollectionBudget,
        host: String,
        port: u16,
        profile: Option<ActivityApproval>,
    ) -> Self {
        Self { io, subject, budget, host, port, profile, observed: None }
    }
    fn check_transport(&self, owner: &subject::Identity) -> Result<()> {
        if let Some(profile) = &self.profile {
            profile.guard().check_connection(self.io.connection_generation())?;
        }
        if let subject::Identity::LocalDatabase(owner) = owner {
            owner.check_transport(self.io.connection_generation())?;
        }
        Ok(())
    }
    fn admit_profile(&self, owner: &subject::Identity) -> Result<()> {
        if !matches!(self.profile, Some(ActivityApproval::Builtin(_))) {
            return Ok(());
        }
        let (edition, major) = match owner {
            subject::Identity::LocalDatabase(owner) => (owner.activity.edition, owner.activity.major),
            subject::Identity::Instance(owner) => (owner.engine_edition(), owner.major),
            subject::Identity::Database { .. } | subject::Identity::PoolNative(_) => {
                (crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE, 12)
            }
            _ => return Err(CollectionStop::SourceChanged.error()),
        };
        supports_builtin_census(edition, major).then_some(()).ok_or_else(|| CollectionStop::SourceChanged.error())
    }
    fn bind_profile(&self, owner: &subject::Identity, from: &str, until: &str) -> Result<Option<String>> {
        let Some(profile) = &self.profile else { return Ok(None) };
        let context = owner.read_context(from, until)?;
        profile.guard().bind_native(&context, self.io.connection_generation())?;
        Ok(Some(context.observed_from))
    }
    async fn clock(&mut self, owner: &subject::Identity) -> Result<(String, bool)> {
        self.check_transport(owner)?;
        let result = native_clock(&mut self.io).await;
        if let Err(changed) = self.check_transport(owner) {
            return Err(result.err().unwrap_or(changed));
        }
        result
    }
    async fn family(
        &mut self,
        owner: &subject::Identity,
        family: point::Family,
        visible: bool,
        rows: &mut Populations,
    ) -> Result<StateSourceCoverage> {
        let source = family.source().name.to_owned();
        let local = matches!(owner, subject::Identity::LocalDatabase(_));
        if local && !local_operational::allows(family) {
            return Ok(StateSourceCoverage::unavailable(source, ErrorCode::Unsupported, None));
        }
        match family.availability(visible) {
            point::Availability::NotApplicable => return Ok(StateSourceCoverage::not_applicable(source)),
            point::Availability::MissingMetadata => {
                return Ok(StateSourceCoverage::unavailable(source, ErrorCode::PermissionDenied, None));
            }
            point::Availability::Available => {}
        }
        let remaining = rows.remaining()?;
        self.check_transport(owner)?;
        owner.admit(&mut self.io).await?;
        self.check_transport(owner)?;
        let result = family.read(&mut self.io, remaining.min(MAX_BUFFERED_FAMILY_ROWS), Some(owner)).await;
        if let Err(changed) = self.check_transport(owner) {
            return Err(result.err().unwrap_or(changed));
        }
        if local {
            local_operational::validate(owner, family, &result)?;
        }
        rows.record(family, result)
    }
    async fn opening(
        &mut self,
        owner: &subject::Identity,
        rows: &mut Populations,
    ) -> Result<(String, bool, Option<StateSourceCoverage>)> {
        if let subject::Identity::Database { database, .. } = owner {
            let read = crate::database_properties::read(&mut self.io).await?;
            if database.database != read.database {
                return Err(CollectionStop::SourceChanged.error());
            }
            let coverage = match read.properties {
                Ok(point) => {
                    rows.remaining()?;
                    point.key()?;
                    rows.push(OperationalBatch::new(
                        DATABASE_PROPERTIES_SOURCE,
                        OperationalPopulation::DatabaseProperties(Box::new(point)),
                        true,
                    ))?
                }
                Err(error) => source_failure(DATABASE_PROPERTIES_SOURCE.into(), error)?,
            };
            return Ok((canonical_time(&read.observed_at)?, read.metadata_visible, Some(coverage)));
        }
        let (at, visible) = self.clock(owner).await?;
        let missing = matches!(owner, subject::Identity::LocalDatabase(_))
            .then(|| StateSourceCoverage::unavailable(DATABASE_PROPERTIES_SOURCE.into(), ErrorCode::Unsupported, None));
        Ok((at, visible, missing))
    }
    async fn capture_pool(&mut self, resource: &culprit_model::SharedResourceIdentity) -> Result<OperationalFrame> {
        let capture = pool_operational::read(&mut self.io, resource, &self.budget).await?;
        let owner = subject::Identity::PoolNative(Box::new(capture.owner));
        self.admit_profile(&owner)?;
        let context = &capture.frame.context;
        let profile_from = self.bind_profile(&owner, &context.observed_from, &context.observed_until)?;
        self.observed = Some(Observed { owner, until: context.observed_until.clone(), profile_from });
        Ok(capture.frame)
    }
}

struct Populations {
    batches: Vec<OperationalBatch>,
    remaining: usize,
}
impl Populations {
    fn new(limit: u32) -> Self {
        Self { batches: vec![], remaining: limit as usize }
    }
    fn remaining(&self) -> Result<usize> {
        if self.remaining == 0 { Err(CollectionStop::RowLimit.error()) } else { Ok(self.remaining) }
    }
    fn record(
        &mut self,
        family: point::Family,
        result: Result<Option<OperationalBatch>>,
    ) -> Result<StateSourceCoverage> {
        let source = family.source().name.to_owned();
        match result {
            Ok(None) => Ok(StateSourceCoverage::not_applicable(source)),
            Ok(Some(batch)) => match batch.validate() {
                Ok(()) => self.push(batch),
                Err(error) => source_failure(source, error),
            },
            Err(error) => source_failure(source, error),
        }
    }
    fn push(&mut self, batch: OperationalBatch) -> Result<StateSourceCoverage> {
        let count = batch.population.record_count();
        self.remaining = self.remaining.checked_sub(count).ok_or_else(|| CollectionStop::RowLimit.error())?;
        let mut coverage = StateSourceCoverage::observed(
            batch.source.into(),
            count.try_into().map_err(|_| invalid_data())?,
            batch.complete_scope,
        );
        coverage.error_code = batch.error_code;
        self.batches.push(batch);
        Ok(coverage)
    }
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for OperationalReader<R> {
    type Frame = OperationalFrame;
    type Work = SourceReadMetrics;
    fn check_lifetime(&self) -> Result<()> {
        if let Some(profile) = &self.profile {
            profile.guard().check_connection(self.io.connection_generation())?;
        }
        Ok(())
    }
    async fn observe(&mut self) -> Result<OperationalFrame> {
        if let Some(profile) = &self.profile {
            profile.guard().ensure_active()?;
        }
        if let CollectionSubject::Shared { resource } = &self.subject
            && pool_operational::is_pool(&self.subject)
        {
            let resource = resource.clone();
            return self.capture_pool(&resource).await;
        }
        let shared = subject::is_shared(&self.subject)?;
        let (families, detail, authority) = if shared {
            (point::shared_families(), GovernanceProjection::Identity, subject::DatabaseAuthority::AzureOnly)
        } else {
            (point::families(), GovernanceProjection::ConfiguredLogRates, subject::DatabaseAuthority::LocalFiles)
        };
        let read = subject::read_detail(&mut self.io, &self.subject, &self.host, self.port, detail, authority).await?;
        let owner = read.identity;
        self.admit_profile(&owner)?;
        let mut rows = Populations::new(self.budget.max_snapshot_rows);
        let (mut from, visible, properties) = self.opening(&owner, &mut rows).await?;
        let profile_from = self.bind_profile(&owner, &from, &from)?;
        let mut sources = Vec::new();
        for family in &families {
            sources.push(self.family(&owner, *family, visible, &mut rows).await?);
        }
        if detail == GovernanceProjection::ConfiguredLogRates {
            sources.push(match read.configured_log_rates {
                Ok(Some(point)) => {
                    if let Some(at) = &point.observed_at
                        && canonical_time(at)? < from
                    {
                        from = at.clone();
                    }
                    let batch = OperationalBatch::new(
                        CONFIGURED_LOG_RATES_SOURCE,
                        OperationalPopulation::ConfiguredLogRates(Box::new(point)),
                        false,
                    );
                    rows.remaining()?;
                    batch.validate()?;
                    rows.push(batch)?
                }
                Ok(None) => {
                    StateSourceCoverage::unavailable(CONFIGURED_LOG_RATES_SOURCE.into(), ErrorCode::Unsupported, None)
                }
                Err(error) => source_failure(CONFIGURED_LOG_RATES_SOURCE.into(), error)?,
            });
        }
        let (until, final_visible) = self.clock(&owner).await?;
        if !final_visible {
            for (outcome, family) in sources.iter_mut().zip(families) {
                if family.requires_metadata()
                    && matches!(
                        outcome.state,
                        culprit_model::SourceState::Collected | culprit_model::SourceState::Empty
                    )
                {
                    outcome.state = culprit_model::SourceState::Partial;
                    outcome.complete_scope = false;
                    outcome.error_code = Some(ErrorCode::PermissionDenied);
                }
            }
        }
        sources.extend(properties);
        if !owner.accepts_observation_bounds(&from, &until) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = NativeReadContext {
            target: owner.target(),
            partition: owner.partition()?,
            observed_from: from,
            observed_until: until.clone(),
            database_writable: match &owner {
                subject::Identity::LocalDatabase(local) => local.activity.writable,
                subject::Identity::Database { .. } => Some(true),
                _ => None,
            },
        };
        self.observed = Some(Observed { owner, until, profile_from });
        Ok(OperationalFrame { context, pool: None, batches: rows.batches, sources })
    }
    async fn verify(&mut self) -> Result<bool> {
        if let Some(profile) = &self.profile {
            profile.guard().ensure_active()?;
        }
        let original = self.observed.as_ref().ok_or_else(invalid_data)?;
        self.check_transport(&original.owner)?;
        let after = original.owner.recheck(&mut self.io, &self.host, self.port).await?;
        if !original.owner.confirmed_by(&after, &original.until) {
            return Ok(false);
        }
        if let Some(profile) = &self.profile {
            let context = match (&original.owner, &after) {
                (subject::Identity::LocalDatabase(before), subject::Identity::LocalDatabase(after)) => {
                    before.completed(after)?
                }
                _ => after.read_context(original.profile_from.as_deref().ok_or_else(invalid_data)?, &original.until)?,
            };
            profile.guard().verify_final(&context, self.io.connection_generation())?;
        }
        Ok(true)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
