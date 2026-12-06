//! Single-family state reads keep the selected database, process or pool on the original reader.
use super::{
    native_clock,
    subject::{self, DatabaseAuthority, Identity},
};
use crate::{
    SourceReadMetrics,
    activity::ActivityApproval,
    conn::Pool,
    read::{NativeRead, ReadSession, invalid_data, source_failure},
};
use culprit_model::{Error, ErrorCode, ObservationBounds, Result, SharedResourceKind, StateSourceCoverage};
use culprit_mssql_knowledge::{
    activity::profile::supports_builtin_census,
    database_identity::GovernanceProjection,
    resources::{
        counter_capture::{CounterFrame, CounterRead, CounterRows, wait_budget},
        pool::{MssqlPoolCurrentAuthority, MssqlPoolScopeQualification},
    },
};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
pub type CounterCapture = Box<dyn NativeFrozenCapture<Frame = CounterFrame, Work = SourceReadMetrics>>;

pub(crate) fn memory_failure_budget(caller: &CollectionBudget) -> CollectionBudget {
    const OBSERVATION_CLOCKS: u32 = 2;
    ReadSession::budget_including_setup(caller, crate::memory_failures::bounded_budget(caller, OBSERVATION_CLOCKS))
}
pub(super) fn budget(point: CounterRead, caller: &CollectionBudget) -> CollectionBudget {
    match point {
        CounterRead::Waits => wait_budget(caller),
        CounterRead::MemoryFailures => memory_failure_budget(caller),
    }
}
pub(crate) fn open(
    pool: Arc<Pool>,
    point: CounterRead,
    subject: &CollectionSubject,
    caller: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
) -> Result<CounterCapture> {
    let budget = budget(point, caller);
    if profile.is_some() && budget != *caller {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let mut io = ReadSession::collection(pool, budget.clone())?;
    if let Some(profile) = &profile {
        io = io.with_profile(profile.guard().clone());
    }
    from_reader(io, point, subject, budget.max_snapshot_rows, host, port, profile)
}
pub(super) fn from_reader<R: NativeRead + 'static>(
    io: R,
    point: CounterRead,
    subject: &CollectionSubject,
    max_rows: u32,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
) -> Result<CounterCapture> {
    if !subject::is_shared(subject)? && point == CounterRead::MemoryFailures {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    Ok(Box::new(CounterReader {
        io,
        point,
        subject: subject.clone(),
        max_rows: max_rows as usize,
        host,
        port,
        profile,
        observed: None,
        instance_generation: None,
    }))
}
struct Original {
    owner: Identity,
    context: NativeReadContext,
}
struct CounterReader<R> {
    io: R,
    point: CounterRead,
    subject: CollectionSubject,
    max_rows: usize,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
    observed: Option<Original>,
    instance_generation: Option<u64>,
}
impl<R: NativeRead> CounterReader<R> {
    fn check_transport(&self) -> Result<()> {
        let generation = self.io.connection_generation();
        if self.instance_generation.is_some_and(|original| generation != Some(original)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(profile) = &self.profile {
            profile.guard().check_connection(generation)?;
        }
        Ok(())
    }
    fn settled<T>(&self, result: Result<T>) -> Result<T> {
        match self.check_transport() {
            Ok(()) => result,
            Err(changed) => Err(result.err().unwrap_or(changed)),
        }
    }
    async fn clock(&mut self) -> Result<String> {
        self.check_transport()?;
        let clock = native_clock::clock(&mut self.io).await;
        self.settled(clock).map(|(at, _)| at)
    }
    async fn owner(&mut self) -> Result<Identity> {
        if self.point == CounterRead::Waits
            && matches!(&self.subject,CollectionSubject::Shared{resource} if resource.kind==SharedResourceKind::Pool)
        {
            super::description::ensure_supported(&mut self.io).await?;
            let context = crate::resources::pool::CurrentContext::read(&mut self.io).await?;
            let owner = Identity::PoolCurrent(Box::new(context));
            if !self.subject.accepts(&owner.target()) {
                return Err(CollectionStop::SourceChanged.error());
            }
            return Ok(owner);
        }
        Ok(subject::read_detail(
            &mut self.io,
            &self.subject,
            &self.host,
            self.port,
            GovernanceProjection::Identity,
            DatabaseAuthority::AzureOnly,
        )
        .await?
        .identity)
    }
    async fn family(&mut self, owner: &Identity) -> Result<(StateSourceCoverage, Option<CounterRows>)> {
        let source = match self.point {
            CounterRead::Waits => crate::sources::WAITS.name,
            CounterRead::MemoryFailures => crate::sources::MEMORY_FAILURES.name,
        }
        .to_owned();
        if let Identity::PoolCurrent(pool) = owner {
            let code = match pool.point.scope_qualification() {
                MssqlPoolScopeQualification::Qualified => None,
                MssqlPoolScopeQualification::UnqualifiedTier => Some(ErrorCode::Unsupported),
                MssqlPoolScopeQualification::VisibilityUnavailable => Some(ErrorCode::PermissionDenied),
            };
            if let Some(code) = code {
                return Ok((
                    source_failure(source, Error::new(code, culprit_model::t!("collection.unsupported")))?,
                    None,
                ));
            }
        }
        if self.max_rows == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        self.check_transport()?;
        owner.admit(&mut self.io).await?;
        self.check_transport()?;
        let limit = self.max_rows.min(super::MAX_BUFFERED_FAMILY_ROWS);
        let result = match self.point {
            CounterRead::MemoryFailures => {
                crate::oom_events::read(&mut self.io, limit).await.map(|rows| rows.map(CounterRows::MemoryFailures))
            }
            CounterRead::Waits => {
                let scope = match owner {
                    Identity::PoolCurrent(_) => crate::waits::Scope::ElasticPool,
                    Identity::Instance(_) => crate::waits::Scope::Server,
                    _ => crate::waits::Scope::Database,
                };
                crate::waits::read(&mut self.io, scope, limit)
                    .await
                    .map_err(crate::read::ReadError::into_error)
                    .map(|rows| Some(CounterRows::Waits(rows)))
            }
        };
        if let Err(changed) = self.check_transport() {
            return Err(result.err().unwrap_or(changed));
        }
        match result {
            Ok(Some(rows)) => {
                let count = rows.count();
                if count > self.max_rows {
                    return Err(CollectionStop::RowLimit.error());
                }
                Ok((StateSourceCoverage::collected(source, count.try_into().map_err(|_| invalid_data())?), Some(rows)))
            }
            Ok(None) => Ok((StateSourceCoverage::not_applicable(source), None)),
            Err(error) => Ok((source_failure(source, error)?, None)),
        }
    }
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for CounterReader<R> {
    type Frame = CounterFrame;
    type Work = SourceReadMetrics;
    fn check_lifetime(&self) -> Result<()> {
        if let Some(profile) = &self.profile {
            profile.guard().check_connection(self.io.connection_generation())?;
        }
        Ok(())
    }
    async fn observe(&mut self) -> Result<CounterFrame> {
        if let Some(profile) = &self.profile {
            profile.guard().ensure_active()?;
        }
        let owner = self.owner().await?;
        let (edition, major) = match &owner {
            Identity::Instance(owner) => (owner.engine_edition(), owner.major),
            _ => (crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE, 12),
        };
        if matches!(self.profile, Some(ActivityApproval::Builtin(_))) && !supports_builtin_census(edition, major) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if self.point == CounterRead::Waits && matches!(owner, Identity::Instance(_)) {
            self.instance_generation = Some(
                self.io
                    .connection_generation()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| CollectionStop::SourceUnavailable.error())?,
            );
        }
        let from = self.clock().await?;
        if let Some(profile) = &self.profile {
            profile.guard().bind_native(&owner.read_context(&from, &from)?, self.io.connection_generation())?;
        }
        let (coverage, rows) = self.family(&owner).await?;
        self.check_transport()?;
        let (until, pool) = if let Identity::PoolCurrent(before) = &owner {
            let after = before.recheck(&mut self.io).await?;
            if !before.confirms(&after, &from) {
                return Err(CollectionStop::SourceChanged.error());
            }
            (
                after.point.observed_at.clone(),
                Some(MssqlPoolCurrentAuthority { before: before.point.clone(), after: after.point, native: None }),
            )
        } else {
            (self.clock().await?, None)
        };
        self.check_transport()?;
        if !owner.accepts_observation_bounds(&from, &until) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = owner.read_context(&from, &until)?;
        self.observed = Some(Original { owner, context: context.clone() });
        Ok(CounterFrame { context, pool, coverage, rows })
    }
    async fn verify(&mut self) -> Result<bool> {
        if let Some(profile) = &self.profile {
            profile.guard().ensure_active()?;
        }
        self.check_transport()?;
        let original = self.observed.as_ref().ok_or_else(invalid_data)?;
        let (after, final_at) = if self.instance_generation.is_some() {
            original.owner.recheck_clock(&mut self.io, &self.host, self.port).await?
        } else {
            (original.owner.recheck(&mut self.io, &self.host, self.port).await?, None)
        };
        let until = &original.context.observed_until;
        let confirmed = original.owner.confirmed_by(&after, until)
            && self.instance_generation.is_none_or(|generation| {
                self.io.connection_generation() == Some(generation)
                    && final_at.as_deref().is_some_and(|at| ObservationBounds::new(until, at).is_some())
            });
        if confirmed && let Some(profile) = &self.profile {
            let final_context =
                after.read_context(&original.context.observed_from, final_at.as_deref().unwrap_or(until))?;
            profile.guard().verify_final(&final_context, self.io.connection_generation())?;
        }
        Ok(confirmed)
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

#[cfg(test)]
pub(super) mod fixtures {
    use super::*;
    use crate::resources::test_support::{FakeRead, traced::ReadTrace};
    use culprit_core::{
        facts::mssql::{activity_read_approval, bind_counter_capture, bind_reader_work},
        read_adapter::{BoundFrozenReader, FrozenSource},
        telemetry::{CollectionRequest, SourceProfileAdmission},
    };
    use std::ops::{Deref, DerefMut};
    pub(in crate::telemetry) struct Bound {
        source: FrozenSource<BoundFrozenReader<CounterFrame, SourceReadMetrics>>,
        pub(in crate::telemetry) trace: Arc<ReadTrace>,
    }
    impl Deref for Bound {
        type Target = FrozenSource<BoundFrozenReader<CounterFrame, SourceReadMetrics>>;
        fn deref(&self) -> &Self::Target {
            &self.source
        }
    }
    impl DerefMut for Bound {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.source
        }
    }
    pub(in crate::telemetry) fn capture(
        io: FakeRead,
        point: CounterRead,
        request: &CollectionRequest,
        profile: Option<&SourceProfileAdmission>,
    ) -> Result<Bound> {
        let budget = budget(point, &request.budget);
        let limit = ReadSession::budget_after_setup(budget.clone())?.max_queries;
        let (io, trace) = io.with_query_limit(limit).traced();
        let profile = profile
            .map(|profile| activity_read_approval(request, profile, crate::verify_builtin_safety))
            .transpose()?;
        let native = from_reader(
            io,
            point,
            &request.subject,
            budget.max_snapshot_rows,
            "fixture.invalid".into(),
            1433,
            profile,
        )?;
        let request = CollectionRequest { budget, ..request.clone() };
        Ok(Bound { source: bind_counter_capture(native, point, &request, bind_reader_work)?, trace })
    }
}
