//! Bind the MySQL driver's settled replies at the installed provider boundary.
mod captures;
#[cfg(test)]
mod real_server;
mod scheduled_events;
mod snapshot;

use std::sync::Arc;

use crate::{
    BuiltinSafety, ProviderDeclaration, ScanSource, SourceProfileAdmission, TelemetryProvider, TelemetryRequest,
};
use culprit_core::{
    ChangeEvent, ListedLocks, LiveState, LockWait, QueryProgress, SnapshotAcquisition, WaitSample, WaitStat,
};
use culprit_model::NativeIdentity;
use culprit_model::{
    Engine, SessionAction,
    changes::{Period, PeriodData},
    deadlock::DeadlockReport,
    engine_access::EngineAccess,
    error::Result,
    interactive::ResultSet,
    snapshot_options::SnapshotOptions,
};
use culprit_mysql_host::native::{
    LiveLockWait, LiveReply, MysqlNativeSource, MysqlPlan, compiled_read_signature, component_version,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::{RecordedStatement, SessionActionOutcome, SessionActionTarget};

#[cfg(test)]
use crate::Provider;

use culprit_mysql_host::MysqlHost;

pub fn declaration() -> ProviderDeclaration {
    MysqlBinding::declaration(
        recipe_catalog(),
        captures::mysql_profile_selectors(),
        Some(BuiltinSafety { component: component_version(), verifier: Arc::new(verify_builtin_safety) }),
        None,
    )
}

/// For the tests of other packages. The boundary guard keeps it out of every program.
#[cfg(feature = "test-support")]
pub mod test_support {
    pub use crate::mysql::captures::bind_mysql_frozen;
}

fn recipe_catalog() -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    captures::mysql_read_catalog(component_version(), compiled_read_signature)
}

fn verify_builtin_safety(policy: &culprit_core::telemetry::BuiltinRecipeSafety) -> Result<bool> {
    Ok(policy.is_registered_in(&recipe_catalog()))
}

impl crate::adapter::Projection for MysqlHost {
    const SCAN_BUDGET: Self::ScanBudget = scheduled_events::check_event_wire_size;

    fn snapshot(input: Self::Acquisition, _: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        snapshot::bind(input)
    }

    fn plan(owner: Engine, input: Self::Plan) -> Result<Plan> {
        bind_plan(owner, input)
    }

    fn sessions(owner: Engine, input: Self::Live) -> Result<LiveState> {
        Ok(bind_live(owner, input))
    }
}

type MysqlBinding = crate::adapter::Adapter<MysqlHost>;

#[async_trait::async_trait]
impl crate::ProviderReads for MysqlBinding {
    async fn lock_waits(&self) -> Result<ListedLocks> {
        let waits = self.0.lock_waits().await?;
        Ok(ListedLocks::without_cost(waits.into_iter().map(bind_lock).collect()))
    }
    async fn deadlocks_in(&self, since_hours: f64, _engine: EngineAccess) -> Result<DeadlockReport> {
        self.0.deadlocks(since_hours).await
    }
    async fn recorded_changes_in(&self, since: &str, _engine: EngineAccess) -> Result<Vec<ChangeEvent>> {
        self.0
            .recorded_changes(since)
            .await
            .map(|changes| changes.into_iter().map(ChangeEvent::from_catalog_change).collect())
    }
    async fn wait_sample(&self, seconds: u32) -> Result<WaitSample> {
        self.0.wait_sample(seconds).await.map(|sample| sample.map_categories(Into::into))
    }
    async fn period_stats(
        &self,
        baseline: &Period,
        recent: &Period,
        population: Option<&NativeIdentity>,
    ) -> Result<Option<PeriodData>> {
        self.0.period_stats(baseline, recent, population).await
    }
    async fn query_progress(&self, session: &str, with_plan: bool) -> Result<QueryProgress> {
        self.0.query_progress(session, with_plan).await.and_then(captures::bind_mysql_progress)
    }
}

#[async_trait::async_trait]
impl crate::Provider for MysqlBinding {
    fn as_telemetry(&self) -> Option<&dyn crate::TelemetryProvider> {
        Some(self)
    }
    async fn explain_recorded(&self, statement: RecordedStatement<'_>) -> Result<Plan> {
        bind_plan(self.engine(), self.0.explain_recorded(statement.sql()).await?)
    }

    async fn interrupt_session(
        &self,
        target: &SessionActionTarget,
        action: SessionAction,
    ) -> Result<SessionActionOutcome> {
        self.0.interrupt_session(target, action).await
    }

    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.execute(sql, limit).await
    }
}

impl MysqlBinding {
    fn ordinary_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
        let (selection, request) = captures::prepare_mysql_capture(request)?;
        bind_native_source(self.0.open_capture(selection, &request.budget)?, &request)
    }
    fn builtin_source(
        &self,
        request: &culprit_core::telemetry::CollectionRequest,
        profile: &SourceProfileAdmission,
    ) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
        let policy = profile
            .builtin_policy()
            .ok_or_else(|| culprit_model::error_detail::CollectionStop::SourceChanged.error())?;
        if !verify_builtin_safety(policy)? {
            return Err(culprit_model::error_detail::CollectionStop::SourceChanged.error());
        }
        let (selection, guard) =
            captures::admit_mysql_profile_declaration(request, policy, &profile.selector(), || {
                profile.open_guard(request)
            })?;
        let policy = policy.clone();
        let native =
            culprit_mysql_host::native::MysqlNativeProfile::builtin(guard, move || verify_builtin_safety(&policy));
        bind_native_source(self.0.open_profiled_capture(selection, &request.budget, native)?, request)
    }
}

#[async_trait::async_trait]
impl TelemetryProvider for MysqlBinding {
    fn journal_sessions(&self, journal: std::sync::Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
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
            TelemetryRequest::Ordinary(request) => self.ordinary_source(request),
            TelemetryRequest::Profiled { profile, .. } if profile.qualification().is_some() => {
                Err(culprit_model::error::Error::new(
                    culprit_model::error::ErrorCode::Unsupported,
                    culprit_model::t!("collection.unsupported"),
                ))
            }
            TelemetryRequest::Profiled { request, profile } => self.builtin_source(request, profile),
        }
    }

    async fn telemetry_resources(
        &self,
        request: &culprit_protocol::ResourceDiscoveryRequest,
    ) -> Result<Vec<culprit_core::telemetry::CollectionResource>> {
        use captures::{bind_mysql_instance, mysql_instance_discovery_budget};
        self.0
            .discover_instance(mysql_instance_discovery_budget(request)?, |instance| {
                bind_mysql_instance(request, instance)
            })
            .await
    }
}

fn bind_native_source(
    source: MysqlNativeSource,
    request: &culprit_core::telemetry::CollectionRequest,
) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
    use captures::{MysqlPageBinding, bind_mysql_frozen};
    use culprit_read::{FrozenSource, SnapshotSource};
    match source {
        MysqlNativeSource::Frozen(reader) => Ok(Box::new(FrozenSource::bind(reader, bind_mysql_frozen, request)?)),
        MysqlNativeSource::Paged(reader) => Ok(Box::new(SnapshotSource::new(reader, MysqlPageBinding, request)?)),
    }
}

fn bind_plan(owner: Engine, plan: MysqlPlan) -> Result<Plan> {
    if plan.engine_id() != &owner.id() {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    Plan::new(plan.into_parts().0)
}

fn bind_lock(wait: LiveLockWait) -> LockWait {
    let LiveLockWait { session, mode, resource, object, index } = wait;
    LockWait { session, mode, resource, object, index, native: None }
}

fn bind_live(owner: Engine, reply: LiveReply) -> LiveState {
    let locks = reply.lock_waits.into_iter().map(bind_lock).collect::<Vec<_>>();
    let blocking = culprit_core::blocking::analyze_in(owner.spec(), &reply.sessions, &locks, &reply.transactions);
    let waits = reply
        .wait_counts
        .into_iter()
        .map(|(category, count)| WaitStat {
            category,
            mechanism: None,
            wait_type: None,
            wait_ms: None,
            tasks: Some(count.into()),
        })
        .collect();
    LiveState {
        finished: Default::default(),
        activity_census: None,
        session_census: None,
        notes: reply.notes,
        taken_at: reply.taken_at,
        sessions: reply.sessions,
        waits,
        session_actions: reply.session_actions,
        session_actions_note: None,
        session_action_route: None,
        blocking,
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod recipe_tests;

#[cfg(test)]
mod replay_tests;

#[cfg(test)]
mod archive_sources_tests {
    use culprit_mysql_host::native::sources::*;
    use std::collections::BTreeSet;

    #[test]
    fn archive_sources_match_provider_coverage() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_mysql_knowledge::ID).unwrap();
        let declared = culprit_core::own_policies(&owner.id()).sources.archive.iter().copied().collect::<BTreeSet<_>>();
        let mut expected = ALL.iter().map(|source| source.name).collect::<BTreeSet<_>>();
        // Galera keeps coverage in its own retained report.
        let dedicated = [GALERA.name];
        expected.retain(|source| !dedicated.contains(source));
        expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
        assert_eq!(declared, expected);
    }
}
