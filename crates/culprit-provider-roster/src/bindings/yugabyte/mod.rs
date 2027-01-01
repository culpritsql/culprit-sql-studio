//! Bind settled Yugabyte operations and owner-native plans at provider registration.
use crate::yugabyte::interactive::{bind_plan, bind_progress, bind_sessions};
use crate::{BuiltinSafety, ProviderDeclaration, TelemetryProvider, TelemetryRequest};
use culprit_core::{LiveState, SnapshotAcquisition};
use culprit_model::{Engine, error::Result, interactive::ResultSet, snapshot_options::SnapshotOptions};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_yugabyte_host::native::component_version;
use std::sync::Arc;

use culprit_yugabyte_host::YugabyteHost;

pub fn declaration() -> ProviderDeclaration {
    YugabyteBinding::declaration(
        recipes::declarations(),
        Some(BuiltinSafety { component: component_version(), verifier: Arc::new(builtin_safety::verify) }),
        None,
    )
}

impl crate::adapter::Projection for YugabyteHost {
    const SCAN_BUDGET: Self::ScanBudget = ();

    fn snapshot(input: Self::Acquisition, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        snapshot::bind(input, options)
    }

    fn plan(_: Engine, input: Self::Plan) -> Result<Plan> {
        bind_plan(input)
    }

    fn sessions(owner: Engine, input: Self::Live) -> Result<LiveState> {
        Ok(bind_sessions(owner, input))
    }
}

type YugabyteBinding = crate::adapter::Adapter<YugabyteHost>;

#[async_trait::async_trait]
impl crate::ProviderReads for YugabyteBinding {
    async fn stored_plan(&self, query_id: &str, plan_id: &str) -> Result<Option<Plan>> {
        self.0.stored_plan(query_id, plan_id).await?.map(bind_plan).transpose()
    }
    async fn wait_sample(&self, seconds: u32) -> Result<culprit_core::WaitSample> {
        self.0.wait_sample(seconds).await.map(culprit_model::waits::WaitSample::for_display)
    }
    async fn query_progress(&self, id: &str, with_plan: bool) -> Result<culprit_core::QueryProgress> {
        self.0.query_progress(id, with_plan).await.map(bind_progress)
    }
}

#[async_trait::async_trait]
impl crate::Provider for YugabyteBinding {
    fn as_telemetry(&self) -> Option<&dyn crate::TelemetryProvider> {
        Some(self)
    }
    async fn explain_hypothetical(&self, sql: &str, indexes: &[String]) -> Result<Plan> {
        bind_plan(self.0.explain_hypothetical(sql, indexes).await?)
    }
    async fn explain_recorded(&self, statement: culprit_protocol::RecordedStatement<'_>) -> Result<Plan> {
        bind_plan(self.0.explain_recorded(statement).await?)
    }

    async fn execute(&self, sql: &str, limit: usize) -> Result<ResultSet> {
        self.0.execute(sql, limit).await
    }

    async fn interrupt_session(
        &self,
        target: &culprit_protocol::SessionActionTarget,
        action: culprit_model::SessionAction,
    ) -> Result<culprit_protocol::SessionActionOutcome> {
        self.0.interrupt_session(target, action).await
    }
}

/// For the tests of other packages. The boundary guard keeps it out of every program.
#[cfg(feature = "test-support")]
pub mod test_support {
    pub use crate::yugabyte::captures::bind_yugabyte_activity;
}

mod builtin_safety;
mod captures;
mod interactive;
mod recipes;
mod snapshot;

#[async_trait::async_trait]
impl TelemetryProvider for YugabyteBinding {
    fn journal_sessions(&self, journal: std::sync::Arc<dyn culprit_protocol::lost_read::SessionJournal>) {
        self.0.journal_sessions(journal);
    }
    fn remember_statements(&self, seen: std::sync::Arc<dyn culprit_protocol::query_definitions::seen::SeenStatements>) {
        self.0.remember_statements(seen);
    }
    async fn check_lost_read(
        &self,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        self.0.lost_read(sessions).await
    }
    fn telemetry_source(&self, input: TelemetryRequest<'_>) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
        match input {
            TelemetryRequest::Ordinary(request) => recipes::open(&self.0, request),
            TelemetryRequest::Profiled { request, profile } => recipes::open_approved(&self.0, request, profile),
        }
    }
}

#[cfg(test)]
mod focus_fixture;
#[cfg(test)]
mod idle_blocker;
#[cfg(test)]
mod maintenance_progress;
#[cfg(test)]
mod node_work_tests;
#[cfg(test)]
mod played;
#[cfg(test)]
mod progress_source;
#[cfg(test)]
mod real_server;
