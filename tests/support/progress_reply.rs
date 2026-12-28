//! A local provider reply used by the desktop and MCP progress entry tests.
use culprit_core::{LiveState, QueryProgress};
use culprit_model::{
    AuthKind, ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    plan::facts::PlanParameterContext,
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::engine_ids;
use culprit_workspace::plan_io;
use culprit_workspace::{
    NewConnection, Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration, Workspace,
};
use std::sync::Arc;

pub const CONNECTION: &str = "progress-source";
pub const SESSION: &str = "42";

pub fn configure(workspace: Workspace, foreign_child: bool) -> Workspace {
    let at = "2026-01-01T12:00:01Z";
    let mut reply = QueryProgress::unobserved(SESSION, engine_ids::POSTGRES, at.into());
    let mut plan =
        plan_io::read(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#, workspace.roster()).unwrap();
    if foreign_child {
        // Simulate a provider returning compatible wire shape with facts from another producer.
        plan.facts_mut().parameter_context = Some(PlanParameterContext {
            retrieved_from_cache: Some(false),
            parameters: Vec::new(),
            uses: Vec::new(),
            issues: Vec::new(),
        });
    }
    reply.running = Some(true);
    reply.plan = Some(plan);
    let registration = ProviderRegistration::new(
        engine_ids::POSTGRES,
        Arc::new(move |_, _| Ok(Box::new(ProgressReply(reply.clone())))),
        ProviderConstructionPolicy::DeferredNativeWork,
        Vec::new(),
    )
    .unwrap();
    let workspace = workspace.with_provider(engine_ids::POSTGRES, registration).unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: CONNECTION.into(),
            input: "postgres://reader@example.invalid/orders".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    workspace
}

struct ProgressReply(QueryProgress);

#[async_trait::async_trait]
impl culprit_workspace::ScanSource for ProgressReply {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        unreachable!("only progress is acquired")
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        unreachable!("only progress is acquired")
    }
}

#[async_trait::async_trait]
impl ProviderReads for ProgressReply {
    async fn query_progress(&self, session: &str, _: bool) -> Result<QueryProgress> {
        assert_eq!(session, SESSION);
        Ok(self.0.clone())
    }
}

#[async_trait::async_trait]
impl culprit_workspace::QuerySession for ProgressReply {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        unreachable!("the provider supplies the original plan with progress")
    }
    async fn live(&self) -> Result<LiveState> {
        unreachable!("only progress is acquired")
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        unreachable!("no statement runs")
    }
}

impl Provider for ProgressReply {}
