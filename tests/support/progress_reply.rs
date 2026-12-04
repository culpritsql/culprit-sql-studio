//! A local provider reply used by the desktop and MCP progress entry tests.
use culprit_core::engine_ids;
use culprit_core::{
    AuthKind, ExplainMode, LiveState, Plan, Provider, QueryProgress, Result, ResultSet, ServerInfo, Snapshot,
    SnapshotOptions,
    telemetry::{MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus},
};
use culprit_plans::admission::{BUILTIN_PLAN_FORMATS, PlanRoster};
use culprit_workspace::{NewConnection, ProviderConstructionPolicy, ProviderRegistration, Workspace};
use std::sync::Arc;

pub const CONNECTION: &str = "progress-source";
pub const SESSION: &str = "42";

pub fn configure(workspace: Workspace, foreign_child: bool) -> Workspace {
    let at = "2026-01-01T12:00:01Z";
    let mut reply = QueryProgress::unobserved(SESSION, engine_ids::POSTGRES, at.into());
    let mut plan = PlanRoster::new(workspace.roster(), BUILTIN_PLAN_FORMATS)
        .parse(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#, None, |_, _| {})
        .unwrap();
    if foreign_child {
        plan.set_current_type_schema(Some(Box::new(MssqlCurrentTypeSchema::unavailable(
            at.into(),
            MssqlCurrentTypeSchemaStatus::Restricted,
        ))))
        .unwrap();
    }
    reply.running = Some(true);
    reply.plan = Some(plan);
    let registration = ProviderRegistration::new(
        Arc::new(move |_, _| Ok(Box::new(ProgressReply(reply.clone())))),
        ProviderConstructionPolicy::DeferredNativeWork,
        Vec::new(),
    )
    .unwrap();
    let workspace = workspace.with_provider(engine_ids::POSTGRES, registration);
    workspace
        .add_connection(NewConnection {
            name: CONNECTION.into(),
            input: "postgres://reader@example.invalid/orders".into(),
            auth: Some(AuthKind::None),
            ..Default::default()
        })
        .unwrap();
    workspace
}

struct ProgressReply(QueryProgress);

#[async_trait::async_trait]
impl Provider for ProgressReply {
    fn engine(&self) -> culprit_core::ResolvedEngine {
        culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap()
    }
    async fn probe(&self) -> Result<ServerInfo> {
        unreachable!("only progress is acquired")
    }
    async fn snapshot(&self, _: &str, _: &SnapshotOptions) -> Result<Snapshot> {
        unreachable!("only progress is acquired")
    }
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        unreachable!("the provider supplies the original plan with progress")
    }
    async fn live(&self) -> Result<LiveState> {
        unreachable!("only progress is acquired")
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        unreachable!("no statement runs")
    }
    async fn query_progress(&self, session: &str, _: bool) -> Result<QueryProgress> {
        assert_eq!(session, SESSION);
        Ok(self.0.clone())
    }
}
