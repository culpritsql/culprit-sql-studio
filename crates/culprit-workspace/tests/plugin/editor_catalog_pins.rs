use super::*;
use culprit_model::{
    AuthKind, ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;

struct NoEditorCatalog;

#[async_trait]
impl culprit_workspace::ScanSource for NoEditorCatalog {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(culprit_portable_roster::engine_ids::POSTGRES)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        unreachable!("refusal precedes a probe")
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        unreachable!("refusal precedes a scan")
    }
}

impl ProviderReads for NoEditorCatalog {}

#[async_trait]
impl culprit_workspace::QuerySession for NoEditorCatalog {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        unreachable!("refusal precedes an explain")
    }
    async fn live(&self) -> Result<LiveState> {
        unreachable!("refusal precedes sampling")
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        unreachable!("the plugin declined catalog queries")
    }
}

#[async_trait]
impl Provider for NoEditorCatalog {
    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        None
    }
}

#[tokio::test]
async fn plugin_catalog_refusal_does_not_fall_back_to_the_built_in_engine_queries() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = Workspace::open_in(dir.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_provider(
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_workspace::ProviderRegistration::new(
                culprit_portable_roster::engine_ids::POSTGRES,
                Arc::new(|_, _| Ok(Box::new(NoEditorCatalog) as Box<dyn Provider>)),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                vec![],
            )
            .unwrap(),
        )
        .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "no-editor-catalog".into(),
            input: "postgres://reader@replay.invalid:5432/demo".into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();

    let error = workspace
        .execution()
        .catalog(&workspace.connections().select("no-editor-catalog").unwrap())
        .await
        .expect_err("explicit plugin refusal");
    assert_eq!(error.code, culprit_model::error::ErrorCode::Unsupported);
}
