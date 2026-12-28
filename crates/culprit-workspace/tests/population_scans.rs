//! Batch scans acquire native inputs once, then analyze and cache exact populations after dropping that owner.
use culprit_protocol::provider_observation::ProviderReadKind;
#[cfg(feature = "collector")]
mod completed_runtime;
use async_trait::async_trait;
use culprit_core::{Check, Finding, LiveState, PopulationSnapshots, SnapshotDraft as Snapshot};
use culprit_model::reports::verification::VerifyStatus;
use culprit_model::{
    ServerInfo,
    check_evidence::CheckEvidence,
    error::{Error, Result},
    error_detail::CollectionStop,
    finding::{Category, CheckInfo},
    i18n::Message,
    identity::{DatabaseIdentity, NativeIdentity},
    interactive::ExplainMode,
    snapshot_options::SnapshotOptions,
    workload::{RuntimePopulation, RuntimePopulationCatalog},
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::SourceShutdown;
use culprit_workspace::{Provider, ProviderReads};
use culprit_workspace::{ProviderRegistration, Workspace};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

struct NativeState {
    owner: culprit_model::Engine,
    snapshots: PopulationSnapshots,
    active: AtomicUsize,
    acquisitions: AtomicUsize,
    factories: AtomicUsize,
    deadlocks: AtomicUsize,
    events: AtomicUsize,
    analyzed: Mutex<Vec<Option<NativeIdentity>>>,
    shutdown: SourceShutdown,
    block_snapshots: AtomicBool,
    snapshot_entered: tokio::sync::Notify,
}

struct NativeProvider(Arc<NativeState>);
impl Drop for NativeProvider {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}
#[async_trait]
impl culprit_workspace::ScanSource for NativeProvider {
    fn engine(&self) -> culprit_model::Engine {
        self.0.owner
    }
    fn source_shutdown(&self) -> SourceShutdown {
        self.0.shutdown
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Ok(self.0.snapshots.requested.server.clone())
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        panic!("ordinary scans must use the same bounded batch acquisition")
    }
}

#[async_trait]
impl ProviderReads for NativeProvider {
    async fn acquire_populations(
        &self,
        _: &str,
        options: &SnapshotOptions,
    ) -> Result<culprit_core::PopulationAcquisition> {
        self.0.acquisitions.fetch_add(1, Ordering::SeqCst);
        if self.0.block_snapshots.load(Ordering::SeqCst) {
            self.0.snapshot_entered.notify_one();
            return std::future::pending().await;
        }
        if let Some(selected) = &options.workload_population {
            let requested = self
                .0
                .snapshots
                .populations
                .iter()
                .find(|snapshot| {
                    snapshot.options.as_ref().and_then(|options| options.workload_population.as_ref()) == Some(selected)
                })
                .cloned()
                .ok_or_else(|| Error::invalid("unknown fixture population"))?;
            return PopulationSnapshots { requested, populations: vec![], catalog: self.0.snapshots.catalog.clone() }
                .try_into();
        }
        self.0.snapshots.clone().try_into()
    }
    async fn deadlocks_in(
        &self,
        _: f64,
        engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<culprit_model::deadlock::DeadlockReport> {
        self.0.deadlocks.fetch_add(1, Ordering::SeqCst);
        Err(engine.refused(culprit_model::Ability::Deadlocks))
    }
    async fn recorded_changes_in(
        &self,
        _: &str,
        _engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<Vec<culprit_core::ChangeEvent>> {
        self.0.events.fetch_add(1, Ordering::SeqCst);
        Ok(vec![])
    }
}

#[async_trait]
impl culprit_workspace::QuerySession for NativeProvider {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        panic!("no application SQL is executed")
    }
    async fn live(&self) -> Result<LiveState> {
        panic!("no activity reads are needed for pure population analysis")
    }
    async fn run(&self, _: &str, _: usize) -> Result<culprit_model::interactive::ResultSet> {
        panic!("population acquisition never executes application SQL")
    }
}

impl Provider for NativeProvider {}

struct OwnerCheck {
    state: Arc<NativeState>,
    roster: Arc<culprit_model::Roster>,
}
impl Check for OwnerCheck {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, _engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        CheckInfo {
            id: culprit_model::CheckId::parse("fixture.owner").expect("declared check ID"),
            title: "Native lifecycle".into(),
            category: Category::Configuration,
            engines: vec![self.state.owner.id()],
            requires: vec![],
            description: "Proves the source owner has ended".into(),
        }
    }
    fn evidence_in(&self, _: &Snapshot, _engine: culprit_model::engine_access::EngineAccess) -> CheckEvidence {
        CheckEvidence::Available
    }
    fn run_in(
        &self,
        snapshot: &Snapshot,
        engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        assert_eq!(self.state.active.load(Ordering::SeqCst), 0, "analysis must not retain a provider");
        self.state
            .analyzed
            .lock()
            .unwrap()
            .push(snapshot.workload.as_ref().and_then(|workload| workload.population.clone()));
        let owner = engine.resolved();
        let report = culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &self.roster, owner).unwrap();
        let mut finding = report.findings.into_iter().next().unwrap();
        finding.check = culprit_model::CheckId::parse("fixture.owner").expect("declared check ID");
        finding.id = culprit_model::FindingId::new(&finding.check, "shared-id").expect("fixture finding ID");
        finding.subject.kind = culprit_model::finding::SubjectKind::Query;
        // A plugin supplies its own words, without the recipes of the template finding.
        finding.facts.base.messages = Default::default();
        finding.title = match snapshot.workload.as_ref().and_then(|workload| workload.population.as_ref()) {
            Some(population) => format!("Group {} evidence", population.id),
            None => "Overview evidence".into(),
        };
        finding.fix = None;
        vec![finding]
    }
}

fn snapshots() -> PopulationSnapshots {
    snapshots_from(include_str!("../../../fixtures/mssql-demo.json"))
}

fn snapshots_from(json: &str) -> PopulationSnapshots {
    let mut requested: Snapshot = serde_json::from_str(json).unwrap();
    let owner = culprit_portable_roster::builtin_roster().require(&requested.server.engine).unwrap();
    let identity = DatabaseIdentity::server(
        owner.id(),
        &requested.server.database,
        "fixture.invalid",
        owner.spec().default_port().unwrap(),
        None,
    );
    let catalog = RuntimePopulationCatalog {
        membership: culprit_model::workload::RuntimePopulationMembership::NativeCatalog,
        source: requested.workload.as_ref().unwrap().evidence_source().into(),
        partitioned: true,
        requires_selection: true,
        populations: ["1", "7"]
            .map(|id| RuntimePopulation { identity: NativeIdentity::new(id), label: Message::from("fixture group") })
            .into(),
    };
    requested.options = Some(options());
    requested.runtime_populations = Some(catalog.clone());
    let mut workload = requested.workload.take().unwrap();
    requested.bind_identity(identity.clone());
    workload.window_start = Some("2026-11-01T00:00:00Z".into());
    workload.window_end = Some("2026-11-01T01:00:00Z".into());
    workload.window_hours = Some(1.0);
    workload.timeline = None;
    workload.population_catalog = Some(catalog.clone());
    let populations = catalog
        .populations
        .iter()
        .map(|population| {
            let mut snapshot = requested.clone();
            snapshot.options.as_mut().unwrap().workload_population = Some(population.identity.clone());
            let mut workload = workload.clone();
            workload.population = Some(population.identity.clone());
            snapshot.workload = Some(workload);
            snapshot.bind_identity(identity.clone());
            snapshot
        })
        .collect();
    PopulationSnapshots { requested, populations, catalog: Some(catalog) }
}
fn options() -> SnapshotOptions {
    SnapshotOptions::default().with_window_minutes(60).unwrap()
}

fn workspace(
    snapshots: PopulationSnapshots,
    shutdown: SourceShutdown,
) -> (tempfile::TempDir, Workspace, Arc<NativeState>) {
    let id = snapshots.requested.server.engine.clone();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap();
    let home = tempfile::tempdir().unwrap();
    let roster = Arc::new(roster);
    let workspace = Workspace::create_in(
        home.path().join("workspace"),
        roster.clone(),
        Arc::new(culprit_workspace::secrets::Memory::default()),
    )
    .unwrap();
    let (workspace, state) = install_native_provider(workspace, roster, snapshots, shutdown);
    workspace.connections().add(crate::observed::fixture_reader("shop", &id)).unwrap();
    (home, workspace, state)
}

fn install_native_provider(
    workspace: Workspace,
    roster: Arc<culprit_model::Roster>,
    snapshots: PopulationSnapshots,
    shutdown: SourceShutdown,
) -> (Workspace, Arc<NativeState>) {
    let id = snapshots.requested.server.engine.clone();
    let owner = roster.require(&id).unwrap();
    let state = Arc::new(NativeState {
        owner,
        snapshots,
        shutdown,
        block_snapshots: AtomicBool::new(false),
        snapshot_entered: tokio::sync::Notify::new(),
        active: AtomicUsize::new(0),
        acquisitions: AtomicUsize::new(0),
        factories: AtomicUsize::new(0),
        deadlocks: AtomicUsize::new(0),
        events: AtomicUsize::new(0),
        analyzed: Mutex::new(vec![]),
    });
    let source = state.clone();
    let workspace = workspace
        .with_provider(
            id.clone(),
            ProviderRegistration::new(
                id.clone(),
                Arc::new(move |_, _context| {
                    source.factories.fetch_add(1, Ordering::SeqCst);
                    source.active.fetch_add(1, Ordering::SeqCst);
                    Ok(Box::new(NativeProvider(source.clone())) as Box<dyn Provider>)
                }),
                culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
                vec![],
            )
            .unwrap(),
        )
        .unwrap()
        .with_check(Arc::new(OwnerCheck { state: state.clone(), roster }));
    (workspace, state)
}

#[tokio::test]
async fn ordinary_scan_analyzes_all_groups_once_and_keeps_the_default_cache_independent() {
    let (_home, workspace, state) = workspace(snapshots(), SourceShutdown::Quiescent);
    let report = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan("shop", &options(), operation).await
    })
    .await
    .unwrap();
    assert!(report.snapshot.workload.is_none());
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
    assert_eq!(state.deadlocks.load(Ordering::SeqCst), 1);
    assert_eq!(state.events.load(Ordering::SeqCst), 1);
    assert_eq!(*state.analyzed.lock().unwrap(), [None, Some(NativeIdentity::new("1")), Some(NativeIdentity::new("7"))]);
    let default =
        workspace.reports().latest("shop", culprit_workspace::ReportOptions::window(Some(60))).unwrap().unwrap();
    assert_eq!(default.snapshot.id, report.snapshot.id);
    let mut ids = std::collections::BTreeSet::from([report.snapshot.id.clone()]);
    for id in ["1", "7"] {
        let selected = workspace
            .reports()
            .latest(
                "shop",
                culprit_workspace::ReportOptions {
                    window_minutes: Some(60),
                    population: Some(&NativeIdentity::new(id)),
                },
            )
            .unwrap()
            .unwrap();
        assert!(ids.insert(selected.snapshot.id.clone()));
        assert_eq!(selected.snapshot.taken_at, report.snapshot.taken_at);
        assert_eq!(selected.snapshot.options.as_ref().unwrap().workload_population, Some(NativeIdentity::new(id)));
        assert_eq!(selected.snapshot.workload.as_ref().unwrap().population, Some(NativeIdentity::new(id)));
    }
    assert_eq!(workspace.reports().history("shop").unwrap().reports.len(), 3);
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1, "cache rereads cannot open a source");
}

#[tokio::test]
async fn explicit_selection_acquires_and_publishes_only_the_requested_group() {
    let (_home, workspace, state) = workspace(snapshots(), SourceShutdown::Quiescent);
    let selected = SnapshotOptions { workload_population: Some(NativeIdentity::new("7")), ..options() };
    let reports = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan_populations("shop", &selected, operation).await
    })
    .await
    .unwrap();
    assert!(reports.populations.is_empty());
    assert_eq!(reports.requested.snapshot.workload.as_ref().unwrap().population, selected.workload_population);
    assert!(workspace.reports().latest("shop", Default::default()).unwrap().is_none());
    assert!(
        workspace
            .reports()
            .latest(
                "shop",
                culprit_workspace::ReportOptions { window_minutes: None, population: Some(&NativeIdentity::new("1")) }
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(workspace.reports().history("shop").unwrap().reports.len(), 1);
    assert_eq!(*state.analyzed.lock().unwrap(), [Some(NativeIdentity::new("7"))]);
}

#[tokio::test]
async fn invalid_batch_membership_is_rejected_before_auxiliary_reads_analysis_or_persistence() {
    let mut duplicate = snapshots();
    duplicate.populations[1] = duplicate.populations[0].clone();
    let mut foreign_target = snapshots();
    let selected = &mut foreign_target.populations[1];
    selected.bind_identity(DatabaseIdentity::server(
        selected.server.engine.clone(),
        &selected.server.database,
        "different.invalid",
        1433,
        None,
    ));
    for batch in [duplicate, foreign_target] {
        let (_home, workspace, state) = workspace(batch, SourceShutdown::Quiescent);
        let error = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace.scan_populations("shop", &options(), operation).await
        })
        .await
        .unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
        assert_eq!(state.deadlocks.load(Ordering::SeqCst), 0);
        assert_eq!(state.events.load(Ordering::SeqCst), 0);
        assert!(state.analyzed.lock().unwrap().is_empty());
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn foreign_population_owner_is_rejected_before_auxiliary_reads_or_publication() {
    let mut batch = snapshots();
    let mut foreign: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
    foreign.options = batch.populations[1].options.clone();
    batch.populations[1] = foreign;
    let (_home, workspace, state) = workspace(batch, SourceShutdown::Quiescent);
    let error = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan_populations("shop", &options(), operation).await
    })
    .await
    .unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
    assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
    assert_eq!(state.deadlocks.load(Ordering::SeqCst), 0);
    assert_eq!(state.events.load(Ordering::SeqCst), 0);
    assert!(state.analyzed.lock().unwrap().is_empty());
    assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unconfirmed_native_shutdown_cannot_publish_any_population() {
    let (_home, workspace, state) = workspace(snapshots(), SourceShutdown::Unconfirmed);
    let error = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan_populations("shop", &options(), operation).await
    })
    .await
    .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert!(state.analyzed.lock().unwrap().is_empty());
    assert!(workspace.reports().latest("shop", Default::default()).unwrap().is_none());
    assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn redacted_verification_preserves_selected_finding_links_and_withholds_unknown_selectors() {
    use culprit_workspace::presentation::disclosure;

    let (_home, workspace, state) = workspace(snapshots(), SourceShutdown::Quiescent);
    let reports = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan_populations("shop", &options(), operation).await
    })
    .await
    .unwrap();
    let selected = &reports.populations[0];
    let admitted = culprit_workspace::resolve_report(selected, workspace.roster()).unwrap();
    let published = disclosure::report(&admitted).unwrap();
    let (original, public) = selected
        .findings
        .iter()
        .zip(&published.findings)
        .find(|(finding, _)| finding.subject.kind == culprit_model::finding::SubjectKind::Table)
        .expect("the selected scan has a finding on a table");
    assert_eq!(original.id, public.id);

    let unknown = "fixture.owner:private-unknown-selector";
    let targets = [public.id.to_string(), unknown.into()];
    let options = culprit_workspace::VerifyOptions { report_id: Some(&selected.snapshot.id), finding_ids: &targets };
    let verified = workspace.verify_redacted("shop", options).await.unwrap();
    assert_eq!(verified.findings.len(), 2);
    assert_eq!(verified.findings[0].status, VerifyStatus::StillPresent);
    assert_eq!(verified.findings[0].id, public.id.as_str());
    assert_eq!(verified.findings[1].status, VerifyStatus::Unknown);
    assert_eq!(verified.findings[1].id, "[unknown]");
    let json = serde_json::to_string(&verified).unwrap();
    assert!(!json.contains(unknown));
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_verification_names_the_scan_and_the_finding_of_a_baseline_saved_without_stamps() {
    use culprit_workspace::presentation::disclosure;

    let (_home, workspace, _) = workspace(snapshots(), SourceShutdown::Quiescent);
    let reports = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan_populations("shop", &options(), operation).await
    })
    .await
    .unwrap();
    let selected = &reports.populations[0];
    let path = workspace.reports().directory("shop").unwrap();
    culprit_workspace::reports::save(&path, selected).unwrap();
    let detached = workspace.reports().at("shop", &selected.snapshot.id).unwrap();
    let published =
        disclosure::report(&culprit_workspace::resolve_report(&detached, workspace.roster()).unwrap()).unwrap();
    let finding = published.findings[0].id.to_string();
    let options = culprit_workspace::VerifyOptions {
        report_id: Some(&selected.snapshot.id),
        finding_ids: std::slice::from_ref(&finding),
    };
    let verified = workspace.verify_redacted("shop", options).await.unwrap();
    assert_eq!(verified.before_report_id.as_deref(), Some(selected.snapshot.id.as_str()));
    assert_eq!(verified.findings[0].status, VerifyStatus::StillPresent);
    assert_eq!(verified.findings[0].id, finding);
}

#[tokio::test]
async fn exact_report_actions_cannot_export_or_verify_the_default_view_with_the_same_finding_id() {
    use culprit_workspace::export::{ExportFormat, ExportOptions};
    let (_home, workspace, state) = workspace(snapshots(), SourceShutdown::Quiescent);
    let reports = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan_populations("shop", &options(), operation).await
    })
    .await
    .unwrap();
    let selected = reports
        .populations
        .iter()
        .find(|report| report.snapshot.options.as_ref().unwrap().workload_population == Some(NativeIdentity::new("7")))
        .unwrap();
    let id = "fixture.owner:shared-id".to_owned();
    let exported = workspace
        .reports()
        .export_finding(
            "shop",
            culprit_workspace::ReportTarget::Exact(&selected.snapshot.id),
            &id,
            ExportFormat::Markdown,
            &ExportOptions::default(),
        )
        .unwrap();
    assert!(exported.contents.starts_with("## …\n"), "the plugin's title has no recipe: {}", exported.contents);
    assert!(!exported.contents.contains("evidence"));
    assert!(!exported.contents.contains("Overview evidence"));
    let granted = workspace
        .reports()
        .export_finding(
            "shop",
            culprit_workspace::ReportTarget::Exact(&selected.snapshot.id),
            &id,
            ExportFormat::Markdown,
            &ExportOptions::for_local_reader(),
        )
        .unwrap();
    assert!(granted.contents.contains("Group 7 evidence"));
    assert!(!granted.contents.contains("Overview evidence"));
    assert!(
        workspace
            .reports()
            .export_finding(
                "shop",
                culprit_workspace::ReportTarget::Exact("missing"),
                &id,
                ExportFormat::Markdown,
                &ExportOptions::default()
            )
            .is_err()
    );
    let verified = workspace
        .verify("shop", culprit_workspace::VerifyOptions { report_id: Some(&selected.snapshot.id), finding_ids: &[id] })
        .await
        .unwrap();
    assert_eq!(verified.before_report_id.as_deref(), Some(selected.snapshot.id.as_str()));
    let exact_after = workspace.reports().at("shop", verified.after_report_id.as_deref().unwrap()).unwrap();
    assert_eq!(exact_after.snapshot.workload.as_ref().unwrap().population, Some(NativeIdentity::new("7")));
    assert_eq!(verified.findings[0].title, "Group 7 evidence");
    let after = workspace
        .reports()
        .latest(
            "shop",
            culprit_workspace::ReportOptions { window_minutes: Some(60), population: Some(&NativeIdentity::new("7")) },
        )
        .unwrap()
        .unwrap();
    assert_eq!(after.snapshot.workload.as_ref().unwrap().population, Some(NativeIdentity::new("7")));
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 2);
    assert_eq!(
        workspace
            .reports()
            .latest("shop", culprit_workspace::ReportOptions::window(Some(60)))
            .unwrap()
            .unwrap()
            .snapshot
            .id,
        reports.requested.snapshot.id
    );
}

#[tokio::test]
async fn displayed_and_named_reads_share_the_same_population_and_reject_a_reused_alias() {
    use culprit_workspace::{
        ReportOptions, ReportTarget,
        export::{ExportFormat, ExportOptions},
    };

    let (_home, workspace, _) = workspace(snapshots(), SourceShutdown::Quiescent);
    crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace.scan_populations("shop", &options(), operation).await
    })
    .await
    .unwrap();
    let connections = workspace.connections();
    let shown = connections.get("shop").unwrap();
    let binding = connections.displayed("shop", &shown.preference_scope).unwrap();
    let displayed = workspace.selected_report(&binding).unwrap();
    let population = NativeIdentity::new("7");
    let selection = ReportOptions { window_minutes: Some(60), population: Some(&population) };
    let reports = workspace.reports();
    let report = reports.latest("shop", selection).unwrap().unwrap();
    let report_id = &report.snapshot.id;
    let id = "fixture.owner:shared-id";
    let options = ExportOptions::for_local_reader();
    let export = |target| displayed.export_finding(target, id, ExportFormat::Markdown, &options);
    for target in [ReportTarget::Latest(selection), ReportTarget::Exact(report_id)] {
        let captured = export(target).unwrap();
        assert!(captured.contents.contains("Group 7 evidence"));
        assert!(!captured.contents.contains("Overview evidence"));
        let named = reports.index_advice("shop", target).unwrap();
        let pinned = displayed.index_advice(target).unwrap();
        assert_eq!(serde_json::to_value(named).unwrap(), serde_json::to_value(pinned).unwrap());
        assert_eq!(
            serde_json::to_value(reports.waits("shop", target).unwrap()).unwrap(),
            serde_json::to_value(displayed.waits(target).unwrap()).unwrap()
        );
    }
    assert_eq!(displayed.finding_brief(report_id, id).unwrap(), reports.finding_brief("shop", report_id, id).unwrap());

    connections.rename("shop", "previous").unwrap();
    connections.add(crate::observed::fixture_reader("shop", &shown.engine)).unwrap();
    let exact = ReportTarget::Exact(report_id);
    assert!(export(exact).is_err());
    assert!(displayed.index_advice(exact).is_err());
    assert!(displayed.waits(exact).is_err());
    assert!(displayed.finding_brief(report_id, id).is_err());
}

#[tokio::test]
async fn a_failed_explicit_group_cannot_borrow_an_application_logs_unpartitioned_timings() {
    let mut batch = snapshots();
    batch.populations[1].workload = None;
    let (home, workspace, _) = workspace(batch, SourceShutdown::Quiescent);
    let selected = SnapshotOptions { workload_population: Some(NativeIdentity::new("7")), ..options() };
    let missing_log = home.path().join("must-not-be-opened.jsonl");
    let report = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan(
                "shop",
                culprit_workspace::ScanRequest { options: &selected, query_log: Some(&missing_log) },
                operation,
            )
            .await
    })
    .await
    .unwrap();
    assert!(report.snapshot.workload.is_none());
    assert!(!report.snapshot.sources.iter().any(|source| source.source == "query log"));
}

#[tokio::test]
async fn a_selected_or_automatic_group_cannot_borrow_another_connections_last_actual_execution() {
    for automatic in [false, true] {
        let mut batch = snapshots();
        if automatic {
            let mut selected = batch.populations.pop().unwrap();
            batch.catalog.as_mut().unwrap().populations.retain(|population| population.identity.id == "7");
            batch.catalog.as_mut().unwrap().requires_selection = false;
            selected.runtime_populations = batch.catalog.clone();
            selected.workload.as_mut().unwrap().population_catalog = batch.catalog.clone();
            batch.requested = selected.clone();
            batch.requested.options.as_mut().unwrap().workload_population = None;
            batch.populations = vec![selected];
        }
        let (_home, workspace, state) = workspace(batch, SourceShutdown::Quiescent);
        let reports = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace.scan_populations("shop", &options(), operation).await
        })
        .await
        .unwrap();
        let report = if automatic { reports.requested } else { reports.populations.into_iter().last().unwrap() };
        assert_eq!(state.factories.load(Ordering::SeqCst), 1, "one scan provider");
        let query = &report.snapshot.workload.as_ref().unwrap().queries[0];
        let error = workspace
            .execution()
            .last_actual_plan(
                "shop",
                culprit_workspace::QueryPlanRequest {
                    query_id: &query.id,
                    plan_id: query.plan_id.as_deref(),
                    report_id: Some(&report.snapshot.id),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::Unsupported);
        assert!(matches!(
            error.detail,
            Some(culprit_model::error::ErrorDetail::ActualPlanExecutionPopulationUnverified)
        ));
        assert_eq!(state.factories.load(Ordering::SeqCst), 1, "a refused lookup opens no provider");
    }
}
