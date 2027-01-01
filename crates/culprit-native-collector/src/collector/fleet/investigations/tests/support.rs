//! Sealed synthetic evidence for planner and runtime admission tests; it is never a production cost qualification.

use crate::capture_fixtures::mssql_test_ext::{
    ActivityWaitFocusResult, MssqlDiagnosticFocus, MssqlPrerequisite, PageWaitObservation,
};
use crate::collector::{fleet::UnsettledReads, outbox::UnsettledCapture};

use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::SnapshotInput;
use culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS;
use culprit_mssql::request_work::page_waits::{
    PageReadOnce, PageWaitAddress, PageWaitRecheck, PageWaitRelation, PageWaitRequestState, PageWaitResolution,
};
use culprit_mssql::resources::pool::is_mssql_pool_shared_target;
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::activity::AskedChain;
use culprit_protocol::recipes::{Asks, RecipeSubject, Trigger};

use super::super::{
    RouteBindings,
    planning::{PreparedInvestigation, Questions, prepare},
};
use crate::capture_fixtures::investigations::{investigation_cost_record, investigation_fixture};
use crate::collector::capture::{ReadAdmission, SourceFactory, collect_diagnosed};
use crate::collector::diagnostics::DiagnosticPolicies;
use crate::collector::diagnostics::drain_pending;
use crate::collector::fleet::FleetBackend;
use crate::collector::fleet::FleetCaptureOutcome;
use crate::collector::fleet::FleetJournal;
use crate::collector::fleet::FleetMetadataResult;
use crate::collector::fleet::FleetSourceAdmission;
use crate::collector::outbox::Outbox;
use culprit_admission::SourceGate;
use culprit_collector::failing::Stage;
use culprit_core::read_adapter::FrozenObservation;
use culprit_core::telemetry::*;
use culprit_evidence::delivery::mutations::Fence;
use culprit_model::ComponentVersion;
use culprit_model::MeasurementScope;
use culprit_model::Result;
use culprit_model::{
    CaptureIdentity,
    coverage::StateSourceCoverage,
    error_detail::{CollectionStop, DeliveryProblem},
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
    time::SourceContinuity,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mysql_knowledge::{facts::MysqlFact, source_question::MysqlQuestion};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, DiagnosisRefusal, DiagnosticEvidenceRef,
    EventHistoryDescription, OutboxLimits, SourcePartition, SourceShutdown, SourceWorkState,
    collector_fleet::{ActivityPolicy, DiagnosticAttemptReceipt, IntervalDiscoveryPage, IntervalDiscoveryRequest},
};
use culprit_read::{FrozenSource, ObservationReader};
use culprit_yugabyte_knowledge::source_question::YugabyteQuestion;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub(in crate::collector::fleet::investigations) struct Frame {
    pub(in crate::collector::fleet::investigations) source: CollectionDescription,
    pub(in crate::collector::fleet::investigations) records: Vec<TelemetryRecord>,
}
#[derive(Default)]
pub(in crate::collector::fleet::investigations) struct NativeCalls {
    pub opened: AtomicUsize,
    pub observed: AtomicUsize,
    pub verified: AtomicUsize,
    pub closed: AtomicUsize,
    pub captured: AtomicUsize,
}
struct Factory<'a> {
    frame: Frame,
    start: Option<&'a ReadAdmission<'a>>,
    intent: Option<DiagnosticInvestigationIntent>,
    calls: Arc<NativeCalls>,
    failure: Option<CollectionStop>,
    refusal: Option<culprit_model::ErrorCode>,
    /// What happens after the admission was saved.
    while_signing_in: Option<(&'a Backend, Meanwhile, &'a CancellationToken)>,
}
impl Factory<'_> {
    fn manual(frame: Frame) -> Self {
        let while_signing_in = None;
        Self { frame, start: None, intent: None, calls: Arc::default(), failure: None, refusal: None, while_signing_in }
    }
}
struct Reader {
    frame: Frame,
    queries: u32,
    calls: Arc<NativeCalls>,
    failure: Option<CollectionStop>,
}
#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for Factory<'_> {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<dyn crate::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>
    {
        crate::collector::capture::test_capture_admission()
    }

    fn admission(&self) -> Option<&ReadAdmission<'_>> {
        self.start
    }
    fn investigation_intent(&self) -> Option<&DiagnosticInvestigationIntent> {
        self.intent.as_ref()
    }
    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        if let Some((backend, meanwhile, cancellation)) = self.while_signing_in {
            backend.happens(meanwhile, cancellation).await;
        }
        self.calls.opened.fetch_add(1, Ordering::SeqCst);
        if self.refusal == Some(culprit_model::ErrorCode::Unsupported) {
            return Err(unapproved_release().into_error());
        }
        if let Some(code) = self.refusal {
            let refused = culprit_model::Error::new(code, "fixture refusal");
            return Err(culprit_read::name_missing_right(refused, FIXTURE_RIGHTS));
        }
        Ok(Box::new(FrozenSource::new(
            Reader { frame: self.frame.clone(), queries: 0, calls: self.calls.clone(), failure: self.failure },
            request,
        )?))
    }
}
#[async_trait::async_trait]
impl ObservationReader<BuiltinCaptureFiles> for Reader {
    async fn observe(&mut self, _: &CollectionRequest) -> Result<FrozenObservation> {
        self.queries += 1;
        self.calls.observed.fetch_add(1, Ordering::SeqCst);
        if let Some(failure) = self.failure {
            let is_busy = failure == CollectionStop::Pressure;
            return Err(if is_busy { too_busy().refusal() } else { failure.error() });
        }
        Ok(FrozenObservation { description: self.frame.source.clone(), records: self.frame.records.clone() })
    }
    async fn verify(&mut self, source: &CollectionDescription) -> Result<bool> {
        self.queries += 1;
        self.calls.verified.fetch_add(1, Ordering::SeqCst);
        Ok(*source == self.frame.source)
    }
    fn query_count(&self) -> u32 {
        self.queries
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        None
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.calls.closed.fetch_add(1, Ordering::SeqCst);
        if self.failure == Some(CollectionStop::CancellationUnconfirmed) {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        }
    }
}

/// The futures of many incidents together are too large for the stack of a test.
pub(in crate::collector::fleet::investigations) use culprit_protocol::boxed;

/// Another saved connection to the same database. Its login may ask no question.
pub(in crate::collector::fleet::investigations) const WITHOUT_RECIPES: &str = "without-recipes";

/// What happens while a question is prepared, or between its admission and its first statement.
#[derive(Clone, Copy, Debug)]
pub(in crate::collector::fleet::investigations) enum Meanwhile {
    SecondsPass(u64),
    RouteChanges,
    PermissionEnds,
    BudgetShrinks,
    ShutdownBegins,
}

pub(in crate::collector::fleet::investigations) struct Backend {
    /// Before the question asks for its admission.
    pub(in crate::collector::fleet::investigations) meanwhile: Option<Meanwhile>,
    pub(in crate::collector::fleet::investigations) while_signing_in: Option<Meanwhile>,
    pub(in crate::collector::fleet::investigations) revoked: AtomicBool,
    pub(in crate::collector::fleet::investigations) shrunk: AtomicBool,
    pub(in crate::collector::fleet::investigations) recipe: RecipeDescriptor,
    pub(in crate::collector::fleet::investigations) additional_recipes: Vec<RecipeDescriptor>,
    /// The engine declares that nothing on the server says more about an incident.
    pub(in crate::collector::fleet::investigations) is_whole_story: bool,
    /// The catalog was valid when the run began, and isn't any more.
    pub(in crate::collector::fleet::investigations) loses_catalog: Option<AtomicBool>,
    pub(in crate::collector::fleet::investigations) component: ComponentVersion,
    pub(in crate::collector::fleet::investigations) revision: String,
    pub(in crate::collector::fleet::investigations) verified: AtomicUsize,
    pub(in crate::collector::fleet::investigations) builtin_verified: AtomicUsize,
    pub(in crate::collector::fleet::investigations) followup_budget: Option<CollectionBudget>,
    pub(in crate::collector::fleet::investigations) components: AtomicUsize,
    pub(in crate::collector::fleet::investigations) accept: bool,
    pub(in crate::collector::fleet::investigations) fail: bool,
    pub(in crate::collector::fleet::investigations) cancel: Option<CancellationToken>,
    pub(in crate::collector::fleet::investigations) changed: AtomicBool,
    pub(in crate::collector::fleet::investigations) route_error: Option<culprit_model::Error>,
    /// The identity of the saved connection. Every poll is sealed with "saved-source".
    pub(in crate::collector::fleet::investigations) saved_connection: Option<&'static str>,
    pub(in crate::collector::fleet::investigations) preflight_error: Option<culprit_model::Error>,
    pub(in crate::collector::fleet::investigations) activity: Frame,
    pub(in crate::collector::fleet::investigations) shared: Option<Frame>,
    pub(in crate::collector::fleet::investigations) current_work: Option<Frame>,
    pub(in crate::collector::fleet::investigations) source_read_result: Option<Frame>,
    pub(in crate::collector::fleet::investigations) compiler_gateways: Option<Vec<culprit_core::Observation>>,
    pub(in crate::collector::fleet::investigations) page_tasks: Option<Frame>,
    pub(in crate::collector::fleet::investigations) focus_request: PageWaitRequestState,
    pub(in crate::collector::fleet::investigations) focus_resolution: Option<PageWaitResolution>,
    pub(in crate::collector::fleet::investigations) focus_failure: Option<CollectionStop>,
    pub(in crate::collector::fleet::investigations) focus_refusal: Option<culprit_model::ErrorCode>,
    /// What a faulty provider changes in what it returns for a question.
    pub(in crate::collector::fleet::investigations) mixes_up: Option<fn(&mut CollectionManifest)>,
    /// What turns out to be damaged as soon as such a read has ended.
    pub(in crate::collector::fleet::investigations) spoils: Option<Spoiled>,
    pub(in crate::collector::fleet::investigations) calls: Arc<NativeCalls>,
}
/// The capture that goes into quarantine while the run still needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::collector::fleet::investigations) enum Spoiled {
    /// Each poll, before its diagnosis.
    Poll,
    /// The answer to a question, before its diagnosis.
    Answer,
    /// The poll that a question was asked about, once it is answered.
    AskedAbout,
}
pub(in crate::collector::fleet::investigations) const SPOILED: &str = "fixture.capture.spoiled";

impl Backend {
    async fn spoil(
        &self,
        outbox: &Outbox,
        own: &CaptureIdentity,
        question: Option<&DiagnosticInvestigationIntent>,
    ) -> Result<()> {
        let spoiled = match (self.spoils, question) {
            (Some(Spoiled::Poll), None) | (Some(Spoiled::Answer), Some(_)) => own,
            (Some(Spoiled::AskedAbout), Some(question)) => &question.focus.parent().capture,
            _ => return Ok(()),
        };
        let rule = serde_json::from_value(SPOILED.into()).unwrap();
        outbox.delivery().quarantine_archive(&spoiled.observation_id, Some(rule)).await
    }

    async fn happens(&self, meanwhile: Meanwhile, cancellation: &CancellationToken) {
        match meanwhile {
            Meanwhile::SecondsPass(seconds) => tokio::time::sleep(Duration::from_secs(seconds)).await,
            Meanwhile::RouteChanges => self.changed.store(true, Ordering::SeqCst),
            Meanwhile::PermissionEnds => self.revoked.store(true, Ordering::SeqCst),
            Meanwhile::BudgetShrinks => self.shrunk.store(true, Ordering::SeqCst),
            Meanwhile::ShutdownBegins => cancellation.cancel(),
        }
    }
}
/// Nothing that happened to a question may be missing in its incident. A lost change only counts, so nothing else shows it.
pub(in crate::collector::fleet::investigations) fn assert_no_lost_change(outbox: &Outbox) {
    let is_lost = |(_, refusal): &(String, DiagnosisRefusal)| matches!(refusal, DiagnosisRefusal::Incident { .. });
    let lost = outbox.delivery().newest_refusals().into_keys().filter(is_lost).collect::<Vec<_>>();
    assert!(lost.is_empty(), "an incident couldn't take what happened to its question: {lost:?}");
}
/// The questions that failed since the last look, for a reason that nobody planned for. Each of them rests now.
pub(in crate::collector::fleet::investigations) fn failed_questions(outbox: &Outbox) -> usize {
    let told = outbox.records().take_untold();
    assert!(told.iter().all(|failed| failed.stage == Stage::Questions && !failed.given_up), "{told:?}");
    told.len()
}
#[async_trait::async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Backend {
    fn saved_connection(&self, _: &str) -> Result<Option<String>> {
        Ok(self.saved_connection.map(str::to_owned))
    }
    async fn check_lost_read(&self, _: &str) -> culprit_protocol::lost_read::ReadEnd {
        culprit_protocol::lost_read::ReadEnd::Ended
    }
    async fn end_lost_read(&self, _: &str, _: &culprit_protocol::lost_read::RecordedSessions) -> bool {
        true
    }
    async fn unsettled_reads(&self, _: &[UnsettledCapture]) -> Result<UnsettledReads> {
        Ok(UnsettledReads::default())
    }
    fn validate_target(&self, _: &str) -> Result<()> {
        Ok(())
    }
    fn telemetry_recipes(&self, connection: &str) -> Result<Vec<RecipeDescriptor>> {
        if connection == WITHOUT_RECIPES {
            return Ok(vec![]);
        }
        let mut recipe = self.recipe.clone();
        if self.loses_catalog.as_ref().is_some_and(|began| began.swap(true, Ordering::SeqCst)) {
            recipe.version = 0;
        }
        Ok(std::iter::once(recipe).chain(self.additional_recipes.iter().cloned()).collect())
    }
    /// These tests make up the names of their reads, so no engine declares them.
    fn asks(&self, _: &str, _: Trigger) -> Result<Asks> {
        if self.is_whole_story {
            return Ok(Asks::OwnReport);
        }
        let recipes = std::iter::once(&self.recipe).chain(&self.additional_recipes);
        let names: Vec<&str> = recipes.map(|recipe| &*recipe.id.clone().leak()).collect();
        Ok(Asks::Reads(names.leak()))
    }
    fn route_revision(&self, _: &str) -> Result<Option<String>> {
        if let Some(error) = &self.route_error {
            return Err(error.clone());
        }
        Ok(Some(if self.changed.load(Ordering::SeqCst) { digest(b"changed-route") } else { self.revision.clone() }))
    }
    fn investigation_budget(
        &self,
        _: &str,
        _: &CollectionSubject,
        _: TelemetryCollection,
    ) -> Result<Option<CollectionBudget>> {
        if self.shrunk.load(Ordering::SeqCst) {
            let budget = CollectionBudget::default();
            return Ok(Some(CollectionBudget { total_timeout_ms: budget.total_timeout_ms / 2, ..budget }));
        }
        Ok(self.followup_budget.clone())
    }
    fn verify_builtin_safety(&self, _: &str, policy: &BuiltinRecipeSafety) -> Result<bool> {
        self.builtin_verified.fetch_add(1, Ordering::SeqCst);
        if let Some(cancellation) = &self.cancel {
            cancellation.cancel();
        }
        if self.fail {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(self.accept
            && !self.revoked.load(Ordering::SeqCst)
            && policy.matches_recipe(&self.recipe)
            && matches!(&self.recipe.admission, RecipeAdmission::BuiltinSafety(selected) if selected.as_ref() == policy))
    }
    fn qualification_component(&self, _: &str) -> Result<Option<ComponentVersion>> {
        self.components.fetch_add(1, Ordering::SeqCst);
        Ok(Some(self.component.clone()))
    }
    fn verify_cost(
        &self,
        _: &str,
        receipt: &RecipeCostReceipt,
        source: &CollectionDescription,
        row: &ExportedRecord,
    ) -> Result<bool> {
        self.verified.fetch_add(1, Ordering::SeqCst);
        let measured_for = receipt.scope.target();
        // The harness measures the question of a pool in a database.
        if !is_mssql_pool_shared_target(&measured_for) {
            assert_eq!(source.target, measured_for, "cost proof belongs to the selected execution resource");
        }
        assert_eq!(
            DiagnosticEvidenceRef::from_export(
                source,
                &receipt.evidence.manifest_sha256,
                row,
                receipt.evidence.row_ordinal
            )?,
            receipt.evidence
        );
        if let Some(cancel) = &self.cancel {
            cancel.cancel();
        }
        if self.fail {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(self.accept && !self.revoked.load(Ordering::SeqCst))
    }
    async fn discover(
        &self,
        _: &str,
        _: &IntervalDiscoveryRequest,
        _: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        panic!("planning must never discover a native source")
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let gate = SourceGate::default();
        let mut source_work = SourceWorkState::NotStarted;
        let mut attempt = None;
        let mut diagnostic = None;
        let result = async {
            assert_eq!(connection, "saved-source");
            assert_eq!(admission.route_revision.as_deref(), Some(self.revision.as_str()));
            if admission.investigation.is_some()
                && let Some(error) = &self.preflight_error
            {
                return Err(error.clone());
            }
            let frame = match &request.selection {
                CollectionSelection::Activity { focus: None, .. } => {
                    assert!(admission.investigation.is_none());
                    self.activity.clone()
                }
                CollectionSelection::Activity { focus: Some(_), .. } => {
                    let intent = admission.investigation.as_ref().expect("only an incident asks about a chain");
                    assert_eq!(intent.selection().unwrap(), request.selection);
                    assert_eq!(intent.qualification.budget(), &request.budget);
                    let fails = self.focus_failure.is_some() || self.focus_refusal.is_some();
                    assert!(fails, "this server only plays a read that fails");
                    self.activity.clone()
                }
                CollectionSelection::DeadlockHistory { from, until, .. } => {
                    let mut source = self.activity.source.clone();
                    source.observation = SourceObservation::event_history(EventHistoryDescription {
                        from: from.clone(),
                        until: until.clone(),
                        observed_at: until.clone(),
                        retained_from: None,
                        history_complete: false,
                        read_until: None,
                        next: None,
                        unavailable_error: None,
                    });
                    Frame { source, records: Vec::new() }
                }
                CollectionSelection::Snapshot {
                    dataset:
                        SnapshotDataset::Cleanup
                        | SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
                    input: None,
                } if self.activity.source.observation.collection() == request.collection() =>
                {
                    assert!(admission.investigation.is_none());
                    self.activity.clone()
                }
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::BlockingStatements)),
                    input: Some(SnapshotInput::Focused {
                        focus: SnapshotSelectionFocus::RequestAmongOthers { focus, others },
                        partition: None,
                    }),
                } => {
                    let intent = admission.investigation.as_ref().expect("only a wait asks for participant statements");
                    assert_eq!(intent.selection().unwrap(), request.selection);
                    assert_eq!(intent.qualification.budget(), &request.budget);
                    super::chain::statements::answer(focus, others)
                }
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                    input:
                        Some(SnapshotInput::Focused {
                            focus: SnapshotSelectionFocus::Wait { focus, waiters },
                            partition: None,
                        }),
                } => {
                    let intent =
                        admission.investigation.as_ref().expect("automatic focus must retain its admitted intent");
                    assert_eq!(intent.selection().unwrap(), request.selection);
                    assert_eq!(intent.qualification.budget(), &request.budget);
                    let frame = if self.focus_resolution == Some(PageWaitResolution::ObservedAtBothBounds) {
                        super::page_writers::mapped_frame(focus)
                    } else {
                        focused_frame(focus.as_ref().clone(), self.focus_request, self.focus_resolution)
                    };
                    knows_no_text(frame, waiters.as_ref())
                }
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                    input: Some(SnapshotInput::Target(target)),
                } => {
                    let culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::mssql_test_ext::MssqlFact::PageWaitTasksSelection { activity, original_context, .. },
                    ) = target.as_ref()
                    else {
                        panic!("unexpected PageWaitTargets target selection")
                    };
                    let intent =
                        admission.investigation.as_ref().expect("paired population retains its exact original trigger");
                    assert_eq!(intent.selection().unwrap(), request.selection);
                    assert_eq!(intent.qualification.budget(), &request.budget);
                    self.page_tasks.clone().unwrap_or_else(|| {
                        super::page_tasks::population_frame(activity, original_context, &self.activity)
                    })
                }
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageTaskHolders)),
                    input: Some(SnapshotInput::Target(target)),
                } => {
                    let culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::mssql_test_ext::MssqlFact::PageTaskHoldersSelection(focus),
                    ) = target.as_ref()
                    else {
                        panic!("unexpected PageTaskHolders target selection")
                    };
                    let intent = admission
                        .investigation
                        .as_ref()
                        .expect("task-holder work retains both exact original receipts");
                    assert_eq!(intent.selection().unwrap(), request.selection);
                    assert_eq!(intent.qualification.budget(), &request.budget);
                    super::page_task_holders::focused_frame(focus)
                }
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitWriters)),
                    input: Some(SnapshotInput::Target(target)),
                } => {
                    let culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::mssql_test_ext::MssqlFact::PageWaitWritersSelection(focus),
                    ) = target.as_ref()
                    else {
                        panic!("unexpected PageWaitWriters target selection")
                    };
                    let intent =
                        admission.investigation.as_ref().expect("writer work retains its exact admitted roster");
                    assert_eq!(intent.selection().unwrap(), request.selection);
                    assert_eq!(intent.qualification.budget(), &request.budget);
                    super::page_writers::focused_frame(focus, &self.activity)
                }
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Operational,
                    input: Some(SnapshotInput::Target(target)),
                } => {
                    let culprit_core::facts::EngineFact::Clickhouse(
                        culprit_clickhouse_knowledge::evidence::ClickhouseFact::ClickHouseInvestigationScope { focus },
                    ) = target.as_ref()
                    else {
                        panic!("unexpected Operational target selection")
                    };
                    super::recorded::answer(&self.activity, focus)
                }
                CollectionSelection::SourceRead { focus, execution } => {
                    let intent =
                        admission.investigation.as_ref().expect("source history retains its exact admitted question");
                    assert_eq!(intent.selection().unwrap(), request.selection);
                    if let Some(frame) = &self.source_read_result {
                        frame.clone()
                    } else if self.focus_refusal.is_some() {
                        // A refused read ends before its answer, so any frame will do.
                        self.activity.clone()
                    } else {
                        match focus.question {
                            SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory) => {
                                if matches!(
                                    focus.prerequisite,
                                    SourceReadPrerequisite::Mssql(
                                        MssqlPrerequisite::ObservedQueryHistoryFailure { .. }
                                    )
                                ) {
                                    super::source_reads::query_history::frame(&self.activity, focus, execution)
                                } else {
                                    super::source_reads::frame(
                                        focus,
                                        execution.local().expect("the server that the compiles are from"),
                                    )
                                }
                            }
                            SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents) => {
                                super::source_reads::log_rates::frame(
                                    focus,
                                    execution.local().expect("the server that the log is from"),
                                )
                            }
                            SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions) => {
                                super::source_reads::statement_plans::frame(
                                    focus,
                                    execution.local().expect("the server that has the plans"),
                                )
                            }
                            SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext)
                            | SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile)
                            | SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata)
                            | SourceReadQuestion::ReadableSecondaryRecovery
                            | SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention)
                            | SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext) => {
                                return Err(DeliveryProblem::Integrity.error());
                            }
                            SourceReadQuestion::Postgres(PostgresQuestion::SubscriptionWriters) => {
                                super::source_reads::subscription_writers::frame(focus, execution)
                            }
                            SourceReadQuestion::Mysql(MysqlQuestion::GroupMemberLog) => {
                                super::source_reads::group_members::frame(focus, execution)
                            }
                            SourceReadQuestion::Yugabyte(YugabyteQuestion::NodeWork) => {
                                super::source_reads::node_work::frame(focus, execution)
                            }
                            SourceReadQuestion::Mysql(MysqlQuestion::ConflictLosers) => {
                                super::source_reads::group_conflicts::frame(focus, execution)
                            }
                            SourceReadQuestion::Mysql(MysqlQuestion::ReplicaWriters) => {
                                super::source_reads::stopped_replicas::frame(focus, execution)
                            }
                            SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors) => {
                                super::source_reads::temporary::frame(focus, execution)
                            }
                            SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation) => {
                                super::source_reads::workers::frame(focus, execution)
                            }
                        }
                    }
                }
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
                    input: Some(SnapshotInput::Focused { focus, partition: None }),
                } => {
                    let intent =
                        admission.investigation.as_ref().expect("automatic compiler question retains its intent");
                    assert_eq!(intent.selection().unwrap(), request.selection);
                    assert_eq!(intent.qualification.budget(), &request.budget);
                    super::compiler_admission::focused_frame(focus, self.compiler_gateways.as_deref())
                }
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
                    input: Some(SnapshotInput::Focused { focus, partition: None }),
                } => {
                    let intent = admission
                        .investigation
                        .as_ref()
                        .expect("automatic memory question retains its admitted intent");
                    assert_eq!(intent.selection().unwrap(), request.selection);
                    assert_eq!(intent.qualification.budget(), &request.budget);
                    super::request_memory::focused_frame(focus)
                }
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::CurrentRequestWork,
                    input:
                        Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), partition: None }),
                } => {
                    let intent =
                        admission.investigation.as_ref().expect("current work retains its admitted native request");
                    assert_eq!(intent.selection().unwrap(), request.selection);
                    assert_eq!(intent.qualification.budget(), &request.budget);
                    self.current_work.clone().unwrap_or_else(|| super::current_request_work::focused_frame(focus))
                }
                CollectionSelection::Snapshot { dataset, input: None } => {
                    assert!(admission.investigation.is_none());
                    let shared = self.shared.clone().filter(|frame| snapshot_of(frame) == *dataset);
                    shared.expect("the shared route must have an independently observed frame")
                }
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                    input:
                        Some(SnapshotInput::Focused {
                            focus: SnapshotSelectionFocus::Wait { focus, waiters },
                            partition: Some(partition),
                        }),
                } => {
                    let intent = admission.investigation.as_ref().expect("shared work retains its admitted intent");
                    assert_eq!(intent.selection().unwrap(), request.selection);
                    assert_eq!(intent.subject(), request.subject);
                    assert_eq!(intent.qualification.budget(), &request.budget);
                    let mut frame = focused_frame(focus.as_ref().clone(), self.focus_request, self.focus_resolution);
                    frame = knows_no_text(frame, waiters.as_ref());
                    let CollectionSubject::Shared { resource } = &request.subject else { panic!() };
                    frame.source.target = CollectionTarget::Shared(resource.clone());
                    frame.source.partition = partition.as_ref().clone();
                    frame
                }
                _ => panic!("runtime fixture only implements its declared activity and focused routes"),
            };
            self.calls.captured.fetch_add(1, Ordering::SeqCst);
            let investigation = admission.investigation.is_some();
            let factory = Factory {
                frame,
                start: Some(&admission.start),
                intent: admission.investigation.clone(),
                calls: self.calls.clone(),
                failure: investigation.then_some(self.focus_failure).flatten(),
                refusal: investigation.then_some(self.focus_refusal).flatten(),
                while_signing_in: self
                    .while_signing_in
                    .filter(|_| investigation)
                    .map(|meanwhile| (self, meanwhile, cancellation)),
            };
            let mut lease = outbox
                .reserve_saved(
                    connection,
                    &request,
                    crate::collector::analytical::test_support::fixture_capture_route(connection),
                )
                .await?;
            let capture = lease.identity().clone();
            attempt = Some(DiagnosticAttemptReceipt { capture: capture.clone(), manifest_sha256: None });
            let owner = factory.intent.as_ref().map(DiagnosticInvestigationLineage::from_intent).transpose()?;
            let directory = lease.directory().to_owned();
            if let Some(meanwhile) = self.meanwhile.filter(|_| investigation) {
                self.happens(meanwhile, cancellation).await;
            }
            let captured = collect_diagnosed(
                &gate,
                &factory,
                request,
                &directory,
                capture.clone(),
                cancellation,
                Some(&mut lease),
            )
            .await;
            source_work = if gate.is_closed() { SourceWorkState::Unconfirmed } else { SourceWorkState::Quiescent };
            if let Some(error) = admission.unsent(&captured, source_work) {
                lease.withdraw().await?;
                (source_work, attempt) = (SourceWorkState::NotStarted, None);
                return Err(error);
            }
            // Like the real one, it says what the read met, for example a load that was too high.
            let mut captured = captured.map(|captured| {
                diagnostic = captured.diagnostic;
                captured.manifest
            });
            if let (Ok(manifest), Some(mixes_up)) = (&mut captured, self.mixes_up.filter(|_| investigation)) {
                mixes_up(manifest);
            }
            let finished = lease.finish().await;
            attempt = Some(outbox.attempt_receipt(&capture, owner.as_ref()).await?);
            finished?;
            self.spoil(outbox, &capture, factory.intent.as_ref()).await?;
            captured
        }
        .await;
        FleetCaptureOutcome { result, diagnostic, source_work, attempt }
    }
}

pub(in crate::collector::fleet::investigations) struct Harness {
    pub(in crate::collector::fleet::investigations) _directory: tempfile::TempDir,
    pub(in crate::collector::fleet::investigations) inventory: FleetInventory,
    pub(in crate::collector::fleet::investigations) outbox: Outbox,
    pub(in crate::collector::fleet::investigations) journal: FleetJournal,
    pub(in crate::collector::fleet::investigations) bindings: RouteBindings,
    pub(in crate::collector::fleet::investigations) backend: Backend,
}
enum FixtureRoutes {
    Database,
    Shared,
    Progressive,
}
impl Harness {
    /// From now on, the history refuses the changes that this picks.
    pub(in crate::collector::fleet::investigations) async fn plant(
        &mut self,
        refuses: impl Fn(&DiagnosticRevision) -> bool + Clone + Send + Sync + 'static,
    ) {
        let plant = || {
            let refuses = refuses.clone();
            move |files: &mut crate::collector::outbox::Files| {
                files.planted = Some(Box::new(refuses));
                Ok(())
            }
        };
        self.outbox.files.run(plant).await.unwrap();
    }

    /// From now on, no answer fits the record that its question was about.
    pub(in crate::collector::fleet::investigations) async fn refuse_answers(&mut self) {
        let plant = || {
            |files: &mut crate::collector::outbox::Files| {
                files.refuses_answers = true;
                Ok(())
            }
        };
        self.outbox.files.run(plant).await.unwrap();
    }

    pub(in crate::collector::fleet::investigations) async fn new(rows: usize) -> Self {
        Self::with_recovery_store(rows, None).await
    }

    pub(in crate::collector::fleet::investigations) async fn with_recovery_store(
        rows: usize,
        fence: Option<&Fence>,
    ) -> Self {
        Self::build(rows, fence, FixtureRoutes::Database, None).await
    }

    /// As if it had been set up to read snapshots from the start. A saved journal refuses to change a read.
    pub(in crate::collector::fleet::investigations) async fn that_reads_snapshots(mut self) -> Self {
        self.inventory.targets[0].schedules[0].collection =
            ScheduledCollection::Snapshot { dataset: SnapshotDataset::Operational };
        let path = self._directory.path().join("fleet");
        drop(self.journal);
        std::fs::remove_dir_all(&path).unwrap();
        let journal = FleetJournal::open(&path, &self.inventory, "one").await.unwrap();
        Self { journal, ..self }
    }

    pub(in crate::collector::fleet::investigations) async fn with_query_history(source: Frame) -> Self {
        assert!(matches!(source.source.observation, SourceObservation::QueryHistory(_)));
        Self::build(0, None, FixtureRoutes::Database, Some(source)).await
    }

    pub(in crate::collector::fleet::investigations) async fn with_archived_query_history(
        source: Frame,
        fence: &Fence,
    ) -> Self {
        assert!(matches!(source.source.observation, SourceObservation::QueryHistory(_)));
        Self::build(0, Some(fence), FixtureRoutes::Database, Some(source)).await
    }

    /// Whether the poll sees a request that has run for long. Its case opens only in the second poll that sees it.
    pub(in crate::collector::fleet::investigations) fn runs_long(&self) -> bool {
        let limit = u64::from(culprit_protocol::collector_fleet::UNKNOWN_RUN_MS);
        let runs_long = |record: &TelemetryRecord| {
            let elapsed = record.activity_observation().and_then(|row| row.elapsed_ms);
            elapsed.is_some_and(|elapsed| elapsed.get() >= limit)
        };
        self.backend.activity.records.iter().any(runs_long)
    }

    pub(in crate::collector::fleet::investigations) async fn with_activity(activity: Frame) -> Self {
        boxed(|| Self::build(0, None, FixtureRoutes::Database, Some(activity))).await
    }

    pub(in crate::collector::fleet::investigations) async fn with_archived_activity(
        activity: Frame,
        fence: &Fence,
    ) -> Self {
        boxed(|| Self::build(0, Some(fence), FixtureRoutes::Database, Some(activity))).await
    }

    pub(in crate::collector::fleet::investigations) async fn with_shared_original(original: Frame) -> Self {
        assert!(matches!(original.source.target, CollectionTarget::Shared(_)));
        Self::build(0, None, FixtureRoutes::Shared, Some(original)).await
    }
    /// Another read of the server, which came before the one that the runtime begins with.
    pub(in crate::collector::fleet::investigations) async fn read_before(&mut self, frame: Frame) {
        capture_frame(&mut self.outbox, frame).await;
        let policies = DiagnosticPolicies::from_inventory(&self.inventory, "one").unwrap();
        drain_pending(&mut self.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
    }
    pub(in crate::collector::fleet::investigations) async fn shared() -> Self {
        Self::build(1, None, FixtureRoutes::Shared, None).await
    }

    pub(in crate::collector::fleet::investigations) async fn progressive() -> Self {
        Self::build(1, None, FixtureRoutes::Progressive, None).await
    }

    async fn build(rows: usize, fence: Option<&Fence>, routes: FixtureRoutes, supplied: Option<Frame>) -> Self {
        let fixture = investigation_fixture();
        let directory = tempfile::tempdir().unwrap();
        let mut inventory = FleetInventory {
            targets: vec![FleetTarget {
                id: "target".into(),
                connection: "saved-source".into(),
                subject: CollectionSubject::Database,
                shard: "one".into(),
                admission_group: "physical-resource".into(),
                schedules: vec![FleetSchedule {
                    id: "activity".into(),
                    every_seconds: 86_400,
                    jitter_seconds: 0,
                    collection: ScheduledCollection::Activity { policy: ActivityPolicy::default() },
                    budget: CollectionBudget::default(),
                }],
            }],
        };
        let path = directory.path().join("outbox");
        let mut outbox = match fence {
            Some(fence) => Outbox::create_remote(
                crate::collector::capture::test_capture_admission(),
                &path,
                OutboxLimits::default(),
                fence.store_id(),
            ),
            None => Outbox::create(crate::collector::capture::test_capture_admission(), &path, OutboxLimits::default()),
        }
        .unwrap();
        outbox.recover().await.unwrap();
        if let Some(fence) = fence {
            outbox.begin_remote_epoch(fence, 0).await.unwrap();
        }
        let mut source = fixture.baseline_source.clone();
        let shared = (!matches!(routes, FixtureRoutes::Database)).then(|| {
            supplied
                .as_ref()
                .filter(|frame| matches!(frame.source.target, CollectionTarget::Shared(_)))
                .cloned()
                .unwrap_or_else(shared_frame)
        });
        if let Some(shared) = &shared {
            let CollectionTarget::Shared(member) = &shared.source.target else { panic!() };
            source.partition = SourcePartition::InstanceLocal {
                member: Some(member.clone()),
                epoch: Some("native-database-generation".into()),
            };
            let SourceObservation::Activity { snapshot: frame, .. } = &mut source.observation else { panic!() };
            frame.epoch = Some("native-database-generation".into());
            let target = &mut inventory.targets[0];
            target.subject = CollectionSubject::Shared { resource: member.clone() };
            target.schedules[0].collection = ScheduledCollection::Snapshot { dataset: snapshot_of(shared) };
            if matches!(routes, FixtureRoutes::Progressive) {
                let mut database = target.clone();
                database.id = "database-target".into();
                database.subject = CollectionSubject::Database;
                database.schedules[0].collection = ScheduledCollection::Activity { policy: ActivityPolicy::default() };
                inventory.targets.insert(0, database);
            }
        }
        let mut records = Vec::new();
        for index in 0..rows {
            let mut row = fixture.baseline_record.record.clone();
            let TelemetryRecord::Activity(original) = &mut row else { panic!() };
            original.key.session.id = (100 + index).to_string();
            // Everybody who waits for the same page is in one incident, so each waits for a page of its own.
            let database = if shared.is_some() { 2 } else { 7 };
            original.wait.as_mut().unwrap().identified_resources[0].native.id =
                format!("{database}:1:{}", 4144 + index);
            records.push(row);
        }
        let SourceObservation::Activity { snapshot: frame, .. } = &mut source.observation else { panic!() };
        frame.native_rows = rows as u32;
        frame.observations = rows as u32;
        frame.coverage = StateSourceCoverage::collected(frame.coverage.source.clone(), rows as u32);
        let activity = supplied.unwrap_or_else(|| Frame { source: source.clone(), records });
        source = activity.source.clone();
        if let Some((snapshot, _)) = source.observation.local_resource_writable() {
            inventory.targets[0].schedules[0].collection = ScheduledCollection::Snapshot { dataset: snapshot.dataset };
        } else if matches!(source.observation, SourceObservation::QueryHistory(_)) {
            let schedule = &mut inventory.targets[0].schedules[0];
            schedule.collection = ScheduledCollection::QueryHistory {
                lookback_seconds: schedule.every_seconds.max(3600),
                reconcile_seconds: schedule.every_seconds,
            };
        }
        capture_frame(&mut outbox, activity.clone()).await;
        let mut cost_source = fixture.source.clone();
        let measured_on = shared.as_ref().map_or(&source.target, |frame| &frame.source.target);
        // A capture of a pool has to prove its pool, and a made-up cost can't. So its reads are measured in a database.
        if !is_mssql_pool_shared_target(measured_on) {
            cost_source.target = measured_on.clone();
        }
        let cost_record = investigation_cost_record(&cost_source);
        let cost = seal(&mut outbox, Frame { source: cost_source, records: vec![cost_record] }).await;
        let policies = DiagnosticPolicies::from_inventory(&inventory, "one").unwrap();
        drain_pending(&mut outbox, &policies, &CancellationToken::new(), None).await.unwrap();
        let mut recipe = fixture.recipe;
        let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!() };
        receipt.evidence = cost;
        receipt.scope = RecipeCostScope::Activity(source.diagnostic_scope().unwrap());
        if let Some(shared) = &shared {
            let CollectionTarget::Shared(resource) = &shared.source.target else { panic!() };
            receipt.scope = RecipeCostScope::SharedResource {
                target: resource.clone(),
                partition: shared.source.partition.clone(),
                source: shared.source.source.clone(),
            };
            recipe.subjects = vec![RecipeSubject::Shared(resource.kind)];
        }
        let mut additional_recipes = Vec::new();
        if matches!(routes, FixtureRoutes::Progressive) {
            let database_cost = seal(
                &mut outbox,
                Frame { source: fixture.source.clone(), records: vec![fixture.record.record.clone()] },
            )
            .await;
            let mut database_recipe = recipe.clone();
            database_recipe.id = "fixture.database-page-wait-focus".into();
            database_recipe.subjects = vec![RecipeSubject::Database];
            let RecipeAdmission::Measured(receipt) = &mut database_recipe.admission else { panic!() };
            receipt.recipe_id = database_recipe.id.clone();
            receipt.scope = RecipeCostScope::Activity(source.diagnostic_scope().unwrap());
            receipt.evidence = database_cost;
            additional_recipes.push(database_recipe);
        }
        let revision = digest(b"saved-route-revision");
        let mut bindings = RouteBindings::default();
        if shared.is_none() {
            bindings.observe("target", &source, &revision).unwrap();
        }
        let journal = FleetJournal::open(&directory.path().join("fleet"), &inventory, "one").await.unwrap();
        Self {
            _directory: directory,
            inventory,
            outbox,
            journal,
            bindings,
            backend: Backend {
                meanwhile: None,
                while_signing_in: None,
                revoked: AtomicBool::new(false),
                shrunk: AtomicBool::new(false),
                recipe,
                additional_recipes,
                is_whole_story: false,
                loses_catalog: None,
                component: fixture.intent.qualification.component().clone(),
                revision,
                verified: AtomicUsize::new(0),
                builtin_verified: AtomicUsize::new(0),
                followup_budget: None,
                components: AtomicUsize::new(0),
                accept: true,
                fail: false,
                cancel: None,
                changed: AtomicBool::new(false),
                route_error: None,
                saved_connection: None,
                preflight_error: None,
                activity,
                shared,
                current_work: None,
                source_read_result: None,
                compiler_gateways: None,
                page_tasks: None,
                focus_request: PageWaitRequestState::Missing,
                focus_resolution: None,
                focus_failure: None,
                focus_refusal: None,
                mixes_up: None,
                spoils: None,
                calls: Arc::default(),
            },
        }
    }
    pub(in crate::collector::fleet::investigations) async fn prepare(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<Vec<PreparedInvestigation>> {
        let round = self.bindings.search_time.begin(Duration::MAX);
        let targets = &self.inventory.targets;
        let (bindings, now) = (&self.bindings, Duration::ZERO);
        let questions = Questions::new(&self.backend, &self.journal, None, targets, bindings, &round, now);
        prepare(questions, &mut self.outbox, cancellation).await
    }
}

/// What a read of a whole server is a snapshot of.
fn snapshot_of(shared: &Frame) -> SnapshotDataset {
    shared.source.observation.snapshot().map_or(SnapshotDataset::Operational, |snapshot| snapshot.dataset)
}

fn shared_frame() -> Frame {
    let member = SharedResourceIdentity {
        engine: culprit_model::EngineId::from_static("mssql"),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-native-instance-namespace"),
        native: NativeIdentity::new("fixture-native-instance"),
    };
    let source = "fixture-shared-native-owner".to_owned();
    let counters = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new("shared-native-counter-point"),
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            "latch_waiters",
            1,
            CounterUnit::Count,
            MeasurementScope::Server,
            "fixture-native-counters",
            "latch_waiters",
        )],
        properties: Default::default(),
    };
    Frame {
        source: CollectionDescription {
            target: CollectionTarget::Shared(member.clone()),
            partition: SourcePartition::InstanceLocal {
                member: Some(member),
                epoch: Some("native-instance-generation".into()),
            },
            source: source.clone(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: "2020-01-01T12:00:00.500Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(source.clone(), 1)],
            }),
        },
        records: vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
            source,
            counters.key().unwrap(),
            culprit_core::ObservationBody::CounterSet(Box::new(counters)),
        ))],
    }
}

fn focused_frame(
    focus: ActivityWaitFocus,
    request: PageWaitRequestState,
    resolution: Option<PageWaitResolution>,
) -> Frame {
    let at = chrono::DateTime::parse_from_rfc3339(&focus.participant().original_observed_at).unwrap();
    let from = (at + chrono::Duration::seconds(1)).to_rfc3339();
    let until = (at + chrono::Duration::seconds(2)).to_rfc3339();
    let source = PAGE_WAIT_TARGETS.id.to_owned();
    // Nobody waited for the page any more when it was read.
    let is_late = resolution == Some(PageWaitResolution::ReadOnce);
    let wait = if is_late { PageWaitRelation::Unqualified } else { PageWaitRelation::OriginalObserved };
    let seen_at = focus.participant().original_observed_at.clone();
    let records = resolution
        .map(|resolution| {
            let address = if is_late {
                PageWaitAddress::parse_sql_server_resource(&focus.resource.native.id).unwrap()
            } else {
                PageWaitAddress { database_id: 2, file_id: 1, page_id: 4144 }
            };
            let page = PageWaitObservation {
                source: source.clone(),
                observed_from: from.clone(),
                observed_until: until.clone(),
                request: focus.participant().original.clone(),
                task_wait: None,
                before_check: Some(PageWaitRecheck { observed_at: from.clone(), request, wait }),
                after_check: (!is_late).then(|| PageWaitRecheck { observed_at: until.clone(), request, wait }),
                statement_identity: None,
                plan_identity: None,
                resource: focus.resource.clone(),
                observed_address: Some(address),
                resolution,
                target: None,
                index_operations: None,
                read_once: is_late.then(|| PageReadOnce::new(address, seen_at, until.clone(), None)),
            };
            assert!(page.is_valid());
            TelemetryRecord::Operational(culprit_core::Observation::sample(
                source.clone(),
                page.key().unwrap(),
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::mssql_test_ext::MssqlFact::PageWait(Box::new(page)),
                )),
            ))
        })
        .into_iter()
        .collect::<Vec<_>>();
    let result = ActivityWaitFocusResult {
        focus,
        observed_from: from.clone(),
        observed_until: until.clone(),
        source: FocusSourceState::Matched,
        request,
        wait: if records.is_empty() { PageWaitRelation::Unqualified } else { wait },
        waiters: None,
    };
    assert!(result.is_valid());
    Frame {
        source: CollectionDescription {
            partition: result.focus.participant().partition.clone(),
            target: result.focus.participant().target.clone(),
            source: source.clone(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                    observed_from: from,
                    observed_until: until,
                    records: records.len() as u32,
                    sources: vec![StateSourceCoverage::observed(source, records.len() as u32, false)],
                },
                culprit_core::facts::EngineFact::Mssql(
                    crate::capture_fixtures::mssql_test_ext::MssqlFact::FocusedPageWaitScope {
                        result: Box::new(result),
                    },
                ),
            ),
        },
        records,
    }
}

/// The server has forgotten what the others ran whom the question names.
fn knows_no_text(mut frame: Frame, asked: Option<&AskedChain>) -> Frame {
    let SourceObservation::Snapshot {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::mssql_test_ext::MssqlFact::FocusedPageWaitScope { result },
            )),
        ..
    } = &mut frame.source.observation
    else {
        panic!("a focused page read")
    };
    result.waiters = asked.map(|asked| result.focus.participant().take_answers(asked, vec![], vec![]));
    frame
}

pub(in crate::collector::fleet::investigations) async fn seal(
    outbox: &mut Outbox,
    frame: Frame,
) -> DiagnosticEvidenceRef {
    let source = frame.source.clone();
    let first = frame.records[0].clone();
    let (manifest, directory) = capture_artifact(outbox, frame).await;
    let first = ExportedRecord::new(&source, &manifest.capture, first).unwrap();
    DiagnosticEvidenceRef::from_export(
        &source,
        &digest(&std::fs::read(directory.join("manifest.json")).unwrap()),
        &first,
        0,
    )
    .unwrap()
}

pub(in crate::collector::fleet::investigations) async fn capture_frame(
    outbox: &mut Outbox,
    frame: Frame,
) -> CaptureIdentity {
    capture_artifact(outbox, frame).await.0.capture
}

async fn capture_artifact(outbox: &mut Outbox, frame: Frame) -> (CollectionManifest, std::path::PathBuf) {
    let request = CollectionRequest {
        subject: match &frame.source.target {
            CollectionTarget::ConfiguredConnection(_) => panic!("native fixture cannot represent collector control"),
            CollectionTarget::Database(_) => CollectionSubject::Database,
            CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
        },
        selection: match &frame.source.observation {
            SourceObservation::Activity { header: None, .. } => CollectionSelection::plain_activity(),
            SourceObservation::QueryHistory(history) => CollectionSelection::QueryHistory {
                from: history.interval.from.clone(),
                until: history.interval.until.clone(),
            },
            SourceObservation::Snapshot {
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::mssql_test_ext::MssqlFact::PageWaitTargetsScope {
                            original_activity: Some(activity),
                            ..
                        },
                    )),
                ..
            } => {
                let original = outbox
                    .diagnostic_input(&activity.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
                    .await
                    .unwrap();
                let frame = original.activity_frame().unwrap();
                crate::capture_fixtures::mssql_test_ext::page_wait_tasks_selection(
                    activity.clone(),
                    Box::new(frame.context().clone()),
                    MssqlDiagnosticFocus::page_wait_task_requests(&frame).unwrap().longest_waits(),
                )
            }
            SourceObservation::Snapshot {
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::mssql_test_ext::MssqlFact::PageWaitTargetsScope { .. },
                    )),
                ..
            } => CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::PageWaitTargets,
            ))),
            SourceObservation::Snapshot {
                snapshot,
                header:
                    None | Some(SnapshotCaptureHeader::LocalResource { .. } | SnapshotCaptureHeader::Acquisition { .. }),
                scope:
                    None
                    | Some(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::mssql_test_ext::MssqlFact::MssqlPoolCurrentScope { .. },
                    ))
                    | Some(culprit_core::facts::EngineFact::Mysql(MysqlFact::GroupReplicationScope { .. })),
            } => CollectionSelection::plain_snapshot(snapshot.dataset),
            _ => panic!(),
        },
        budget: CollectionBudget { page_rows: if frame.records.len() > 500 { 500 } else { 32 }, ..Default::default() },
    };
    let mut lease = outbox
        .reserve_saved(
            "saved-source",
            &request,
            crate::collector::analytical::test_support::fixture_capture_route("saved-source"),
        )
        .await
        .unwrap();
    let capture = lease.identity().clone();
    let directory = lease.directory().to_owned();
    let captured = collect_diagnosed(
        &SourceGate::default(),
        &Factory::manual(frame),
        request,
        &directory,
        capture,
        &CancellationToken::new(),
        Some(&mut lease),
    )
    .await
    .unwrap();
    let manifest = captured.manifest;
    assert_eq!(manifest.status, CollectionStatus::Complete, "{:?}", captured.diagnostic);
    lease.finish().await.unwrap();
    (manifest, directory)
}

/// What the read of a fixture declares, for a server that answers with a missing right.
const FIXTURE_RIGHTS: &[culprit_model::error::DeclaredRight] =
    &[culprit_model::error::DeclaredRight::everywhere("VIEW FIXTURE STATE")];

pub(in crate::collector::fleet::investigations) fn missing_right() -> culprit_model::error::SourceRefusal {
    culprit_model::error::SourceRefusal::missing_right(FIXTURE_RIGHTS)
}

/// What a server's check of its load says if a question stops with [`CollectionStop::Pressure`].
pub(in crate::collector::fleet::investigations) fn too_busy() -> culprit_model::error::PressureReading {
    culprit_model::error::PressureReading {
        scope: culprit_model::MeasurementScope::Server,
        resource: Some(culprit_model::LimitedResource::Cpu),
        metric: Some("avg_instance_cpu_percent".into()),
        value: Some(92.0),
        limit: Some(80.0),
        sample_age_seconds: Some(12),
    }
}

/// What a server answers with [`culprit_model::ErrorCode::Unsupported`] as its refusal.
pub(in crate::collector::fleet::investigations) fn unapproved_release() -> culprit_model::error::SourceRefusal {
    culprit_model::error::SourceRefusal::unapproved_release("SQL Server 2019", &["SQL Server 2022"])
}
