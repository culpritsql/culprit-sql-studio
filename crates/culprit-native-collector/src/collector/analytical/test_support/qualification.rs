//! Controlled executable issuer for lifecycle tests. These synthetic facts qualify no built-in/native profile.

use super::*;
use crate::collector::{
    capture::SourceFactory,
    outbox::{NativeQualificationDecision, NativeQualificationEvidence, NativeQualificationSource},
};
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::fixture::recorded::{
    native_source_overhead_read_metrics, qualification, query_compilation_evidence, replica_activity_original,
};
use culprit_model::ComponentVersion;
use culprit_model::Result;
use culprit_model::{CaptureIdentity, error_detail::CollectionStop, plan::digest};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::RecipePurpose;
use culprit_protocol::RecipeQualificationGap;
use culprit_protocol::recipes::RecipeSubject;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, NativeSourceReadScope, SourceShutdown, TelemetryStream,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[derive(Clone, Copy)]
pub enum QualificationFixtureCase {
    Approve,
    ClientAccountingOnly,
    Refuse,
    WrongDigest,
    WrongOrdinal,
    WrongBudget,
    Cancelled,
    Unconfirmed,
}

#[derive(Clone)]
pub struct QualificationFixture {
    pub recipe: RecipeDescriptor,
    pub source: CollectionDescription,
    pub component: ComponentVersion,
    pub scope: NativeSourceReadScope,
    pub case: QualificationFixtureCase,
    records: Vec<TelemetryRecord>,
    metrics: ReadWorkMetrics,
    state: Arc<FixtureState>,
}
#[derive(Default)]
struct FixtureState {
    opens: AtomicUsize,
    pages: AtomicUsize,
    finishes: AtomicUsize,
    assessments: AtomicUsize,
    closed: AtomicBool,
}
impl QualificationFixture {
    pub fn new(case: QualificationFixtureCase) -> Self {
        // The original receipt supplies client accounting. A compilation row is
        // not an observation of the work done by the reader collecting it.
        let (_, _, receipt) = qualification();
        let (mut source, records) = query_compilation_evidence();
        let CollectionTarget::Database(database) = &mut source.target else { panic!() };
        database.incarnation = Some("controlled-qualification-database-incarnation".into());
        let scope = NativeSourceReadScope {
            target: database.clone(),
            partition: replica_activity_original().0.partition,
            database_writable: true,
        };
        assert!(scope.is_valid());
        source.partition = scope.partition.clone();
        let mut metrics = receipt.read_metrics;
        metrics.templates[0].rows_decoded = culprit_model::Counter::new(records.len() as u64);
        if !matches!(case, QualificationFixtureCase::ClientAccountingOnly) {
            let tasks = u32::try_from(metrics.task_count()).unwrap();
            metrics.native_session_work = Some(compilation_session_work(&source, &scope, tasks));
        }
        Self {
            recipe: RecipeDescriptor {
                id: "fixture.native-compilation".into(),
                version: 1,
                purpose: RecipePurpose::Investigation,
                selector: SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory).selector(),
                subjects: vec![RecipeSubject::Database],
                budget: CollectionBudget::default(),
                admission: RecipeAdmission::Unqualified,
            },
            source,
            component: receipt.component,
            scope,
            case,
            records,
            metrics,
            state: Arc::new(FixtureState::default()),
        }
    }
    pub fn baseline(case: QualificationFixtureCase) -> Self {
        let mut fixture = Self::new(case);
        fixture.recipe.purpose = RecipePurpose::Baseline;
        fixture
    }
    pub fn baseline_activity(case: QualificationFixtureCase) -> Self {
        let mut fixture = Self::baseline(case);
        let (mut source, records) = replica_activity_original();
        source.target = fixture.scope.target.clone().into();
        fixture.source = source;
        fixture.records = records;
        // The baseline admits the original activity sample itself, never a compilation reader's work.
        fixture.metrics.native_session_work = None;
        fixture.metrics.templates[0].rows_decoded = culprit_model::Counter::new(fixture.records.len() as u64);
        fixture.recipe.id = "fixture.native-activity".into();
        fixture.recipe.selector = RecipeSelector::Collection(TelemetryCollection::Activity);
        fixture
    }
    pub fn request(&self) -> CollectionRequest {
        CollectionRequest {
            subject: CollectionSubject::Database,
            selection: match &self.recipe.selector {
                RecipeSelector::Collection(TelemetryCollection::Activity) => CollectionSelection::plain_activity(),
                _ => CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                    MssqlDataset::QueryCompilation,
                ))),
            },
            budget: CollectionBudget { max_queries: 8, ..Default::default() },
        }
    }
    pub fn opens(&self) -> usize {
        self.state.opens.load(Ordering::SeqCst)
    }
    pub fn assessments(&self) -> usize {
        self.state.assessments.load(Ordering::SeqCst)
    }
    pub fn closed(&self) -> bool {
        self.state.closed.load(Ordering::SeqCst)
    }
    pub fn pages(&self) -> usize {
        self.state.pages.load(Ordering::SeqCst)
    }
    pub fn finishes(&self) -> usize {
        self.state.finishes.load(Ordering::SeqCst)
    }
    pub fn telemetry_source(&self) -> Box<TelemetrySource> {
        Box::new(self.reader())
    }
    pub fn reader(&self) -> impl CaptureSource<BuiltinCaptureFiles> + use<> {
        self.state.opens.fetch_add(1, Ordering::SeqCst);
        self.state.closed.store(false, Ordering::SeqCst);
        FixtureRead { fixture: self.clone(), rows: Some(self.records.clone()), queries: 0 }
    }
    /// Exact controlled native artifact meaning; neither elapsed time nor a returned-row ceiling grants approval.
    pub fn verifies(&self, receipt: &RecipeCostReceipt, source: &CollectionDescription, row: &ExportedRecord) -> bool {
        receipt.scope == RecipeCostScope::NativeRead(self.scope.clone().into())
            && source == &self.source
            && self.records.first() == Some(&row.record)
            && receipt.component == self.component
            && receipt.read_metrics.templates == self.metrics.templates
    }
}
fn compilation_session_work(
    source: &CollectionDescription,
    scope: &NativeSourceReadScope,
    tasks: u32,
) -> Box<NativeSessionReadWork> {
    let mut work = native_source_overhead_read_metrics().native_session_work.unwrap();
    let interval = work.as_mssql_mut().unwrap().interval.as_mut().unwrap();
    interval.context = source.observation.snapshot().unwrap().read_context(
        &source.target,
        &scope.partition,
        Some(scope.database_writable),
    );
    interval.initial.query_ordinal = 1;
    interval.latest.as_mut().unwrap().query_ordinal = tasks;
    assert!(work.has_settled_measurement_for(source));
    work
}

impl NativeQualificationSource for QualificationFixture {
    fn source_factory<'a>(
        &'a self,
        _: &'a CaptureIdentity,
    ) -> Box<dyn SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> + 'a> {
        Box::new(self.clone())
    }
    fn saved_route(&self) -> crate::collector::outbox::CaptureRoute<'_> {
        let generation = "00000000000000000000000000000001-0000000000000001";
        crate::collector::outbox::CaptureRoute { id: "fixture", generation }
    }
    fn assess(&self, evidence: NativeQualificationEvidence<'_>) -> Result<NativeQualificationDecision> {
        self.state.assessments.fetch_add(1, Ordering::SeqCst);
        assert!(self.closed(), "source close precedes native assessment and local installation");
        if matches!(self.case, QualificationFixtureCase::Refuse) {
            return Ok(NativeQualificationDecision::Refuse(vec![RecipeQualificationGap::NativePolicyRejected]));
        }
        let mut receipt = RecipeCostReceipt {
            recipe_id: self.recipe.id.clone(),
            recipe_version: self.recipe.version,
            purpose: self.recipe.purpose,
            selector: self.recipe.selector.clone(),
            scope: RecipeCostScope::NativeRead(self.scope.clone().into()),
            component: self.component.clone(),
            tested_budget: evidence.manifest.request.budget.clone(),
            evidence: evidence.captured.reference(0)?,
            read_metrics: evidence.manifest.read_metrics.clone().unwrap(),
        };
        match self.case {
            QualificationFixtureCase::WrongDigest => receipt.evidence.payload_sha256 = digest(b"another-body"),
            QualificationFixtureCase::WrongOrdinal => receipt.evidence.row_ordinal += 1,
            QualificationFixtureCase::WrongBudget => receipt.tested_budget.max_queries += 1,
            _ => (),
        }
        Ok(NativeQualificationDecision::Approve(Box::new(receipt)))
    }
}
#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for QualificationFixture {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<dyn crate::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>>
    {
        crate::collector::capture::test_capture_admission()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        assert!(self.source.matches_request(request).is_ok());
        Ok(self.telemetry_source())
    }
}
struct FixtureRead {
    fixture: QualificationFixture,
    rows: Option<Vec<TelemetryRecord>>,
    queries: u32,
}
#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for FixtureRead {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.queries += 1;
        Ok(self.fixture.source.clone())
    }
    fn query_count(&self) -> u32 {
        self.queries
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        Some(self.fixture.metrics.clone())
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        assert_eq!(stream, self.fixture.records[0].stream());
        assert!(cursor.is_none());
        self.queries += 1;
        if matches!(self.fixture.case, QualificationFixtureCase::Cancelled) {
            return Err(CollectionStop::Cancelled.error());
        }
        self.fixture.state.pages.fetch_add(1, Ordering::SeqCst);
        Ok(CollectionRead::Page { records: self.rows.take().unwrap(), next_cursor: None })
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.fixture.state.finishes.fetch_add(1, Ordering::SeqCst);
        Ok(SourceCompletion::Verified)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.fixture.state.closed.store(true, Ordering::SeqCst);
        if matches!(self.fixture.case, QualificationFixtureCase::Unconfirmed) {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        }
    }
}
