//! Open the native request that answers a declared recipe. The ordinary, built-in and baseline routes all come here.
use super::{MssqlBinding, activity_approval, recipes};
use crate::SourceProfileAdmission;
use crate::mssql::captures::{
    CacheBinding, CaptureBinding, DeadlockHistoryBinding, LogicalBinding, PagedBinding, QueryStoreHistoryBinding,
    ResourceHistoryBinding, deadlock_record_size, prepare_catalog_capture, prepare_managed_instance_capture,
};
use culprit_core::read_adapter::PageBinding;
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_core::telemetry::{CollectionRequest, TelemetrySource};
use culprit_core::telemetry::{NativeDataset, SnapshotDataset, TelemetryCollection};
use culprit_model::Result;
use culprit_mssql::reads::{Paged, PagedRead, Point, PointRead, ReadVisitor, Selected, SelectedRead};
use culprit_mssql_host::native::LogicalRead;
use culprit_mssql_host::native::{
    ActivityApproval, AgentJobsRequest, BackupHistory, BlockingRequest, CacheEntryMemoryFocus, CacheRequest, Census,
    CleanupRequest, FrozenDeclaration, FrozenRequest, GrantRequest, HeldRequest, HolderRequest, LocalPoint,
    LogicalRequest, MssqlChangeCaptureFamily, MssqlColumnstoreTarget, MssqlFullTextPopulationTarget,
    NativeExecutionFocus, NativeFailuresRequest, OperationalRequest, PoolSettingsRequest, ProcessorRead,
    QueryPlanPoint, RecoveryRequest, ReplicationRequest, SettingsRequest, StreamRequest, TaskSpaceRequest,
    WaitCounterRequest, WriterRequest,
    capture_recipes::{CaptureRead, Reader},
    request_work::{compiler::CompilerLookup, page_waits::capture::PagePopulation, workers::WorkerReadScope},
};
use culprit_protocol::CollectionStop;
use culprit_protocol::request_work::NativeRequestOrigin;
use culprit_read::{FrozenSource, HistorySource, SnapshotSource, bind_profiled_source};

impl MssqlBinding {
    pub(super) fn declared_source(
        &self,
        read: &CaptureRead,
        request: &CollectionRequest,
        admission: Option<&SourceProfileAdmission>,
    ) -> Result<Box<TelemetrySource>> {
        let approval = approval(read, request, admission)?;
        match read.reader() {
            Reader::Declared(name) => name.visit(Open { binding: self, read, request, approval }),
            Reader::AgentJobs => self.frozen_source::<AgentJobsRequest>(read, request, approval),
            Reader::BackupHistory => self.frozen_source::<BackupHistory>(read, request, approval),
            Reader::BlockingStatements => self.held_source::<culprit_mssql::activity::reads::held::telemetry::blocking_statements::StatementRequest>(read, request, approval),
            Reader::Blocking => self.held_source::<BlockingRequest>(read, request, approval),
            Reader::CacheEntryMemory => self.frozen_source::<CacheEntryMemoryFocus>(read, request, approval),
            Reader::Census => self.held_source::<Census>(read, request, approval),
            Reader::Cache(kind) => {
                let (binding, focus) = CacheBinding::admit(request, kind)?;
                self.streamed_source(read, CacheRequest { read: kind, focus }, binding, request, approval)
            }
            Reader::Catalog(kind) => {
                let binding = prepare_catalog_capture(request, kind)?;
                self.streamed_source(read, kind, binding, request, approval)
            }
            Reader::Logical(kind) => {
                let (binding, focus) = LogicalBinding::admit(request, kind)?;
                self.streamed_source(read, LogicalRequest { read: kind, focus }, binding, request, approval)
            }
            Reader::ChangeCapture => self.frozen_source::<MssqlChangeCaptureFamily>(read, request, approval),
            Reader::Cleanup => self.frozen_source::<CleanupRequest>(read, request, approval),
            Reader::ColumnstoreRowgroups => self.frozen_source::<MssqlColumnstoreTarget>(read, request, approval),
            Reader::Deadlocks => self.deadlock_source(read, request, approval),
            Reader::ManagedInstanceHistory => self.managed_instance_source(read, request),
            Reader::QueryHistory => {
                let known = admission.and_then(SourceProfileAdmission::history_definitions);
                self.query_history_source(read, request, known, approval)
            }
            Reader::ResourceHistory => self.resource_history_source(read, request, approval),
            Reader::CompilerAdmission => self.held_source::<CompilerLookup>(read, request, approval),
            Reader::Counters => self.frozen_source::<WaitCounterRequest>(read, request, approval),
            Reader::CurrentExecutionProfile => self.held_source::<NativeExecutionFocus>(read, request, approval),
            Reader::CurrentRequestWork => self.held_source::<NativeRequestOrigin>(read, request, approval),
            Reader::FullTextPopulations => self.frozen_source::<MssqlFullTextPopulationTarget>(read, request, approval),
            Reader::LocalPoint => self.frozen_source::<LocalPoint>(read, request, approval),
            Reader::NativeFailures => self.frozen_source::<NativeFailuresRequest>(read, request, approval),
            Reader::Operational => self.frozen_source::<OperationalRequest>(read, request, approval),
            Reader::PageHolders => self.held_source::<HolderRequest>(read, request, approval),
            Reader::PagePopulation => self.held_source::<PagePopulation>(read, request, approval),
            Reader::PageWriters => self.held_source::<WriterRequest>(read, request, approval),
            Reader::PoolSettings => self.frozen_source::<PoolSettingsRequest>(read, request, approval),
            Reader::Processors => self.frozen_source::<ProcessorRead>(read, request, approval),
            Reader::QueryPlan => self.frozen_source::<QueryPlanPoint>(read, request, approval),
            Reader::ReadableSecondaryRecovery => self.held_source::<RecoveryRequest>(read, request, approval),
            Reader::Replication => self.frozen_source::<ReplicationRequest>(read, request, approval),
            Reader::RequestMemory => self.held_source::<GrantRequest>(read, request, approval),
            Reader::Settings => self.frozen_source::<SettingsRequest>(read, request, approval),
            Reader::TaskSpace => self.held_source::<TaskSpaceRequest>(read, request, approval),
            Reader::WorkerStarvation => self.held_source::<WorkerReadScope>(read, request, approval),
        }
    }

    fn query_history_source(
        &self,
        read: &CaptureRead,
        request: &CollectionRequest,
        known: Option<&culprit_protocol::query_definitions::hydration::HistoryDefinitions>,
        approval: Option<ActivityApproval>,
    ) -> Result<Box<TelemetrySource>> {
        let mut selection = recipes::history_selection(request)?;
        if let Some(known) = known {
            selection = selection.with_definitions(known.clone());
        }
        let reader = self.0.open_query_history(read, selection, approval.map(|approval| approval.guard().clone()))?;
        Ok(Box::new(HistorySource::new(reader, QueryStoreHistoryBinding)))
    }

    fn resource_history_source(
        &self,
        read: &CaptureRead,
        request: &CollectionRequest,
        approval: Option<ActivityApproval>,
    ) -> Result<Box<TelemetrySource>> {
        let selection = recipes::resource_history_selection(request)?;
        let reader =
            self.0.open_resource_history(read, selection, approval.map(|approval| approval.guard().clone()))?;
        Ok(Box::new(HistorySource::new(reader, ResourceHistoryBinding::new(request))))
    }

    fn managed_instance_source(&self, read: &CaptureRead, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        let binding = prepare_managed_instance_capture(request)?;
        let reader = self.0.open_managed_instance(read, recipes::managed_instance_selection(request)?)?;
        Ok(Box::new(FrozenSource::from_binding(reader, binding)?))
    }

    fn deadlock_source(
        &self,
        read: &CaptureRead,
        request: &CollectionRequest,
        approval: Option<ActivityApproval>,
    ) -> Result<Box<TelemetrySource>> {
        let selection = recipes::deadlock_selection(request, approval.is_some())?;
        let reader = self.0.open_deadlocks(read, selection, approval, deadlock_record_size)?;
        Ok(Box::new(HistorySource::new(reader, DeadlockHistoryBinding::new(request))))
    }

    fn held_source<D>(
        &self,
        read: &CaptureRead,
        request: &CollectionRequest,
        approval: Option<ActivityApproval>,
    ) -> Result<Box<TelemetrySource>>
    where
        D: CaptureBinding + HeldRequest<Frame = <D as CaptureBinding>::Frame> + 'static,
    {
        let (mut question, binding) = D::prepare(request)?;
        if let Some(approval) = &approval {
            question = question.approved(&approval.binding());
        }
        let guard = approval.map(|approval| approval.guard().clone());
        let reader = self.0.open_declared(read, question, &request.budget, guard.clone())?;
        let source = FrozenSource::from_binding(reader, binding)?;
        Ok(bind_profiled_source(source, guard))
    }

    fn streamed_source<D: StreamRequest<Header: 'static, Row: 'static>>(
        &self,
        read: &CaptureRead,
        question: D,
        binding: impl PageBinding<BuiltinCaptureFiles, D::Header, D::Row> + 'static,
        request: &CollectionRequest,
        approval: Option<ActivityApproval>,
    ) -> Result<Box<TelemetrySource>> {
        let guard = approval.map(|approval| approval.guard().clone());
        let reader = self.0.open_streamed(read, question, &request.budget, guard.clone())?;
        let source = SnapshotSource::new(reader, binding, request)?;
        Ok(bind_profiled_source(source, guard))
    }

    /// Measure what the compilation read costs the server, on a session of its own.
    pub(super) fn qualification_source(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        let read = LogicalRead::QueryCompilation;
        let dataset = SnapshotDataset::Native(NativeDataset::Mssql(read.dataset()));
        if request.collection() != TelemetryCollection::Snapshot(dataset) {
            return Err(CollectionStop::InvalidPage.error());
        }
        let (binding, focus) = LogicalBinding::admit(request, read)?;
        let native = self.0.measure_compilation(&request.budget, focus)?;
        Ok(Box::new(SnapshotSource::new(native, binding, request)?))
    }

    /// A frozen capture binds its own profile to the owner that it observes.
    fn frozen_source<D>(
        &self,
        read: &CaptureRead,
        request: &CollectionRequest,
        approval: Option<ActivityApproval>,
    ) -> Result<Box<TelemetrySource>>
    where
        D: CaptureBinding + FrozenRequest<Capture: FrozenDeclaration<Frame = <D as CaptureBinding>::Frame>>,
    {
        let (question, binding) = D::prepare(request)?;
        let reader = self.0.open_frozen(read, question, &request.subject, &request.budget, approval)?;
        Ok(Box::new(FrozenSource::from_binding(reader, binding)?))
    }
}

/// Opens a read of the table by how its rows arrive.
struct Open<'a> {
    binding: &'a MssqlBinding,
    read: &'a CaptureRead,
    request: &'a CollectionRequest,
    approval: Option<ActivityApproval>,
}

impl ReadVisitor for Open<'_> {
    type Output = Result<Box<TelemetrySource>>;

    fn point<R: PointRead>(self) -> Self::Output {
        self.binding.frozen_source::<Point<R>>(self.read, self.request, self.approval)
    }

    fn paged<R: PagedRead>(self) -> Self::Output {
        let binding = PagedBinding::<R>::admit(self.request)?;
        self.binding.streamed_source(self.read, Paged::<R>::default(), binding, self.request, self.approval)
    }

    fn selected<R: SelectedRead>(self) -> Self::Output {
        self.binding.frozen_source::<Selected<R>>(self.read, self.request, self.approval)
    }
}

/// A read runs only under a profile of the kind that its row allows.
fn approval(
    read: &CaptureRead,
    request: &CollectionRequest,
    admission: Option<&SourceProfileAdmission>,
) -> Result<Option<ActivityApproval>> {
    let allowed = admission.is_none_or(|admission| match admission.builtin_policy() {
        Some(_) => read.builtin_safety,
        None => read.measured_profile,
    });
    if !allowed {
        return Err(CollectionStop::SourceChanged.error());
    }
    activity_approval(request, admission)
}
