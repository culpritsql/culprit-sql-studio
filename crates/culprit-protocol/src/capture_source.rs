//! The capture session contract shared by native readers and the collection controller.
use crate::{
    CollectionBudget, CollectionReadFields, CollectionStop, NativeReadContext, PagedSnapshotDescription, RecipePurpose,
    RetainedRecord, SnapshotRecord, SnapshotStreams, SourceShutdown, StateSnapshotDescription, TelemetryStream,
    recipes::{RecipeCostScope, RecipeDiagnostic, RecipeSelection},
};
use async_trait::async_trait;
use culprit_model::{
    EngineId, Error, ErrorCode, ErrorDetail, Result,
    coverage::UnplacedAnswer,
    error::{ReadInterval, StoppedRead},
    t,
};

pub fn invalid_source() -> Error {
    Error::new(ErrorCode::QueryFailed, t!("collection.invalid_source"))
        .with_detail(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
}

/// Types and request policies needed to read a source before any storage or publication decision.
pub trait SourceDomain: Sized + 'static {
    type Request: Clone + Send + Sync + 'static;
    type Description: Send + 'static;
    type Row: Send + 'static;
    type ReadMetrics: Send + 'static;
    type Completion: Send + 'static;

    fn budget(request: &Self::Request) -> &CollectionBudget;
    fn validate_request(request: &Self::Request) -> Result<()>;
    fn source_streams(request: &Self::Request) -> &'static [TelemetryStream];
    /// The retained history that the request asks for, if it asks for any.
    fn interval(request: &Self::Request) -> Option<ReadInterval>;
    fn describe(request: &Self::Request, description: &Self::Description) -> Result<()>;
}

/// One owned native session per collection. A dropped caller must cancel or disconnect the native work.
/// An uncertain session must never return to a pool. Scheduling, persistence and publication stay
/// with the controller.
#[async_trait]
pub trait CaptureSource<D: SourceDomain>: Send {
    /// Report the native observation and its retention evidence.
    async fn describe(&mut self) -> Result<D::Description>;
    async fn read_page(
        &mut self,
        stream: TelemetryStream,
        cursor: Option<&str>,
    ) -> Result<CollectionReadFields<D::Row, String>>;
    /// Drain provisional pages and late errors, recheck native ownership, and obtain the required
    /// completion evidence. An acquired history or a paged snapshot needs its typed final witness.
    async fn finish(&mut self) -> Result<D::Completion>;
    /// Settle cancellation and disconnection before the controller exits its runtime.
    async fn close(&mut self) -> SourceShutdown;
    /// Unavailable when the provider cannot measure native read tasks.
    fn read_metrics(&self) -> Option<D::ReadMetrics> {
        None
    }
    /// Where a read that ended early was, asked after `close`. A source that keeps no account of its read says None
    /// itself: a default would hide that nobody ever answered.
    fn stopped_read(&self) -> Option<StoppedRead>;
    fn query_count(&self) -> u32;
}

/// An acquired history can need a typed completion even after the native reader verified the frame.
pub trait FrozenDomain: SourceDomain<Description: Clone + Sync, Row: RetainedRecord> {
    fn frozen_completion(description: Self::Description, unchanged: bool) -> Self::Completion;
}

pub struct FrozenObservation<D: SourceDomain> {
    pub description: D::Description,
    pub records: Vec<D::Row>,
}

impl<D: SourceDomain> FrozenObservation<D> {
    pub fn for_request(self, request: &D::Request) -> Result<Self> {
        D::describe(request, &self.description)
            .map_err(|mismatch| CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch))?;
        Ok(self)
    }
}

pub type BindFrozenFrame<D, F> = fn(F, &<D as SourceDomain>::Request) -> Result<FrozenObservation<D>>;

pub struct FrozenBinding<D: SourceDomain, F> {
    pub request: D::Request,
    pub envelope_bytes: Option<usize>,
    pub bind: BindFrozenFrame<D, F>,
}

impl<D: SourceDomain, F> FrozenBinding<D, F> {
    pub fn new(request: D::Request, bind: BindFrozenFrame<D, F>) -> Self {
        Self { request, envelope_bytes: None, bind }
    }

    pub fn with_envelope_bytes(request: D::Request, envelope_bytes: usize, bind: BindFrozenFrame<D, F>) -> Self {
        Self { request, envelope_bytes: Some(envelope_bytes), bind }
    }
}

/// Request selection and typed proof supplied by the installed capture domain.
pub trait SnapshotDomain: SourceDomain<Description: Clone + Sync, Row: RetainedRecord> {
    type Dataset: SnapshotStreams + Copy + Sync;
    type Question;
    type Settings;
    fn snapshot_question(request: &Self::Request) -> Result<Option<Self::Question>>;
    fn declaration(description: &Self::Description) -> Option<&PagedSnapshotDescription<Self::Dataset>>;
    fn snapshot_source(record: &Self::Row) -> Option<&str>;
    fn changed() -> Self::Completion;
    fn finish_page(
        description: Self::Description,
        snapshot: StateSnapshotDescription<Self::Dataset>,
        execution: Option<Box<NativeReadContext>>,
        settings: Option<Self::Settings>,
    ) -> Result<Self::Completion>;
}

/// Bind the native header and its rows to the installed record types. Only the pager advances the reader.
pub trait PageBinding<D: SnapshotDomain, Header, Row>: Send {
    fn supports_source_read(&self, _question: D::Question) -> bool {
        false
    }
    fn description(&self, header: &Header) -> Result<D::Description>;
    fn record(&self, row: Row, header: &Header, description: &D::Description) -> Result<SnapshotRecord<D::Row>>;
}

/// Turn the settings a native read reports at its end into the installed ones.
pub trait SettingsBinding<Native, Settings> {
    fn settings(&self, native: Native) -> Settings;
}

/// A read that reports no settings needs no binding for them.
impl<B, Settings> SettingsBinding<std::convert::Infallible, Settings> for B {
    fn settings(&self, never: std::convert::Infallible) -> Settings {
        match never {}
    }
}

pub trait HistoryBinding<D: SourceDomain, Header, Row, Completion>: Send {
    fn source_streams(&self) -> &'static [TelemetryStream];
    fn describe(&self, header: Header) -> Result<D::Description>;
    fn read_page(
        &self,
        page: CollectionReadFields<Row, String>,
        description: &D::Description,
    ) -> Result<CollectionReadFields<D::Row, String>>;
    fn map_page_error(&self, error: Error) -> Result<CollectionReadFields<D::Row, String>> {
        Err(error)
    }
    fn finish(&self, completion: Completion, description: &D::Description) -> Result<D::Completion>;
}

/// Only the installed observation and final evidence know which native context was acquired.
pub trait ProfileDomain: SourceDomain {
    /// `bound` is the context that this read has already bound to its approval, if any. It only supplies what the
    /// description can't know yet, and the caller compares the result with it.
    fn original_execution(
        description: &Self::Description,
        bound: Option<&NativeReadContext>,
    ) -> Result<NativeReadContext>;
    /// Why the server that answered isn't fully known, if the description says it.
    fn unplaced(description: &Self::Description) -> Option<&UnplacedAnswer>;
    fn verified_execution<'a>(
        completion: &'a Self::Completion,
        original: &'a NativeReadContext,
    ) -> Option<&'a NativeReadContext>;
}

/// The host supplies the installed native selection. Authority, budget and lifetime stay with the reader.
pub trait ProfileSelection:
    RecipeSelection<Scope = RecipeCostScope<Self::Diagnostic>, Work: Send + Sync + 'static> + Send + Sync + 'static
{
    type Diagnostic: RecipeDiagnostic<Selector = Self> + Send + Sync + 'static;

    fn validated_budget(request: &Self::Request) -> Option<&CollectionBudget>;
    fn accepts_native_selection(request: &Self::Request, purpose: RecipePurpose, scope: Option<&Self::Scope>) -> bool;
    /// Whether a server of this engine can hold a copy of the database that nobody may write to. A read then has to say
    /// whether it did. The nodes of some engines have no such role, and a read of one can only name the node.
    fn servers_have_role(engine: &EngineId) -> bool;
}
