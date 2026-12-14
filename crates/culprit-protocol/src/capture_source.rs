//! The capture session contract shared by native readers and the collection controller.
use crate::{CollectionBudget, CollectionReadFields, SourceShutdown, TelemetryStream};
use async_trait::async_trait;
use culprit_model::Result;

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
    fn query_count(&self) -> u32;
}
