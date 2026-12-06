//! A native history reader holds the original source through all selected streams and the final observation.
use culprit_model::Result;
use culprit_protocol::{CollectionReadFields, SourceShutdown, TelemetryStream};

#[async_trait::async_trait]
pub trait NativeHistoryCapture: Send {
    type Header: Send;
    type Row: Send;
    type Completion: Send;
    type Work: Send;

    async fn observe(&mut self) -> Result<Self::Header>;
    async fn read_page(
        &mut self,
        stream: TelemetryStream,
        cursor: Option<&str>,
    ) -> Result<CollectionReadFields<Self::Row, String>>;
    async fn recheck(&mut self) -> Result<Self::Completion>;
    /// Recheck the original reader's authority before cursor validation or buffered delivery.
    fn check_lifetime(&self) -> Result<()> {
        Ok(())
    }
    fn query_count(&self) -> u32;
    fn read_metrics(&self) -> Option<Self::Work>;
    async fn close(&mut self) -> SourceShutdown;
}
