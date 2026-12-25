//! Scripted confirmation shares the same session fixtures as the declarations.
use super::OwnedRead;
pub(crate) use culprit_mysql_knowledge::reads::testing::Read;
use culprit_protocol::SourceShutdown;

#[cfg(test)]
/// Scripted host approval for connector tests. Production recipe admission is exercised by Workspace.
pub(crate) struct Approval<F> {
    pub active: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub allows_context: F,
}

#[cfg(test)]
impl<F: Fn(&culprit_protocol::NativeReadContext) -> bool + Send + Sync> culprit_read::NativeProfileApproval
    for Approval<F>
{
    fn approval_is_active(&self) -> bool {
        self.active.load(std::sync::atomic::Ordering::Acquire)
    }

    fn matches_native_context(&self, context: &culprit_protocol::NativeReadContext) -> bool {
        (self.allows_context)(context)
    }
}

#[async_trait::async_trait]
impl OwnedRead for Read {
    fn query_count(&self) -> u32 {
        self.recorded_count()
    }
    fn read_metrics(&self) -> Option<culprit_protocol::read_metrics::ClientReadMetrics> {
        None
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        self.finish()
    }
}
