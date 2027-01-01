//! PostgreSQL owns the held native reader for each selected capture.
use crate::{
    PostgresProvider, jobs, native,
    read::{NativeRead, ReadSession},
};
pub use crate::{
    jobs::JobReader,
    native::instance::Instance,
    progress::frozen::ProgressReader,
    telemetry::{
        activity::ActivityReader,
        focused::FocusedReader,
        paged::{LastStatements, PostgresSnapshotReader},
    },
};
use culprit_model::Result;
use culprit_postgres_knowledge::reads::recipes::Releases;
pub use culprit_postgres_knowledge::{paged_capture::PageRead, request_work::acquisition::FocusedProgress};
use culprit_protocol::{CollectionBudget, CollectionSubject, request_work::NativeRequestOrigin};
use culprit_read::NativeProfileGuard;

pub use crate::native::activity::blocking::capture::pid as blocking_pid;
pub use culprit_postgres_knowledge::reads::focused::{
    BlockingRequest, ReadEndpoint, RecoveryRequest, SubscriptionRequest, TransactionRequest,
};

impl PostgresProvider {
    pub fn read_activity(
        &self,
        budget: CollectionBudget,
        guard: Option<NativeProfileGuard>,
        approved: Option<Releases>,
    ) -> ActivityReader {
        ActivityReader::new(self.connector.clone(), budget, guard, approved, self.seen_statements())
    }
    pub fn read_pages(
        &self,
        recipe: PageRead,
        subject: CollectionSubject,
        budget: CollectionBudget,
        guard: Option<NativeProfileGuard>,
        approved: Option<Releases>,
    ) -> PostgresSnapshotReader {
        let last = self.last_statements.clone();
        PostgresSnapshotReader::new(self.connector.clone(), recipe, subject, budget, guard, approved, last)
            .with_seen_statements(self.seen_statements())
    }
    pub fn read_progress(
        &self,
        mode: FocusedProgress,
        origin: NativeRequestOrigin,
        budget: CollectionBudget,
        guard: Option<NativeProfileGuard>,
        approved: Option<Releases>,
    ) -> Result<ProgressReader> {
        ProgressReader::new(self.connector.clone(), mode, origin, budget, guard, approved)
    }
    pub fn read_jobs(
        &self,
        budget: CollectionBudget,
        guard: Option<NativeProfileGuard>,
        approved: Option<Releases>,
    ) -> JobReader {
        jobs::JobReader::new(self.connector.clone(), budget, self.freshness.clone(), guard, approved)
    }
    pub fn read_focused<Q>(
        &self,
        question: Q,
        budget: CollectionBudget,
        guard: Option<NativeProfileGuard>,
        approved: Result<Option<Releases>>,
    ) -> FocusedReader<Q> {
        FocusedReader::new(self.connector.clone(), question, budget, guard, approved)
    }
    pub async fn discover_instance(&self, budget: &CollectionBudget) -> Result<Instance> {
        budget.validate()?;
        let mut reader = ReadSession::new(self.connector.clone(), budget.clone());
        let result = async {
            let metadata = native::metadata::read(&mut reader, &self.connector.host, self.connector.port).await?;
            native::instance::read(&mut reader, metadata.version).await
        }
        .await;
        let result = culprit_read::confirm_shutdown(reader.close().await, result);
        culprit_read::locate_stop(result, reader.stopped_read())
    }
}

#[cfg(test)]
mod tests;
pub use crate::telemetry::snapshot_io::SnapshotIo;
