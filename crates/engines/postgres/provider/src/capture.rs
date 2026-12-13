//! PostgreSQL owns the held native reader for each selected capture.
use crate::{
    PostgresProvider, jobs, native,
    read::{NativeRead, ReadSession},
};
pub use crate::{
    jobs::JobReader,
    native::instance::Instance,
    progress::frozen::ProgressReader,
    telemetry::{activity::ActivityReader, focused::FocusedReader, paged::PostgresSnapshotReader},
};
use culprit_model::Result;
pub use culprit_postgres_knowledge::{paged_capture::PageRead, request_work::acquisition::FocusedProgress};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, SourceShutdown, request_work::NativeRequestOrigin,
};
use culprit_read::NativeProfileGuard;

pub use crate::native::activity::blocking::capture::pid as blocking_pid;
pub use crate::native::jobs::bounded_budget as job_budget;
pub use culprit_postgres_knowledge::reads::progress::bounded_budget as progress_budget;
pub use culprit_postgres_knowledge::reads::progress::current_work_budget;
pub use culprit_postgres_knowledge::reads::settings_profile::bounded_budget as settings_budget;
pub use culprit_postgres_knowledge::reads::statement_profile::bounded_budget as statement_budget;
pub use culprit_postgres_knowledge::reads::statement_profile::definitions_budget as definition_budget;
pub use culprit_postgres_knowledge::reads::{
    activity::bounded_budget as activity_budget,
    focused::{BlockingRequest, RecoveryRequest, TransactionRequest},
};
impl PostgresProvider {
    pub fn read_activity(
        &self,
        budget: CollectionBudget,
        guard: Option<NativeProfileGuard>,
        required_major: Option<u32>,
    ) -> ActivityReader {
        ActivityReader::new(self.connector.clone(), budget, guard, required_major)
    }
    pub fn read_pages(
        &self,
        recipe: PageRead,
        subject: CollectionSubject,
        budget: CollectionBudget,
        guard: Option<NativeProfileGuard>,
        required_major: Option<u32>,
    ) -> PostgresSnapshotReader {
        PostgresSnapshotReader::new(self.connector.clone(), recipe, subject, budget, guard, required_major)
    }
    pub fn read_progress(
        &self,
        mode: FocusedProgress,
        origin: NativeRequestOrigin,
        budget: CollectionBudget,
        guard: Option<NativeProfileGuard>,
    ) -> Result<ProgressReader> {
        ProgressReader::new(self.connector.clone(), mode, origin, budget, guard)
    }
    pub fn read_jobs(&self, budget: CollectionBudget) -> JobReader {
        jobs::JobReader::new(self.connector.clone(), budget, self.freshness.clone())
    }
    pub fn read_focused<Q>(
        &self,
        question: Q,
        budget: CollectionBudget,
        guard: Option<NativeProfileGuard>,
        required_major: Result<Option<u32>>,
    ) -> FocusedReader<Q> {
        FocusedReader::new(self.connector.clone(), question, budget, guard, required_major)
    }
    pub async fn discover_instance(&self, budget: &CollectionBudget) -> Result<Instance> {
        budget.validate()?;
        let mut reader = ReadSession::new(self.connector.clone(), budget.clone());
        let result = async {
            let metadata = native::metadata::read(&mut reader, &self.connector.host, self.connector.port).await?;
            native::instance::read(&mut reader, metadata.version).await
        }
        .await;
        if reader.close().await == SourceShutdown::Unconfirmed {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        result
    }
}
pub use crate::native::activity::blocking::capture::bounded_budget as blocking_budget;
pub use crate::native::readable_secondary_recovery::acquire::bounded_budget as readable_secondary_recovery_budget;
pub use crate::native::transaction_metadata::bounded_budget as transaction_metadata_budget;
pub use crate::telemetry::snapshot_io::SnapshotIo;
