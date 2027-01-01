//! One owned session for each independent group of SQL Server snapshot reads.
use crate::{capture_recipes::CaptureRead, session::SqlServerSession};
use culprit_model::Result;
use culprit_protocol::CollectionBudget;

const APPLICATION_PAGE_BYTES: u32 = 8 * 1024 * 1024;

pub fn application_budget() -> CollectionBudget {
    CollectionBudget { page_bytes: APPLICATION_PAGE_BYTES, ..Default::default() }
}

/// The driver supplies lazy sessions for the original endpoint. Each read must await
/// the close of its own session before publishing evidence from that connection.
pub trait ScanSessions: Sync {
    type Session: SqlServerSession;
    fn open(&self, budget: CollectionBudget) -> Self::Session;
    /// The session of a read of the table, and what it may spend: never more than its row says, nor than the scan has left.
    fn declared(&self, read: &CaptureRead, left: &CollectionBudget) -> Result<(Self::Session, CollectionBudget)>;
    fn endpoint(&self) -> (&str, u16);
    fn observation_identity(&self) -> Result<culprit_model::CaptureIdentity>;

    fn application(&self) -> Self::Session {
        self.open(application_budget())
    }

    fn resource_history(&self) -> Self::Session;
    fn resource_counters(&self) -> Self::Session;

    fn operations(&self) -> Self::Session;

    fn query_store(&self) -> crate::query_store::reads::reader::Reader<Self::Session>;
}
