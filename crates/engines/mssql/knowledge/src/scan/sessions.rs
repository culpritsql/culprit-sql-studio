//! One owned session for each independent group of SQL Server snapshot reads.
use crate::session::SqlServerSession;
use culprit_protocol::CollectionBudget;

const APPLICATION_PAGE_BYTES: u32 = 8 * 1024 * 1024;
const QUERY_STORE_TIMEOUT_MS: u32 = 120_000;

pub fn application_budget() -> CollectionBudget {
    CollectionBudget { page_bytes: APPLICATION_PAGE_BYTES, ..Default::default() }
}

pub fn query_store_budget() -> CollectionBudget {
    CollectionBudget { total_timeout_ms: QUERY_STORE_TIMEOUT_MS, ..application_budget() }
}

/// The driver supplies lazy sessions for the original endpoint. Each read must await
/// the close of its own session before publishing evidence from that connection.
pub trait ScanSessions: Sync {
    type Session: SqlServerSession;
    fn open(&self, budget: CollectionBudget) -> Self::Session;
    fn endpoint(&self) -> (&str, u16);
    fn observation_identity(&self) -> culprit_model::Result<culprit_model::CaptureIdentity>;

    fn application(&self) -> Self::Session {
        self.open(application_budget())
    }

    #[cfg(feature = "plan-codecs")]
    fn query_store(&self) -> crate::query_store::reads::reader::Reader<Self::Session> {
        crate::query_store::reads::reader::Reader::new(self.open(query_store_budget()))
    }
}
