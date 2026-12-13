//! Bind each page follow-up to the original request's observed role.
use crate::telemetry::{PageTaskHolderFocus, PageWaitWriterFocus};
use culprit_mssql::facts::PageRole;
use culprit_protocol::StateSnapshotDescription;

impl PageRole for PageTaskHolderFocus {
    fn matches_snapshot<D>(&self, snapshot: &StateSnapshotDescription<D>, database_writable: Option<bool>) -> bool {
        self.is_valid()
            && culprit_mssql::request_work::page_waits::holders::validates_scope_header(
                snapshot.records,
                &snapshot.sources,
                database_writable,
                self.participant.database_writable,
                &self.original_observed_until,
                &snapshot.observed_from,
            )
    }
}

impl PageRole for PageWaitWriterFocus {
    fn matches_snapshot<D>(&self, snapshot: &StateSnapshotDescription<D>, database_writable: Option<bool>) -> bool {
        self.is_valid()
            && culprit_mssql::request_work::page_waits::writers::validates_scope_header(
                snapshot.records,
                database_writable,
                self.waiter.participant.database_writable,
            )
    }
}
