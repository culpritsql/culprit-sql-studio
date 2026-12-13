//! Supply the request evidence behind the five native focus variants.
use crate::telemetry::{
    ActivityCompilationAdmissionFocusResult, ActivityRequestMemoryFocusResult, ActivityWaitFocusResult,
    PageTaskHolderFocus, PageWaitWriterFocus,
};
use culprit_mssql::facts::{FocusedResult, PageRole};
use culprit_mssql_portable::reports::focus::{CompilationAdmissionMembership, RequestMemoryMembership};
use culprit_protocol::StateSnapshotDescription;

impl FocusedResult for ActivityRequestMemoryFocusResult {
    fn matches_snapshot<D>(&self, snapshot: &StateSnapshotDescription<D>) -> bool {
        self.is_valid()
            && snapshot.records as usize
                == self.peers.len() + usize::from(self.membership == RequestMemoryMembership::Observed)
            && snapshot.observed_from == self.observed_from
            && snapshot.observed_until == self.observed_until
    }
}

impl FocusedResult for ActivityWaitFocusResult {
    fn matches_snapshot<D>(&self, snapshot: &StateSnapshotDescription<D>) -> bool {
        self.is_valid()
            && culprit_mssql::request_work::page_waits::capture::matches_focused_snapshot(
                snapshot,
                &self.observed_from,
                &self.observed_until,
            )
    }
}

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

impl FocusedResult for ActivityCompilationAdmissionFocusResult {
    fn matches_snapshot<D>(&self, snapshot: &StateSnapshotDescription<D>) -> bool {
        self.is_valid()
            && culprit_mssql::request_work::compiler::validates_focused_admission_header(
                snapshot.records,
                self.gateways.len(),
                self.membership == CompilationAdmissionMembership::Observed,
                &snapshot.observed_from,
                &snapshot.observed_until,
                &self.observed_from,
                &self.observed_until,
            )
    }
}
