//! Bind the owner-defined candidates to the original host focus and receipt.
use crate::Result;
use crate::telemetry::{ActivityObservation, digest};
use culprit_protocol::CollectionStop;
use serde::Serialize;

mod focus;
pub use culprit_mssql::request_work::page_waits::writers::{
    MAX_PAGE_WAIT_WRITE_ACCESSES, MAX_PAGE_WAIT_WRITER_CANDIDATES, MssqlPageWriteAccess, MssqlPageWritePlanProof,
    PageWriteOperation, PageWriterRelation, PageWriterTargetState,
};
pub use focus::{PageWaitWriterFocus, PageWaitWriterRequest};
pub type PageWaitWriterCandidate =
    culprit_mssql::request_work::page_waits::writers::PageWaitWriterCandidate<ActivityObservation>;
pub type PageWaitWriterObservation =
    culprit_mssql::request_work::page_waits::writers::PageWaitWriterObservation<ActivityObservation>;

fn hash(value: &impl Serialize) -> Result<String> {
    serde_json::to_vec(value).map(|bytes| digest(&bytes)).map_err(|_| crate::locate_error!(invalid()))
}

fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}
