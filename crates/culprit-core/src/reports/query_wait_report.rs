//! Bind original row and acquisition references to the installed telemetry types.
use crate::telemetry::CollectionDescription;
use culprit_protocol::captured_snapshot::{CapturedReadRef, CapturedRecordReference};

pub type QueryWaitFragmentReport = culprit_mssql::query_store::wait_fragments::QueryWaitFragmentReport<
    CapturedRecordReference,
    CapturedReadRef,
    CollectionDescription,
>;
