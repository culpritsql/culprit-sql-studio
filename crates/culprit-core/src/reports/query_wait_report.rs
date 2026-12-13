//! Bind original row and acquisition references to the installed telemetry types.
use crate::telemetry::{CapturedReadRef, CapturedRecordReference, CollectionDescription};

pub type QueryWaitFragmentReport = culprit_mssql::query_store::wait_fragments::QueryWaitFragmentReport<
    CapturedRecordReference,
    CapturedReadRef,
    CollectionDescription,
>;
