//! Bind original row and acquisition references to the installed telemetry types.
use crate::telemetry::CollectionDescription;
use culprit_protocol::captured_snapshot::{CapturedReadRef, CapturedRecordReference};

pub type QueryRuntimeFragmentReport = culprit_mssql_portable::reports::fragments::QueryRuntimeFragmentReport<
    CapturedRecordReference,
    CapturedReadRef,
    CollectionDescription,
>;
