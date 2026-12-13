//! Bind original row and acquisition references to the installed telemetry types.
use crate::telemetry::{CapturedReadRef, CapturedRecordReference, CollectionDescription};

pub type QueryRuntimeFragmentReport = culprit_mssql_portable::reports::fragments::QueryRuntimeFragmentReport<
    CapturedRecordReference,
    CapturedReadRef,
    CollectionDescription,
>;
