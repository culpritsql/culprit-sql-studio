//! Captures and questions from `fixtures/retained`. The test of the recorded captures in Workspace keeps them current.
//! `culprit_core::telemetry::fixture::recorded` has more captures.
use culprit_core::telemetry::{
    ActivityRequestFocus, CollectionDescription, CollectionSelection, DiagnosticInvestigationIntent, ExportedRecord,
    SnapshotDataset, SourceReadExecutionScope, SourceReadFocus, TelemetryRecord,
};
use culprit_protocol::NativeReadContext;

/// A dataset that only another engine has.
pub(super) fn foreign_dataset(engine: &str, name: &str) -> SnapshotDataset {
    serde_json::from_value(serde_json::json!({ engine: name })).unwrap()
}

/// A source with its rows.
type Capture = (CollectionDescription, Vec<TelemetryRecord>);

macro_rules! saved {
    ($($(#[$doc:meta])* $name:ident: $type:ty,)*) => {$(
        $(#[$doc])*
        pub(super) fn $name() -> $type {
            let saved = include_str!(concat!("../../../../../fixtures/retained/mssql_", stringify!($name), ".json"));
            serde_json::from_str(saved).expect(stringify!($name))
        }
    )*};
}

saved! {
    cache_entry_memory: Capture,
    page_task_holders: Capture,
    page_writers: Capture,
    /// Its plan has a parameter whose binding is missing.
    retained_plan: Capture,
    scalar_blocking: Capture,
    shared_worker_queue: Capture,
    temporary_space: Capture,
    worker_queue: Capture,

    /// The poll that found a waiting request, its row, and the request that a question names.
    compiler_wait: (CollectionDescription, ExportedRecord, ActivityRequestFocus),
    request_memory_wait: (CollectionDescription, ExportedRecord, ActivityRequestFocus),

    /// A question about the cached plan of a request, and the database that the scripted server has.
    cached_plan_question: (NativeReadContext, SourceReadFocus),
    compilation_history_question: CollectionSelection,
    /// A question, and the capture that raised it.
    execution_profile_question: (CollectionDescription, SourceReadFocus),
    output_grant_question: (CollectionDescription, SourceReadFocus, SourceReadExecutionScope),
    relational_input_question: (CollectionDescription, SourceReadFocus),
    secondary_recovery_question: CollectionSelection,

    page_wait_investigation: DiagnosticInvestigationIntent,
}
