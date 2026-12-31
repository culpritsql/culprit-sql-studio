//! Minimal recorded inputs for Core tests that need private interpretation or admission.
use crate::telemetry::{
    CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord,
};

#[allow(dead_code, reason = "The tests of the collector and of Workspace also use a second node")]
#[path = "../../../../tests/support/capture_fixtures/yugabyte_nodes.rs"]
pub(crate) mod yugabyte_nodes;

#[allow(dead_code, reason = "The tests of the collector and of Workspace also use its other readings")]
#[path = "../../../../tests/support/capture_fixtures/mysql_digest.rs"]
pub(crate) mod mysql_digest;

type Original = (CollectionDescription, Vec<TelemetryRecord>);

/// A complete follow-up inventory has its own identity and retains the original scope.
pub(crate) fn empty_inventory_after(
    original: &culprit_protocol::DiagnosticEvidenceRef,
) -> culprit_protocol::DiagnosticCaptureRef {
    let mut next = original.capture_ref();
    next.capture.observation_id.push_str("-empty-inventory");
    let revision = next.capture.revision.as_mut().expect("a qualified original");
    revision.sequence = revision.sequence.parse::<u64>().unwrap().checked_add(1).unwrap().to_string();
    next.manifest_sha256 = culprit_model::plan::digest(next.capture.observation_id.as_bytes()).into();
    next
}

macro_rules! sample {
    ($name:ident, $ty:ty) => {
        pub(crate) fn $name() -> $ty {
            serde_json::from_slice(include_bytes!(concat!(
                "../../../../fixtures/retained/",
                stringify!($name),
                ".json"
            )))
            .expect(concat!("invalid retained input ", stringify!($name)))
        }
    };
}
sample!(orders_history, Original);
sample!(suspect_denied, Original);
sample!(finding, (CollectionDescription, crate::DerivedFinding));
sample!(query_reference, culprit_protocol::DiagnosticEvidenceRef);
sample!(clickhouse_source, CollectionDescription);
sample!(task_row, TelemetryRecord);
sample!(memory_row, TelemetryRecord);
sample!(file_io_row, TelemetryRecord);
sample!(instance_resources, Original);
sample!(settings, Original);
sample!(backup_history, Original);
sample!(table_storage, Original);
sample!(storage, Original);
sample!(memory_clerks, Original);
sample!(session_memory, Original);
sample!(statement_work, Original);
sample!(activity, Original);
sample!(check_constraints, Original);
sample!(relational_input, Original);
sample!(blocking_context, Original);

pub(crate) use crate::telemetry::fixture::{ReadOnlyFixture, Recovery};
