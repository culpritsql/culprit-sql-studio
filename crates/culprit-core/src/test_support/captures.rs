//! Minimal recorded inputs for Core tests that need private interpretation or admission.
use crate::telemetry::{CollectionDescription, NativeRange, ObservationReferences, TelemetryRecord};
use culprit_protocol::ReferenceCoverage;

type Original = (CollectionDescription, Vec<TelemetryRecord>);

/// The activity roster and the measured page are independently captured originals.
pub(crate) fn page_investigation_reference(
    key: culprit_protocol::NativeRecordIdentity,
    ordinal: u32,
) -> culprit_protocol::DiagnosticEvidenceRef {
    use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
    use culprit_protocol::{DiagnosticEvidenceRef, REPRESENTATION_VERSION, TelemetryStream, batch_id};
    let stream = key.stream();
    let (frame, sequence) = match stream {
        TelemetryStream::ActivityObservations => ("original-roster", "1"),
        TelemetryStream::OperationalSamples => ("measured-page", "2"),
        _ => panic!("a page investigation only joins a page with its original activity roster"),
    };
    DiagnosticEvidenceRef {
        capture: CaptureIdentity {
            observation_id: frame.into(),
            revision: Some(CaptureRevision {
                outbox_id: "page-fixture".into(),
                owner_epoch: "1".into(),
                sequence: sequence.into(),
            }),
        },
        batch_id: batch_id(frame, stream).unwrap(),
        manifest_sha256: digest(format!("{frame}-manifest").as_bytes()),
        source_scope_id: digest(format!("{frame}-scope").as_bytes()),
        stream,
        native_key: key,
        record_id: digest(format!("{frame}-{ordinal}").as_bytes()),
        payload_sha256: digest(b"payload"),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: ordinal,
    }
}

/// A complete follow-up inventory has its own identity and retains the original scope.
pub(crate) fn empty_inventory_after(
    original: &culprit_protocol::DiagnosticEvidenceRef,
) -> culprit_protocol::DiagnosticCaptureRef {
    let mut next = original.capture_ref();
    next.capture.observation_id.push_str("-empty-inventory");
    let revision = next.capture.revision.as_mut().expect("a qualified original");
    revision.sequence = revision.sequence.parse::<u64>().unwrap().checked_add(1).unwrap().to_string();
    next.manifest_sha256 = culprit_model::plan::digest(next.capture.observation_id.as_bytes());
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
sample!(statement_work, Original);
sample!(activity, Original);
sample!(check_constraints, Original);
sample!(relational_input, Original);
sample!(blocking_context, Original);

pub(crate) struct NativeCases;

impl culprit_evidence::analytical::test_support::retained::FixtureBinding for NativeCases {
    type Domain = NativeRange;

    fn owner(id: &culprit_model::EngineId) -> culprit_model::ResolvedEngine {
        culprit_portable_roster::builtin_subset(std::slice::from_ref(id)).unwrap().require(id).unwrap()
    }

    fn references(source: &CollectionDescription, records: &[TelemetryRecord]) -> ReferenceCoverage {
        records.iter().collect::<ObservationReferences>().coverage(true, Some(source))
    }
}

pub(crate) type ReadOnlyFixture = culprit_evidence::analytical::test_support::read_only::ReadOnlyFixture<NativeCases>;
pub(crate) type Recovery = culprit_evidence::analytical::test_support::retained::Recovery<NativeCases>;
