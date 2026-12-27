use super::*;
use crate::{NativeRecordIdentity, SourcePartition, TelemetryStream, custody::EvidenceOrigin};
use FocusedRequestBinding::{Matched, ParticipantChanged};
use FocusedRequestMembership::{NotObserved, Observed};
use culprit_model::{CaptureIdentity, DatabaseIdentity, EngineId, NativeActivityIdentity};

const FROM: &str = "2020-01-01T06:00:00Z";
const UNTIL: &str = "2020-01-01T06:00:01Z";

fn snapshot(records: u32, complete: bool) -> StateSnapshotDescription<String> {
    StateSnapshotDescription {
        dataset: "work".into(),
        observed_from: FROM.into(),
        observed_until: UNTIL.into(),
        records,
        sources: vec![StateSourceCoverage::observed("work".into(), records, complete)],
    }
}

fn asked() -> Box<ActivityRequestFocus<()>> {
    let digest = || "1".repeat(64);
    let session = NativeActivityIdentity { id: "51".into(), generation: "2020-01-01T05:00:00Z".into() };
    let key = ActivityKey { session, request: None, transaction: None };
    let engine = EngineId::from_static("made-up");
    Box::new(ActivityRequestFocus {
        parent: DiagnosticEvidenceRef {
            capture: CaptureIdentity { observation_id: "poll".into(), revision: None },
            origin: EvidenceOrigin::Capture,
            manifest_sha256: digest().into(),
            source_scope_id: digest(),
            stream: TelemetryStream::ActivityObservations,
            native_key: NativeRecordIdentity::Activity(key),
            batch_id: digest(),
            record_id: digest().into(),
            payload_sha256: digest().into(),
            representation_version: crate::REPRESENTATION_VERSION,
            row_ordinal: 0,
        },
        target: DatabaseIdentity::server(engine, "shop", "made-up.invalid", 1, None).into(),
        partition: SourcePartition::InstanceLocal { member: None, epoch: None },
        database_writable: Some(true),
        source: "activity".into(),
        epoch: "started".into(),
        original_observed_at: "2020-01-01T05:59:59Z".into(),
        original: (),
        statement_identity: None,
    })
}

#[test]
fn a_request_is_found_only_by_a_whole_read_that_saw_it_with_the_same_statement() {
    let found = |snapshot: &StateSnapshotDescription<String>, focus, binding, membership| {
        let result = FocusedRequestResult { focus, database_writable: Some(true), binding, membership };
        result.found(snapshot).unwrap().is_some()
    };
    assert!(found(&snapshot(1, true), Some(asked()), Matched, Observed));
    assert!(!found(&snapshot(1, true), None, Matched, Observed), "nobody asked about a request");
    for (records, complete, binding, membership) in [
        (0, true, Matched, Observed),
        (1, false, Matched, Observed),
        (1, true, ParticipantChanged, Observed),
        (1, true, Matched, NotObserved),
    ] {
        assert!(!found(&snapshot(records, complete), Some(asked()), binding, membership));
    }
    let damaged = StateSnapshotDescription { observed_until: "2020-01-01T05:00:00Z".into(), ..snapshot(1, true) };
    let result = FocusedRequestResult {
        focus: Some(asked()),
        database_writable: Some(true),
        binding: Matched,
        membership: Observed,
    };
    assert!(result.found(&damaged).is_err());
}
