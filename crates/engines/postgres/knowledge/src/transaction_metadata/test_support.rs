//! One selected waiting request, its read context and its follow-up receipt.
use super::{POSTGRES_TRANSACTION_METADATA_SOURCE, TransactionMetadataAnswer, TransactionMetadataWait};
use culprit_model::{ActivityKey, NativeActivityIdentity, SourceState, identity::BlockingRequestState};
use culprit_model::{
    CaptureIdentity, CaptureRevision, DatabaseIdentity,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::digest,
};
use culprit_protocol::{DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity};
use culprit_protocol::{REPRESENTATION_VERSION, SourcePartition, batch_id};

pub(super) fn receipt(id: &str, native_key: NativeRecordIdentity) -> DiagnosticEvidenceRef {
    let stream = native_key.stream();
    DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: CaptureIdentity {
            observation_id: id.into(),
            revision: Some(CaptureRevision {
                outbox_id: "outbox-1".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        manifest_sha256: digest(id.as_bytes()).into(),
        source_scope_id: digest(format!("scope-{id}").as_bytes()),
        stream,
        native_key,
        batch_id: batch_id(id, stream).unwrap(),
        record_id: digest(format!("record-{id}").as_bytes()).into(),
        payload_sha256: digest(format!("payload-{id}").as_bytes()).into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    }
}

pub(super) fn context(at: &str) -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(crate::ID, "shop", "fixture.invalid", 5432, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("system").qualified("kind", "postgres-system-identifier"),
                native: NativeIdentity::new("server").qualified("port", "5432"),
            }),
            epoch: Some("generation".into()),
        },
        observed_from: at.into(),
        observed_until: at.into(),
        database_writable: Some(true),
    }
}

pub(super) fn waiting_key() -> ActivityKey {
    let actor = NativeActivityIdentity { id: "43".into(), generation: "2020-01-01T11:00:00Z".into() };
    ActivityKey {
        session: actor,
        request: Some(NativeActivityIdentity { id: "statement".into(), generation: "2020-01-01T11:59:00Z".into() }),
        transaction: None,
    }
}

pub(super) fn empty_answer() -> (TransactionMetadataAnswer, DiagnosticEvidenceRef) {
    let row = receipt(
        "result",
        NativeRecordIdentity::Operational { source: POSTGRES_TRANSACTION_METADATA_SOURCE.into(), key: digest(b"row") },
    );
    let answer = TransactionMetadataAnswer {
        basis: receipt("basis", NativeRecordIdentity::Activity(waiting_key())),
        basis_context: context("2020-01-01T12:00:00Z"),
        result: row.capture_ref(),
        result_context: context("2020-01-01T12:00:01Z"),
        mechanism: TransactionMetadataWait::Subtransaction,
        source_state: SourceState::Empty,
        observation: None,
        request_end: None,
        overflowed_backends: vec![],
    };
    (answer, row)
}

pub(super) fn observed_answer() -> TransactionMetadataAnswer {
    let (mut answer, row) = empty_answer();
    answer.source_state = SourceState::Collected;
    answer.observation = Some(row);
    answer.request_end = Some(BlockingRequestState::SameStatement);
    assert!(answer.is_valid());
    answer
}

pub(super) mod request;
