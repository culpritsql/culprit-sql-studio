use super::*;
use crate::{NativeRecordIdentity, SourcePartition, TelemetryStream, custody::EvidenceOrigin};
use FocusedRequestBinding::{Independent, Matched, ParticipantChanged};
use FocusedRequestMembership::{NotObserved, Observed};
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, EngineId, NativeActivityIdentity, SharedResourceIdentity, SharedResourceKind,
};

use std::convert::Infallible;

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
        epoch: Some("started".into()),
        original_observed_at: "2020-01-01T05:59:59Z".into(),
        original: (),
        statement_identity: None,
    })
}

#[test]
fn an_answer_without_the_start_is_whole_only_about_a_session_of_the_same_server() {
    let on = |member: &str| SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: EngineId::from_static("made-up"),
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("cluster"),
            native: NativeIdentity::new(member),
        }),
        epoch: None,
    };
    let focus = asked();
    let NativeRecordIdentity::Activity(actor) = &focus.parent.native_key else { unreachable!() };
    let knows = |polled: Option<&SourcePartition>, read: &SourcePartition| {
        let context = snapshot(1, true).read_context(&focus.target, read, Some(true));
        let asked = polled.map(|partition| RequestOrigin {
            target: &focus.target,
            partition,
            database_writable: Some(true),
            observed_at: &focus.original_observed_at,
            actor,
            statement_identity: None,
            code: None,
        });
        knows_its_server(asked, &context)
    };
    assert!(knows(Some(&on("one")), &on("one")));
    assert!(!knows(Some(&on("one")), &on("two")));
    assert!(!knows(None, &on("one")), "nobody asked about a session");
    let SourcePartition::InstanceLocal { member, .. } = on("one") else { unreachable!() };
    let started = SourcePartition::InstanceLocal { member, epoch: Some("started".into()) };
    assert!(knows(None, &started));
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

/// A list of all requests is only whole if somebody knows whose it is. What was cut off can be shown from any server.
#[test]
fn a_list_of_requests_is_whole_only_from_a_server_that_names_itself_and_its_run() {
    let read = |epoch: Option<&str>, complete, writable| {
        let member = SharedResourceIdentity {
            engine: EngineId::from_static("made-up"),
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("cluster"),
            native: NativeIdentity::new("one"),
        };
        let partition = SourcePartition::InstanceLocal { member: Some(member), epoch: epoch.map(str::to_owned) };
        let snapshot = snapshot(1, complete);
        let context = snapshot.read_context(&asked().target, &partition, Some(writable));
        let result = FocusedRequestResult::<RequestPoint<Infallible, Infallible>> {
            focus: None,
            database_writable: Some(true),
            binding: Independent,
            membership: Observed,
        };
        result.accepts_read(&context, &snapshot.sources[0])
    };
    assert!(read(Some("started"), true, true));
    assert!(!read(None, true, true), "nobody knows from which run of the server the list is");
    assert!(read(None, false, true) && read(Some("started"), false, true));
    assert!(!read(Some("started"), true, false), "another copy of the database answered");
}

/// Work of a server that is shown as that of a database would count against somebody who has nothing to do with it.
#[test]
fn an_answer_is_about_the_server_only_if_the_question_was() {
    use crate::activity::focused_requests::{Point, named_request, request_of_a_server};
    let accepts = |focus: Option<ActivityRequestFocus<Point>>, membership, scope| {
        let focus = focus.map(Box::new);
        let result = FocusedRequestResult { focus, database_writable: None, binding: Matched, membership };
        result.accepts_sample("work", crate::ObservedSample::plain(&"work".into(), "51", scope))
    };
    let (of_a_database, of_a_server) = (|| Some(named_request(true)), || Some(request_of_a_server("started")));
    assert!(accepts(None, Observed, MeasurementScope::Database));
    assert!(accepts(of_a_database(), Observed, MeasurementScope::Database));
    assert!(!accepts(of_a_database(), Observed, MeasurementScope::Server));
    assert!(accepts(of_a_server(), Observed, MeasurementScope::Server));
    assert!(!accepts(of_a_server(), Observed, MeasurementScope::Database));
    assert!(!accepts(of_a_database(), NotObserved, MeasurementScope::Database), "nobody saw it");
}
