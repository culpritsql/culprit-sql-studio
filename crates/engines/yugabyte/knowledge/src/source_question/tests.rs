use super::*;
use crate::{
    diagnostic_incident::YugabyteDiagnosticIncident,
    evidence::{YB_TERMINATED_QUERIES_SOURCE, ended_query::EndedProcess},
    long_waits::{HeldRows, LONG_WAITS_SOURCE, SlowStorage, WaitedFor},
    node_work::{
        NodeWork,
        tests::{FROM, UNTIL, answer, answered, killed, slow_storage, wait},
    },
    operational_fixture::{NODE, OTHER, source},
    statements::node_member,
};
use culprit_model::{
    CaptureIdentity, CaptureRevision, DatabaseIdentity, EngineId, SourceState, UtcInstant, plan::digest,
};
use culprit_protocol::{
    CollectionTarget, DatasetFields, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    REPRESENTATION_VERSION, SourcePartition, TelemetryStream, batch_id,
    own_datasets::{OwnDatasets, ReadHeader},
    own_rows::{Answered, OwnRows, RowFits, RowView, RowsOf},
    source_read::SnapshotReceipts,
};
use culprit_yugabyte_portable::reports::TerminationReason;

type Fact = YugabyteFact<()>;

fn database(engine: EngineId) -> CollectionTarget {
    DatabaseIdentity::server(engine, "shop", "db.example.test", 5433, None).into()
}

/// A read of this node that began at this second after 00:05.
fn read_on(node: &str, second: u32) -> NativeReadContext {
    NativeReadContext {
        target: database(crate::ID),
        partition: SourcePartition::InstanceLocal { member: node_member(node), epoch: Some("started".into()) },
        observed_from: format!("2026-01-03T00:05:{second:02}Z"),
        observed_until: format!("2026-01-03T00:05:{:02}Z", second + 1),
        database_writable: None,
    }
}

fn row(read: &str, source: &str, key: String) -> DiagnosticEvidenceRef {
    let stream = TelemetryStream::OperationalSamples;
    let revision = CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "1".into() };
    DiagnosticEvidenceRef {
        origin: Default::default(),
        batch_id: batch_id(read, stream).unwrap(),
        capture: CaptureIdentity { observation_id: read.into(), revision: Some(revision) },
        manifest_sha256: digest(b"manifest").into(),
        source_scope_id: digest(read.as_bytes()),
        stream,
        native_key: NativeRecordIdentity::Operational { source: source.into(), key },
        record_id: digest(b"record").into(),
        payload_sha256: digest(b"payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    }
}

fn import() -> NodeWork {
    let mut work = answer(slow_storage(NODE), &[answered("nightly-import", "7", "90", "100", false)]);
    work.observed_at = "2026-01-03T00:05:10.500000Z".into();
    work
}

fn about(request: NodeWorkRequest) -> YugabytePrerequisite {
    YugabytePrerequisite::NodeInTrouble { request: Box::new(request) }
}

fn opened_by() -> DiagnosticEvidenceRef {
    row("look", LONG_WAITS_SOURCE, "wait".into())
}

fn saved(work: NodeWork) -> NodeWorkAnswer {
    let observation = row("answer", NODE_WORK_SOURCE, work.key().unwrap());
    let read = SnapshotReceipts {
        basis: opened_by(),
        basis_context: read_on(NODE, 0),
        result: observation.capture_ref(),
        result_context: read_on(NODE, 10),
        source_state: SourceState::Collected,
    };
    NodeWorkAnswer::from_row(read, (&observation, &work)).unwrap()
}

#[test]
fn an_answer_comes_from_the_node_of_the_incident_and_is_about_its_trouble() {
    let answer = saved(import());
    let mut of_another = answer.clone();
    of_another.basis_context = read_on(OTHER, 0);
    let mut without_a_row = answer.clone();
    without_a_row.source_state = SourceState::Empty;
    let mut another_row = answer.clone();
    another_row.work.observed_at = "2026-01-03T00:05:10.600000Z".into();
    let mut at_another_time = answer.clone();
    at_another_time.result_context = read_on(NODE, 20);
    for wrong in [of_another, without_a_row, another_row, at_another_time] {
        assert!(!wrong.is_valid(), "{wrong:?}");
    }
    let answer = YugabyteAnswer::from(answer);
    assert!(answer.belongs_to(&about(slow_storage(NODE))));
    assert!(!answer.belongs_to(&about(killed(None))), "the same node in the same minutes, with another trouble");
}

#[test]
fn the_row_of_a_wait_leads_to_the_node_that_it_was_read_on() {
    let wait = wait(FROM, UNTIL, WaitedFor::Storage { node: NODE.into(), slow_ms: 9_000 });
    let point = wait.counters("2026-01-03T00:00:00Z", "2026-01-03T00:05:00Z").unwrap();
    let of = |context: &NativeReadContext, source| NodeWorkRequest::of_row(context, source, &point);
    let read = read_on(NODE, 0);
    assert_eq!(of(&read, LONG_WAITS_SOURCE), Some(slow_storage(NODE)));
    assert_eq!(of(&read, YB_TERMINATED_QUERIES_SOURCE), None);
    assert_eq!(of(&read_on(OTHER, 0), LONG_WAITS_SOURCE), None);
    let nameless = NativeReadContext { partition: SourcePartition::Target, ..read };
    assert_eq!(of(&nameless, LONG_WAITS_SOURCE), None, "nobody knows which node answered");
}

#[test]
fn a_request_is_about_the_incident_of_its_own_node_and_moment() {
    use YugabyteDiagnosticIncident::{YsqlLockWait, YsqlStorageWait, YsqlTermination};
    let slow = |node: &str| YsqlStorageWait(SlowStorage { node: node.into() });
    let ended = |node: &str, reason, at| {
        YsqlTermination(EndedProcess { node: node.into(), reason, ended_at: UtcInstant::parse(at).unwrap() })
    };
    let kill = ended(NODE, TerminationReason::Sigkill, UNTIL);
    assert!(slow_storage(NODE).is_about(&slow(NODE)) && killed(None).is_about(&kill));
    for other in [slow(OTHER), kill, YsqlLockWait(HeldRows { node: NODE.into() })] {
        assert!(!slow_storage(NODE).is_about(&other), "{other:?}");
    }
    for other in [
        slow(NODE),
        ended(OTHER, TerminationReason::Sigkill, UNTIL),
        ended(NODE, TerminationReason::Sigkill, FROM),
        ended(NODE, TerminationReason::Sigsegv, UNTIL),
    ] {
        assert!(!killed(None).is_about(&other), "{other:?}");
    }
}

#[test]
fn only_a_sample_of_a_database_of_this_engine_leads_to_the_question() {
    let mut nowhere = slow_storage(NODE);
    nowhere.node.clear();
    let [proof, unnamed] = [slow_storage(NODE), nowhere].map(about);
    let (basis, own) = (opened_by(), database(crate::ID));
    assert!(proof.is_shown_by(&basis, &own) && !unnamed.is_shown_by(&basis, &own));
    let setting = DiagnosticEvidenceRef { stream: TelemetryStream::SettingObservations, ..basis.clone() };
    assert!(!proof.is_shown_by(&setting, &own));
    let node = CollectionTarget::Shared(node_member(NODE).unwrap());
    for target in [database(EngineId::from_static("another")), node] {
        assert!(!proof.is_shown_by(&basis, &target), "{target:?}");
    }
}

#[test]
fn a_question_stays_with_the_row_and_the_incident_that_it_was_asked_for() {
    let (proof, own, read) = (about(slow_storage(NODE)), database(crate::ID), read_on(NODE, 0));
    assert!(proof.is_the_request_of(Some(slow_storage(NODE)), &read, &own));
    assert!(!proof.is_the_request_of(Some(slow_storage(OTHER)), &read, &own));
    assert!(!proof.is_the_request_of(None, &read, &own));
    let another = DatabaseIdentity::server(crate::ID, "another", "db.example.test", 5433, None).into();
    assert!(!proof.is_the_request_of(Some(slow_storage(NODE)), &read, &another));

    let slow = |node: &str| YugabyteDiagnosticIncident::YsqlStorageWait(SlowStorage { node: node.into() });
    let (first, later) = (opened_by(), row("next look", LONG_WAITS_SOURCE, "wait".into()));
    assert!(proof.opens(Some(&slow(NODE)), &first, &first));
    for (incident, basis) in [(Some(slow(NODE)), &later), (Some(slow(OTHER)), &first), (None, &first)] {
        assert!(!proof.opens(incident.as_ref(), basis, &first), "{incident:?}");
    }
}

/// Another node can say who worked on a slow one, and only the node itself knows what it killed.
#[test]
fn a_capture_holds_only_the_answer_of_a_node_that_can_know_it() {
    let (capture, execution) = (source(vec![]), read_on(NODE, 10));
    let holds = |execution: &NativeReadContext, single, work: NodeWork| {
        let own = Fact::NodeWork(Box::new(work));
        let rows = RowsOf::Question(YugabyteQuestion::NodeWork, Answered { execution, single });
        Fact::row_fits(&capture, rows, RowView { own: Some(&own), row: &() }).unwrap() == RowFits::Yes
    };
    let one = Some(SourceState::Collected);
    assert!(holds(&execution, one, import()));
    assert!(!holds(&execution, None, import()), "nobody knows whether there were more rows");
    let killer = || NodeWork { request: killed(None), ..import() };
    assert!(holds(&execution, one, killer()) && !holds(&read_on(OTHER, 10), one, killer()));
    assert!(holds(&read_on(OTHER, 10), one, import()));
    let mut elsewhere = execution;
    elsewhere.target = DatabaseIdentity::server(crate::ID, "another", "db.example.test", 5433, None).into();
    assert!(!holds(&elsewhere, one, import()), "the capture is of another database");
}

#[test]
fn an_answer_is_no_row_of_a_capture_that_names_no_question() {
    let capture = source(vec![]);
    let own = Fact::NodeWork(Box::new(import()));
    let rows = RowsOf::Dataset(DatasetFields::Native(YugabyteCaptureDataset::NodeWork));
    assert_eq!(Fact::row_fits(&capture, rows, RowView { own: Some(&own), row: &() }).unwrap(), RowFits::No);
    for (is_bare, fits) in [(true, Some(false)), (false, None)] {
        let read = ReadHeader::<YugabyteCaptureDataset> { snapshot: None, is_bare };
        assert_eq!(Fact::place_fits(YugabyteCaptureDataset::NodeWork, &capture, read), fits, "{is_bare}");
    }
}
