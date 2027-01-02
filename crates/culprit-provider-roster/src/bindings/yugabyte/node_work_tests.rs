//! The question who worked on a node whose storage is slow, and what the node answers.
use super::{
    captures::{NODE_WORK, bind_yugabyte_node_work, node_work_request},
    focus_fixture::{NODE, row},
};
use culprit_core::{Observation, read_adapter::FrozenObservation, telemetry::*};
use culprit_model::{
    CaptureIdentity, CaptureRevision, StateSourceCoverage, error::ErrorCode, plan::digest, time::SourceContinuity,
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
};
use culprit_yugabyte_knowledge::{
    evidence::ysql_operational_source,
    long_waits::{LONG_WAITS_SOURCE, LongWait, WaitedFor, YsqlStorageOperation},
    node_work::{NODE_WORK_SOURCE, NodeWorkRequest},
    reads::native::node_work::NodeWorkRead,
    source_question::YugabytePrerequisite,
    statements::node_member,
};

const OPENED: [&str; 2] = ["2026-11-15T10:05:00Z", "2026-11-15T10:05:01Z"];
const ASKED: [&str; 2] = ["2026-11-15T10:05:02Z", "2026-11-15T10:05:03Z"];

fn wait() -> LongWait {
    LongWait {
        node: NODE.into(),
        database_oid: 16384,
        query_id: "-42".into(),
        request_id: "12345678-1111-2222-3333-444444444444".into(),
        session_on: None,
        operation: Some(YsqlStorageOperation::Write),
        process: Some(42),
        first: "2026-11-15T10:04:00Z".into(),
        last: "2026-11-15T10:04:40Z".into(),
        waited_for: WaitedFor::Storage { node: NODE.into(), slow_ms: 40_000 },
        silent: vec![],
        unasked: Default::default(),
    }
}

/// The node while it's read, with the start of its process.
fn node(started: &str, at: [&str; 2]) -> NativeReadContext {
    let [observed_from, observed_until] = at.map(String::from);
    let partition = SourcePartition::InstanceLocal { member: node_member(NODE), epoch: Some(started.into()) };
    let target = super::focus_fixture::original_source().target;
    NativeReadContext { target, partition, observed_from, observed_until, database_writable: None }
}

const STARTED: &str = "2026-11-14T00:00:00Z";

pub(crate) fn node_work_question() -> CollectionRequest {
    let request = NodeWorkRequest::of_wait(&wait()).expect("the wait names the node with the slow storage");
    asked_about(&node(STARTED, OPENED), &wait(), request)
}

/// What an incident that this wait opened asks the node that showed it.
pub(crate) fn asked_about(context: &NativeReadContext, wait: &LongWait, request: NodeWorkRequest) -> CollectionRequest {
    let [opened_from, opened_until] = [&context.observed_from, &context.observed_until];
    let counters = wait.counters(&wait.first, opened_from).unwrap();
    let record = TelemetryRecord::Operational(Observation::from_counters(LONG_WAITS_SOURCE, counters).unwrap());
    let source = CollectionDescription {
        target: context.target.clone(),
        partition: SourcePartition::Target,
        source: ysql_operational_source(&wait.node),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::snapshot_acquisition(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: opened_from.clone(),
                observed_until: opened_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(LONG_WAITS_SOURCE.into(), 1)],
            },
            context.clone(),
            None,
        ),
    };
    let capture = CaptureIdentity {
        observation_id: "slow-storage".into(),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"slow storage outbox"),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&context.target.engine()).unwrap();
    let exported = ExportedRecord::new_in(&source, &capture, record, engine).unwrap();
    let basis = DiagnosticEvidenceRef::from_export(&source, &digest(b"slow storage"), &exported, 0).unwrap();
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: context.target.clone(),
        question: NODE_WORK,
        prerequisite: SourceReadPrerequisite::Yugabyte(YugabytePrerequisite::NodeInTrouble {
            request: Box::new(request),
        }),
    };
    let execution = SourceReadExecutionScope::from_context(NODE_WORK, context).unwrap();
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: CollectionBudget { max_snapshot_rows: 1, page_rows: 1, ..CollectionBudget::default() },
    }
}

/// An import sent 71 of 100 calls.
fn answered(started: &str) -> NodeWorkRead {
    let import = row(&[
        ("login", Some("batch")),
        ("database", Some("shop")),
        ("application", Some("nightly-import")),
        ("host", Some("10.2.3.4")),
        ("session_on", Some(NODE)),
        ("process", Some("4820")),
        ("started", None),
        ("query", Some("7")),
        ("database_oid", Some("16384")),
        ("userid", Some("16391")),
        ("amount", Some("71")),
        ("sessions", Some("1")),
        ("same_tablets", Some("true")),
        ("ended", Some("false")),
        ("total", Some("100")),
        ("statement", None),
        ("statement_bytes", None),
        ("statement_cut", None),
    ]);
    let request = node_work_request(&node_work_question()).unwrap();
    let grammar = culprit_yugabyte_portable::PROFILE.grammar();
    let (work, _) = request.answer(ASKED[0].into(), &[import], grammar).unwrap();
    let coverage = StateSourceCoverage::observed(NODE_WORK_SOURCE.into(), 1, true);
    NodeWorkRead { context: node(started, ASKED), work, coverage }
}

#[test]
fn the_read_gets_the_node_and_the_minutes_from_the_incident() {
    let request = node_work_request(&node_work_question()).unwrap();
    assert_eq!(request.node, NODE);
    assert_eq!((request.from.as_str(), request.until.as_str()), ("2026-11-15T10:04:00Z", "2026-11-15T10:04:40Z"));
    // Without its question, nobody knows which node.
    let plain = CollectionRequest { selection: CollectionSelection::plain_activity(), ..node_work_question() };
    assert_eq!(node_work_request(&plain).err().unwrap().code, ErrorCode::QueryFailed);
}

#[test]
fn the_answer_is_one_row_from_the_process_that_had_the_trouble() {
    let request = node_work_question();
    let FrozenObservation { description, records } = bind_yugabyte_node_work(answered(STARTED), &request).unwrap();
    description.matches_request(&request).unwrap();
    assert!(description.observation.covers_request());
    assert_eq!(description.source, NODE_WORK_SOURCE);
    let [TelemetryRecord::Operational(row)] = records.as_slice() else { panic!("one row, not {records:?}") };
    assert_eq!(row.source, NODE_WORK_SOURCE);
    let restarted = answered("2026-11-15T10:05:00Z");
    assert!(bind_yugabyte_node_work(restarted, &request).is_err(), "after a restart the node has other samples");
}
