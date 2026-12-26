use super::*;
use crate::{
    docdb::{NodeId, NodeResourceRow},
    evidence::{project_resources, unavailable_node},
    operational::decode_node_resource_counters,
};
use culprit_check_kit::own_machines::OwnMachines;
use culprit_model::{
    CaptureIdentity, CaptureRevision, Counter, DatabaseIdentity, MeasurementScope, SourceContinuity, SourceFailure,
    native_counters::NativeCounterSet, resources::SequenceCapacity,
};
use culprit_protocol::{
    DatasetFields::Operational, ObservedSample, ObservedSourceId, SourcePartition, StateSnapshotDescription,
    own_rows::test_support::SavedRead,
};
use culprit_yugabyte_portable::reports::MemoryLimit;
use std::convert::Infallible;

type Fact = YugabyteFact<()>;

const AT: &str = "2026-01-02T03:04:00Z";
const GB: u64 = 1 << 30;
const NODE: &str = "0123456789abcdef0123456789abcdef";
const OTHER: &str = "0123456789abcdef0123456789abcdea";

struct Saved(ObservedSourceId, NativeCounterSet);

impl SavedRow for Saved {
    fn sample(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.0, &self.1.identity.id, self.1.scope)
    }
    fn counters(&self) -> Option<&NativeCounterSet> {
        Some(&self.1)
    }
    fn sequence(&self) -> Option<&SequenceCapacity> {
        None
    }
}

fn row(node: &str) -> NodeResourceRow {
    NodeResourceRow {
        uuid: NodeId::parse(node).unwrap(),
        status: "OK".into(),
        cpu_user: Some(0.75),
        cpu_system: Some(0.125),
        total: Some(Counter::new(16 * GB)),
        available: Some(Counter::new(GB)),
        free: Some(Counter::new(GB / 2)),
        tracked: Some(Counter::new(5 * GB)),
        hard_limit: Some((8 * GB).to_string()),
        soft_limit: Some("-1".into()),
    }
}

/// The node as a live scan shows it, and as the collector saves it.
fn read(row: &NodeResourceRow) -> (NodeResource, Saved) {
    let node = project_resources(row, &mut false);
    let counters = decode_node_resource_counters(Some(row), &node).unwrap();
    (node, Saved(ObservedSourceId::new(YB_SERVERS_METRICS_SOURCE), counters))
}

type Capture<'a> = SavedCapture<'a, Fact, SavedRead<Infallible>, Saved>;

fn captured<Said>(rows: &[Saved], reads: Vec<StateSourceCoverage>, ask: impl FnOnce(&Capture<'_>) -> Said) -> Said {
    let source = SavedRead::<Infallible> {
        target: DatabaseIdentity::server(crate::ID, "shop", "yb.example.test", 5433, None).into(),
        partition: SourcePartition::Target,
        source: crate::evidence::ysql_operational_source(NODE),
        snapshot: StateSnapshotDescription {
            dataset: Operational,
            observed_from: AT.into(),
            observed_until: AT.into(),
            records: rows.len() as u32,
            sources: reads,
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    };
    let identity = CaptureIdentity {
        observation_id: "0f0e0d0c-0b0a-4908-8706-050403020100".into(),
        revision: Some(CaptureRevision { outbox_id: "fixture".into(), owner_epoch: "1".into(), sequence: "1".into() }),
    };
    ask(&SavedCapture {
        identity: &identity,
        source: &source,
        scope: None,
        settings: &[],
        statements: None,
        before: None,
        rows: rows.iter().enumerate().collect(),
        complete: true,
    })
}

fn nodes(rows: &[Saved], reads: Vec<StateSourceCoverage>) -> Option<NodeResources> {
    captured(rows, reads, |capture| SavedNodes::of(capture).unwrap().map(SavedNodes::report))
}

fn measured(rows: u32) -> StateSourceCoverage {
    StateSourceCoverage::collected(YB_SERVERS_METRICS_SOURCE.into(), rows)
}

fn refused(failure: SourceFailure) -> StateSourceCoverage {
    let unread = StateSourceCoverage { state: SourceState::Unavailable, complete_scope: false, ..measured(0) };
    unread.with_failure(Some(failure))
}

fn notes(resources: &NodeResources) -> Vec<String> {
    resources.notes.iter().map(ToString::to_string).collect()
}

#[test]
fn a_saved_node_is_the_one_that_a_live_scan_shows() {
    let unknown = NodeResourceRow { hard_limit: None, tracked: None, ..row(OTHER) };
    for row in [row(NODE), unknown, NodeResourceRow { status: "timed out".into(), ..row(NODE) }] {
        let (live, saved) = read(&row);
        let shown = nodes(&[saved], vec![measured(1)]).unwrap();
        assert_eq!(shown.nodes, [live]);
        assert!(!shown.partial && shown.observed_until == AT);
        assert!(notes(&shown).iter().any(|note| note.contains("shared with other databases")), "{:?}", shown.notes);
    }
    let process = read(&row(NODE)).0.process_memory.unwrap();
    assert_eq!(
        (process.hard_limit, process.soft_limit),
        (Some(MemoryLimit::Bytes(8.0 * GB as f64)), Some(MemoryLimit::Unlimited))
    );
}

#[test]
fn a_capture_without_a_node_says_why_and_one_that_never_asked_says_nothing() {
    assert!(nodes(&[], vec![StateSourceCoverage::collected("pg_stat_database".into(), 0)]).is_none());
    let denied = |rights: &[&str]| refused(SourceFailure::coded(ErrorCode::PermissionDenied, rights));
    for (read, reason) in [
        (measured(0), "yb_servers_metrics listed no node."),
        (denied(&[]), "yb_servers_metrics requires superuser or yb_db_admin."),
        (denied(&["yb_db_admin"]), "yb_db_admin"),
        (refused(SourceFailure::coded(ErrorCode::QueryFailed, &[""; 0])), "Culprit couldn't read yb_servers_metrics"),
    ] {
        let shown = nodes(&[], vec![read]).unwrap();
        assert!(shown.nodes.is_empty() && shown.partial);
        let notes = notes(&shown);
        assert!(notes.len() == 1 && notes[0].contains(reason), "{notes:?}");
    }
    let (_, saved) = read(&row(NODE));
    let some = StateSourceCoverage::observed(YB_SERVERS_METRICS_SOURCE.into(), 1, false);
    let shown = nodes(&[saved], vec![some]).unwrap();
    assert!(shown.partial && notes(&shown).last().unwrap().contains("a node failed"), "{:?}", shown.notes);
}

#[test]
fn a_node_that_never_answered_is_named() {
    let silent = unavailable_node(NODE.into());
    let resources = NodeResources { nodes: vec![silent], ..nodes(&[], vec![measured(0)]).unwrap() };
    let said = Fact::over_time(&[&Fact::NodeResources(Box::new(resources))]);
    let said: Vec<_> = said.iter().map(Message::render).collect();
    assert!(
        said[1].contains(NODE) && said[1].contains("isn't known") && said[1].contains("no numbers once"),
        "{said:?}"
    );
}

#[test]
fn an_incident_gets_the_rows_that_it_can_link_to() {
    let silent = NodeResourceRow { status: "timed out".into(), ..row(OTHER) };
    let rows = [read(&silent).1, read(&row(NODE)).1];
    let left = captured(&rows, vec![measured(2)], |capture| Fact::had_left(capture)).unwrap().unwrap();
    let [node] = &left.machines[..] else { panic!("{:?}", left.machines) };
    assert_eq!(node.position, 1);
    assert_eq!(node.label.render(), format!("Memory and CPU of node {NODE}"));
    assert_eq!(
        node.said.render(),
        format!(
            "At {AT}, node {NODE} had 1.0 GB of its 16.0 GB of memory available, and 88% of its CPU was in use. \
             YB-TServer kept 5.0 GB there, and its own memory limit is 8.0 GB."
        )
    );
    let missing: Vec<_> = left.missing.iter().map(Message::render).collect();
    assert_eq!(missing, [format!("At {AT}, node {OTHER} gave no numbers.")]);
    let never_asked = vec![StateSourceCoverage::collected("pg_stat_database".into(), 0)];
    assert!(captured(&[], never_asked, |capture| Fact::had_left(capture)).unwrap().is_none());
}
