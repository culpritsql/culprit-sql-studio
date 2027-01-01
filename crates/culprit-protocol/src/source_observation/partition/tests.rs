//! What a capture may say about the server that it was read from.
use super::*;
use crate::{
    StateSnapshotDescription, TelemetryStream,
    diagnostic_scope::DiagnosticPeriod,
    source_observation::{BlockingReceipt, CollectionSource, RequestReceipt, SampleProof, SampleScope, SnapshotProof},
};
use culprit_model::{
    DatabaseIdentity, EngineId, NativeIdentity, Result, SharedResourceIdentity, SourceContinuity,
    coverage::{HiddenStart, UnplacedAnswer},
};
use serde::Serialize;

#[derive(Serialize, PartialEq)]
struct Waits;

impl DiagnosticSource for Waits {
    fn period(&self) -> DiagnosticPeriod {
        DiagnosticPeriod::Current
    }
}

type Capture = SourceObservation<(), (), NoHeader, NoHeader, DiagnosticScope<Waits>, NoHeader>;

pub(crate) fn target() -> CollectionTarget {
    DatabaseIdentity::server(EngineId::from_static("fixture"), "orders", "db.example.test", 1000, None).into()
}

/// `None` stands for what the server didn't say about itself.
fn server(name: Option<&str>, epoch: Option<&str>) -> SourcePartition {
    let member = |name: &str| SharedResourceIdentity {
        engine: target().engine(),
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("cluster"),
        native: NativeIdentity::new(name),
    };
    SourcePartition::InstanceLocal { member: name.map(member), epoch: epoch.map(str::to_owned) }
}

fn coverage(complete: bool, hides_its_start: bool) -> StateSourceCoverage {
    let answer = UnplacedAnswer::new("started_at", None).needs("SEE THE START");
    let hidden_start = hides_its_start.then(|| Box::new(HiddenStart { answer, ran_since: None }));
    StateSourceCoverage { hidden_start, ..StateSourceCoverage::observed("waits".into(), 1, complete) }
}

fn poll(epoch: Option<&str>, coverage: StateSourceCoverage) -> Capture {
    let mut snapshot = crate::activity::tests::description(1, coverage.complete_scope);
    snapshot.epoch = epoch.map(str::to_owned);
    snapshot.coverage = coverage;
    Capture::Activity { snapshot, header: None, scope: None }
}

fn list(coverage: StateSourceCoverage) -> Capture {
    let snapshot = StateSnapshotDescription {
        dataset: (),
        observed_from: "2020-01-01T06:00:00Z".into(),
        observed_until: "2020-01-01T06:00:01Z".into(),
        records: 1,
        sources: vec![coverage],
    };
    assert!(snapshot.is_valid());
    Capture::Snapshot { snapshot, header: None, scope: None }
}

/// "Nobody waits any more" and "this table is gone" are read out of whole lists, and only next to a list of the same server.
#[test]
fn a_list_is_whole_only_from_a_server_that_names_itself_and_says_its_run_or_that_it_hides_it() {
    let (known, silent, unnamed) = (server(Some("one"), Some("run")), server(Some("one"), None), server(None, None));
    for (partition, epoch, complete, hides_its_start, accepted) in [
        (&known, Some("run"), true, false, true),
        (&silent, None, true, true, true),
        (&silent, None, true, false, false),
        (&unnamed, None, true, true, false),
        // What was cut off proves only what it shows.
        (&silent, None, false, false, true),
        (&unnamed, None, false, false, true),
    ] {
        let read = || coverage(complete, hides_its_start);
        for capture in [poll(epoch, read()), list(read())] {
            let accepts = capture.matches_source_namespace("waits", &target(), partition);
            assert_eq!(accepts, accepted, "{partition:?} with complete={complete} and hidden={hides_its_start}");
        }
    }
    assert!(!poll(Some("run"), coverage(true, false)).matches_source_namespace(
        "waits",
        &target(),
        &server(Some("one"), Some("next run"))
    ));
}

/// The captures here have no header, so nobody asks for one.
pub(crate) enum NoHeader {}

impl BlockingReceipt for NoHeader {
    fn focus_key(&self) -> Result<String> {
        match *self {}
    }
    fn accepts_header(&self, _: &crate::ActivitySnapshotDescription) -> bool {
        match *self {}
    }
}
impl RequestReceipt<()> for NoHeader {
    fn focus_key(&self) -> Result<Option<String>> {
        match *self {}
    }
    fn accepts_header(&self, _: &StateSnapshotDescription<()>) -> bool {
        match *self {}
    }
}
impl SampleScope for NoHeader {
    fn sample_proof(&self, _: &SampleHistoryHeader) -> Option<&dyn SampleProof> {
        match *self {}
    }
}
impl SnapshotProof<()> for NoHeader {
    fn scope_database_writable(&self) -> Option<bool> {
        match *self {}
    }
    fn investigation_database_writable(&self, _: bool) -> Option<Option<bool>> {
        match *self {}
    }
    fn snapshot_collection(&self, _: &StateSnapshotDescription<()>) -> crate::TelemetryCollection<()> {
        match *self {}
    }
    fn scope_focus_key(&self) -> Result<Option<String>> {
        match *self {}
    }
    fn snapshot_scope_covers_request(&self, _: &StateSnapshotDescription<()>) -> bool {
        match *self {}
    }
}

pub(crate) struct Saved<Observation> {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub observation: Observation,
}

impl<Observation> CollectionSource for Saved<Observation> {
    type Observation = Observation;
    fn observation(&self) -> &Observation {
        &self.observation
    }
    fn source_name(&self) -> &str {
        "waits"
    }
    fn continuity(&self) -> &SourceContinuity {
        &SourceContinuity::Unverified
    }
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        (&self.target, &self.partition)
    }
    fn partition_is_consistent(&self) -> bool {
        true
    }
}

/// Two runs of a server count from zero. Without the run, an export would put the numbers of both under one name.
#[test]
fn the_hours_of_a_server_leave_only_with_its_run_and_its_deadlocks_also_without() {
    let exports = |partition: SourcePartition, stream| {
        let source = Saved { target: target(), partition, observation: list(coverage(false, false)) };
        Capture::check_export_partition(&source, stream).is_ok()
    };
    let silent = || server(Some("one"), None);
    assert!(exports(server(Some("one"), Some("run")), TelemetryStream::QueryRuntime));
    assert!(!exports(silent(), TelemetryStream::QueryRuntime));
    assert!(exports(silent(), TelemetryStream::DeadlockEvents), "each of them says when it happened");
    assert!(!exports(server(None, Some("run")), TelemetryStream::DeadlockEvents));
}

/// A list of everybody on a server proves who is gone there, and its rows are shown for each database of the server.
#[test]
fn a_poll_is_of_a_whole_server_only_if_it_looked_at_everybody_in_the_same_run() {
    use crate::activity::focused_requests::{named_request, request_of_a_server};
    use culprit_model::ActivityScopeBasis;
    let asked = request_of_a_server("run");
    let poll = |epoch: &str, population| {
        let mut snapshot = crate::activity::tests::description(1, true);
        (snapshot.epoch, snapshot.population) = (Some(epoch.into()), population);
        snapshot.scope = MeasurementScope::Server;
        assert!(snapshot.is_valid());
        Capture::Activity { snapshot, header: None, scope: None }
    };
    let (everybody, some) =
        (ActivityPopulation::UserSessionsCurrentRequestsAndBlockers, ActivityPopulation::ClientBackends);
    let is_whole = |poll: &Capture| poll.has_qualified_instance_activity(&asked.target, &asked.partition);
    assert!(is_whole(&poll("run", everybody)));
    assert!(!is_whole(&poll("run", some)), "it left somebody out");
    assert!(!is_whole(&poll("next run", everybody)));

    let holds = |poll: &Capture, scope| {
        let mut row = asked.original.clone();
        row.scope = scope;
        poll.holds_row_of(&asked.target, &asked.partition, &row)
    };
    assert!(holds(&poll("run", everybody), ActivityScopeBasis::InstanceMember));
    assert!(!holds(&poll("run", everybody), ActivityScopeBasis::RequestDatabase), "a row of a poll of one database");
    assert!(!holds(&poll("next run", everybody), ActivityScopeBasis::InstanceMember));

    let of_a_database = named_request(true);
    let capture = self::poll(Some("run"), coverage(true, false));
    let holds = |row| capture.holds_row_of(&of_a_database.target, &of_a_database.partition, row);
    assert!(holds(&of_a_database.original) && !holds(&asked.original), "a row of a poll of the server");
}
