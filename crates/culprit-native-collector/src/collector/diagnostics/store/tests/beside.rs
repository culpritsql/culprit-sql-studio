//! One database whose saved history keeps moving must not keep the others from their diagnoses.
use super::*;
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, Inputs, NativeQueue, analyze_pending},
    outbox::{Outbox, PassedOver},
};
use culprit_collector::diagnostics::{DiagnosticQueue, DiagnosticTurn, analyze_next_in, drain_pending_in};
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{CollectionTarget, collector_fleet::ActivityPolicy};
use std::path::Path;
use tokio_util::sync::CancellationToken;

const RELOADS_AND_FIRST: usize = 4;

/// The real queue and the real analysis. Only the history of one database moves, on every try.
struct OneMoves<'a> {
    queue: NativeQueue<'a>,
    moving: CollectionTarget,
    tried: Vec<String>,
}

impl DiagnosticQueue for OneMoves<'_> {
    const MAX_INPUTS: u32 = <NativeQueue<'static> as DiagnosticQueue>::MAX_INPUTS;
    type Input = <NativeQueue<'static> as DiagnosticQueue>::Input;

    async fn next(&mut self) -> Result<Option<Self::Input>> {
        self.queue.next().await
    }

    async fn process(&mut self, input: Self::Input) -> Result<DiagnosticTurn> {
        self.tried.push(input.parent.capture.observation_id.clone());
        if input.source.target == self.moving {
            let moved = locate_error!(DeliveryProblem::Conflict.error(), "diagnostic.commit.head");
            return Ok(DiagnosticTurn::Stale(moved));
        }
        self.queue.process(input).await
    }

    fn set_aside(&mut self, moved: Error) {
        self.queue.set_aside(moved);
    }

    fn turn_ended(&mut self) {
        self.queue.turn_ended();
    }
}

pub(super) fn target(database: &str) -> CollectionTarget {
    let engine = culprit_portable_roster::engine_ids::MSSQL;
    culprit_model::DatabaseIdentity::server(engine, database, "fixture.invalid", 1433, None).into()
}

pub(super) fn poll(files: &mut Files, template: &CollectionDescription, database: &str) -> String {
    poll_of(files, template, database, activity("42"))
}

pub(super) fn poll_of(
    files: &mut Files,
    template: &CollectionDescription,
    database: &str,
    row: ActivityObservation,
) -> String {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget { page_bytes: 128 * 1024, total_bytes: 4 * 1024 * 1024, ..Default::default() },
    };
    let source = CollectionDescription { target: target(database), ..template.clone() };
    let row = ActivityObservation { database: Some(database.into()), ..row };
    shared::seal(files, request, source, vec![row.into()], None).observation_id
}

/// It is analyzed like a poll, but no incident waits for it.
fn snapshot(files: &mut Files, database: &str) -> String {
    let fixture = crate::capture_fixtures::investigations::shared::shared_investigation_fixture();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: Default::default(),
    };
    let source = CollectionDescription { target: target(database), ..fixture.owner_source };
    shared::seal(files, request, source, vec![fixture.owner_record.record], None).observation_id
}

pub(super) async fn reopened(path: &Path) -> Outbox {
    let mut outbox = Outbox::open(test_capture_admission(), path).unwrap();
    outbox.recover().await.unwrap();
    outbox
}

#[tokio::test]
async fn a_database_whose_history_keeps_moving_leaves_the_others_their_diagnoses_also_after_a_restart() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    // The template is the first poll of the database that moves.
    let first = baseline(&mut files, vec![activity("42")], true, 0).observation_id;
    let template = files.diagnostic_input(&first, DIAGNOSTIC_CONTROLLER_VERSION).unwrap().source;
    let moving = template.target.clone();
    let others = [poll(&mut files, &template, "other"), poll(&mut files, &template, "third")];
    let second = baseline(&mut files, vec![activity("42")], true, 2).observation_id;
    let later = poll(&mut files, &template, "other");
    drop(files);

    let cancellation = CancellationToken::new();
    let policies = DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default());
    let policies = policies.unwrap();
    let mut outbox = reopened(&path).await;
    // The runner does one piece at a time, each through a queue of its own.
    let mut tried = vec![];
    for _ in 0..2 {
        let queue = NativeQueue::new(&mut outbox, &policies, None, &cancellation);
        let mut queue = OneMoves { queue, moving: moving.clone(), tried: vec![] };
        assert!(analyze_next_in(&mut queue, &cancellation).await.unwrap());
        tried.append(&mut queue.tried);
    }
    assert_eq!(tried[..RELOADS_AND_FIRST], [&first; RELOADS_AND_FIRST].map(String::clone));
    assert_eq!(tried[RELOADS_AND_FIRST..], others[..1]);
    drop(outbox);

    let mut outbox = reopened(&path).await;
    let health = outbox.delivery();
    let queue = NativeQueue::new(&mut outbox, &policies, None, &cancellation);
    let mut queue = OneMoves { queue, moving, tried: vec![] };
    drain_pending_in(&mut queue, &cancellation).await.unwrap();
    assert_eq!(queue.tried[RELOADS_AND_FIRST - 1..], [first.clone(), others[1].clone(), later]);
    let stale = health.stale_input().await.unwrap().unwrap();
    assert_eq!(stale.moved.unwrap().to_string(), "diagnostic.commit.head");
    assert!(stale.collected_until_ms.is_some());
    drop(health);

    // Once its history rests, that database catches up in its own order.
    for expected in [first, second] {
        let next = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
        assert_eq!(next.parent.capture.observation_id, expected);
        assert_eq!(analyze_pending(&mut outbox, &policies, &cancellation, 1, None).await.unwrap(), 1);
    }
    assert!(outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none());
    assert!(outbox.delivery().stale_input().await.unwrap().is_none());
}

/// The definitions of a whole database can take longer than all polls together.
#[tokio::test]
async fn polls_of_every_database_go_before_an_older_large_capture_and_each_database_keeps_its_order() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let mut files = Files::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let first = baseline(&mut files, vec![activity("42")], true, 0).observation_id;
    let template = files.diagnostic_input(&first, DIAGNOSTIC_CONTROLLER_VERSION).unwrap().source;
    let large = snapshot(&mut files, "large");
    let behind = poll(&mut files, &template, "large");
    let last = poll(&mut files, &template, "other");
    let next = |files: &mut Files, inputs, waiting: &[String]| {
        let waiting = PassedOver { targets: waiting.to_vec(), ..Default::default() };
        let next = files.next_diagnostic_input_beside(DIAGNOSTIC_CONTROLLER_VERSION, inputs, &waiting, 0).unwrap();
        next.map(|(_, input)| {
            let input = input.unwrap();
            (input.parent.capture.observation_id.clone(), input.source.target.telemetry_id().unwrap())
        })
    };
    let mut waiting = vec![];
    for expected in [&first, &last] {
        let (id, target) = next(&mut files, Inputs::Quick, &waiting).unwrap();
        assert_eq!(id, *expected);
        waiting.push(target);
    }
    assert_eq!(next(&mut files, Inputs::Quick, &waiting), None, "the poll behind it builds on its result");
    assert_eq!(next(&mut files, Inputs::All, &waiting).unwrap().0, large);
    assert_ne!(behind, large);
}
