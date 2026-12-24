//! One database whose saved history keeps moving must not keep the others from their diagnoses.
use super::*;
use crate::collector::{
    capture::test_capture_admission,
    diagnostics::{DiagnosticPolicies, NativeQueue, analyze_pending},
    outbox::Outbox,
};
use culprit_collector::diagnostics::{DiagnosticQueue, DiagnosticTurn, analyze_pending_in, drain_pending_in};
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

fn target(database: &str) -> CollectionTarget {
    let engine = culprit_portable_roster::engine_ids::MSSQL;
    culprit_model::DatabaseIdentity::server(engine, database, "fixture.invalid", 1433, None).into()
}

fn poll(files: &mut Files, template: &CollectionDescription, database: &str) -> String {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget { page_bytes: 128 * 1024, total_bytes: 4 * 1024 * 1024, ..Default::default() },
    };
    let source = CollectionDescription { target: target(database), ..template.clone() };
    let row = ActivityObservation { database: Some(database.into()), ..activity("42") };
    shared::seal(files, request, source, vec![row.into()], None).observation_id
}

async fn reopened(path: &Path) -> Outbox {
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
    let health = outbox.delivery();
    let queue = NativeQueue::new(&mut outbox, &policies, None, &cancellation);
    let mut queue = OneMoves { queue, moving: moving.clone(), tried: vec![] };
    // Its place in the turn is used up, so this turn has room for two of the others.
    assert_eq!(analyze_pending_in(&mut queue, &cancellation, 3).await.unwrap(), 2);
    assert_eq!(queue.tried[..RELOADS_AND_FIRST], [&first; RELOADS_AND_FIRST].map(String::clone));
    assert_eq!(queue.tried[RELOADS_AND_FIRST..], others);
    let stale = health.stale_input().await.unwrap().unwrap();
    assert_eq!(stale.moved.unwrap().as_str(), "diagnostic.commit.head");
    assert!(stale.collected_until_ms.is_some());
    drop((health, outbox));

    let mut outbox = reopened(&path).await;
    let queue = NativeQueue::new(&mut outbox, &policies, None, &cancellation);
    let mut queue = OneMoves { queue, moving, tried: vec![] };
    drain_pending_in(&mut queue, &cancellation).await.unwrap();
    assert_eq!(queue.tried[RELOADS_AND_FIRST - 1..], [first.clone(), later]);

    // Once its history rests, that database catches up in its own order.
    for expected in [first, second] {
        let next = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
        assert_eq!(next.parent.capture.observation_id, expected);
        assert_eq!(analyze_pending(&mut outbox, &policies, &cancellation, 1, None).await.unwrap(), 1);
    }
    assert!(outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().is_none());
    assert!(outbox.delivery().stale_input().await.unwrap().is_none());
}
