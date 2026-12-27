//! Which read of a cluster's nodes the analysis of an incident gets, and that it gets the same one after a restart.
use super::{later_history::reopen, statement_incidents::diagnose, *};
use crate::capture_fixtures::{
    diagnostic_originals::ysql_storage_wait_evidence,
    yugabyte_nodes::{NODE, Node, OTHER_NODE, node_reading},
};
use culprit_model::error_detail::CollectionStop;
use culprit_yugabyte_knowledge::evidence::YB_SERVERS_METRICS_SOURCE;

/// The request waits for its storage in a read that ended a second after noon.
pub(super) async fn request_waits(outbox: &mut Outbox, asks_the_nodes: bool) -> CollectionManifest {
    let (mut source, rows) = ysql_storage_wait_evidence();
    if asks_the_nodes {
        let mut snapshot = source.observation.snapshot().unwrap().clone();
        snapshot.sources.push(StateSourceCoverage::collected(YB_SERVERS_METRICS_SOURCE.into(), 0));
        source.observation = SourceObservation::plain_snapshot(snapshot);
    }
    captured_fixture(outbox, source, rows).await
}

/// A read of the nodes at a minute before or after noon, in the database of the incident or in another one.
pub(super) async fn nodes(outbox: &mut Outbox, minute: &str, is_its_database: bool) -> CollectionManifest {
    let (from, until) = (format!("2020-01-01T{minute}:00Z"), format!("2020-01-01T{minute}:01Z"));
    let left = [Node(NODE, 1 << 30, 0.9), Node(OTHER_NODE, 8 << 30, 0.2)];
    let (mut source, rows) = node_reading([&from, &until], Ok(&left));
    if is_its_database {
        source.target = ysql_storage_wait_evidence().0.target;
    }
    captured_fixture(outbox, source, rows).await
}

/// Each analysis with what it got beside its capture. Every one is stopped once and made again after a restart, from the
/// plan that was saved.
async fn analyses(root: &Path, mut outbox: Outbox) -> Vec<Seen> {
    let seen = Arc::new(Mutex::new(vec![]));
    let budget = CompletedCaptureBudget { timeout: std::time::Duration::from_secs(300), ..Default::default() };
    let cancellation = Arc::new(Mutex::new(None));
    let analysis = QueueAnalysis { seen: seen.clone(), cancel: Some(cancellation.clone()) };
    let observer = AutomaticSynthesis::new(Arc::new(analysis), budget).unwrap();
    loop {
        outbox = reopen(outbox, root, &observer).await;
        let owner = OperationGuard::new(budget.timeout).unwrap();
        let operation = owner.handle();
        *cancellation.lock().unwrap() = Some(owner);
        match outbox.delivery().synthesize_pending(&observer, operation, ()).await {
            Ok(SynthesisTurn::Idle) => break,
            Ok(other) => panic!("the analysis was stopped: {other:?}"),
            Err(error) => assert_eq!(error.detail, CollectionStop::Cancelled.error().detail),
        }
        outbox = reopen(outbox, root, &observer).await;
        assert!(matches!(turn(&outbox, &observer).await, SynthesisTurn::Committed { .. }));
    }
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    let of_a_capture = |twice: &[Seen]| {
        let [stopped, made] = twice else { panic!("each analysis is made twice") };
        assert_eq!((&stopped.primary, &stopped.context), (&made.primary, &made.context), "a restart changes nothing");
        assert_eq!(stopped.refused_machines, made.refused_machines);
        made.clone()
    };
    seen.chunks(2).map(of_a_capture).collect()
}

/// What the analysis of the incident got beside the capture that opened it.
async fn beside_the_incident(
    root: &Path,
    mut outbox: Outbox,
    captures: usize,
    opened: &DiagnosticCaptureRef,
) -> Vec<DiagnosticCaptureRef> {
    for _ in 0..captures {
        diagnose(&mut outbox).await;
    }
    let analyses = analyses(root, outbox).await;
    let of_the_incident: Vec<_> = analyses.into_iter().filter(|seen| seen.context.contains(opened)).collect();
    let [incident] = of_the_incident.as_slice() else { panic!("{} incidents", of_the_incident.len()) };
    incident.context.iter().filter(|capture| *capture != opened).cloned().collect()
}

#[tokio::test]
async fn an_incident_gets_the_read_of_the_nodes_that_is_closest_to_its_beginning() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    nodes(&mut outbox, "11:50", true).await;
    let closest = nodes(&mut outbox, "11:59", true).await;
    nodes(&mut outbox, "12:00", false).await;
    let opened = request_waits(&mut outbox, false).await;
    nodes(&mut outbox, "12:04", true).await;
    let (opened, closest) = (original(&root, &opened), original(&root, &closest));
    assert_eq!(beside_the_incident(&root, outbox, 5, &opened).await, [closest]);
}

/// Only the diagnosis is late here. Every capture is analyzed as soon as it's there, so no analysis holds an old read.
#[tokio::test]
async fn a_late_diagnosis_still_finds_the_read_of_the_nodes_that_is_closest_to_the_beginning() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let prompt = automatic(Arc::default(), None);
    install(&mut outbox, &prompt).await;
    nodes(&mut outbox, "11:57", true).await;
    let opened = request_waits(&mut outbox, false).await;
    let closest = nodes(&mut outbox, "12:01", true).await;
    for minute in ["12:02", "12:03", "12:04"] {
        turns(&outbox, &prompt).await;
        nodes(&mut outbox, minute, true).await;
    }
    turns(&outbox, &prompt).await;
    let (opened, closest) = (original(&root, &opened), original(&root, &closest));
    assert_eq!(beside_the_incident(&root, outbox, 6, &opened).await, [closest]);
}

/// No incident refers to such a read. So whoever explains the incident learns from the queue which one goes without it.
#[tokio::test]
async fn an_analysis_knows_when_the_nodes_were_read_if_that_read_can_not_be_used() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    let closest = nodes(&mut outbox, "11:59", true).await;
    let opened = request_waits(&mut outbox, false).await;
    diagnose(&mut outbox).await;
    let whole = automatic(Arc::new(Mutex::new(vec![])), None);
    let mut outbox = reopen(outbox, &root, &whole).await;
    assert!(turns(&outbox, &whole).await > 0);
    damage(&root, &closest);
    let (opened, closest) = (original(&root, &opened), original(&root, &closest));
    diagnose(&mut outbox).await;
    let analyses = analyses(&root, outbox).await;
    let of_the_incident: Vec<_> = analyses.iter().filter(|seen| seen.context.contains(&opened)).collect();
    let [incident] = of_the_incident.as_slice() else { panic!("{} incidents", of_the_incident.len()) };
    assert_eq!(incident.context, [opened]);
    let read = ReadInterval { from: "2020-01-01T11:59:00Z".into(), until: "2020-01-01T11:59:01Z".into() };
    assert_eq!(incident.refused_machines, [(closest, read)]);
}

/// The queue can't say of the closest read that it is one. It still knows when it was collected, so the incident doesn't pass
/// off a later read as the closest. The reads that come after it are saved as always.
#[tokio::test]
async fn a_broken_entry_of_the_closest_read_costs_only_that_read() {
    let temporary = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temporary);
    // Without an analysis the queue remembers nothing of a capture that could break.
    install(&mut outbox, &automatic(Arc::default(), None)).await;
    let closest = original(&root, &nodes(&mut outbox, "11:59", true).await);
    let (from, until) = ("2020-01-01T11:59:00Z", "2020-01-01T11:59:01Z");
    let broken = format!("source_json='{{}}',collected_from='{from}',collected_until='{until}'");
    change_entry(&outbox, &closest, &broken).await;
    let opened = request_waits(&mut outbox, false).await;
    let later = nodes(&mut outbox, "12:03", true).await;
    let (opened, later) = (original(&root, &opened), original(&root, &later));
    for _ in 0..3 {
        diagnose(&mut outbox).await;
    }
    let analyses = analyses(&root, outbox).await;
    let of_the_incident: Vec<_> = analyses.iter().filter(|seen| seen.context.contains(&opened)).collect();
    let [incident] = of_the_incident.as_slice() else { panic!("{} incidents", of_the_incident.len()) };
    assert_eq!(incident.context, [opened, later]);
    let read = ReadInterval { from: from.into(), until: until.into() };
    assert_eq!(incident.refused_machines, [(closest, read)]);
}

#[tokio::test]
async fn an_incident_gets_no_read_from_long_ago_and_none_if_its_own_capture_asked_the_nodes() {
    for (minute, asks_the_nodes) in [("11:50", false), ("11:59", true)] {
        let temporary = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temporary);
        nodes(&mut outbox, minute, true).await;
        let opened = request_waits(&mut outbox, asks_the_nodes).await;
        let opened = original(&root, &opened);
        assert_eq!(beside_the_incident(&root, outbox, 2, &opened).await, [], "{minute}");
    }
}
