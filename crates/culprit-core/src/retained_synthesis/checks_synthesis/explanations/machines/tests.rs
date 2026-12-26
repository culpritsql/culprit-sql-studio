use super::super::super::incidents::tests::{answered, later, saved};
use crate::{
    Observation,
    evidence::{EvidenceCapture, NativeProjection},
    retained_synthesis::EarlierAnswers,
    telemetry::{
        CollectionDescription, DiagnosticEpisode, DiagnosticOriginalRow, SourceObservation, TelemetryRecord,
        observe_diagnostic_original,
    },
    test_support::captures::{
        ReadOnlyFixture,
        yugabyte_nodes::{NODE, Node, node_reading},
    },
};
use culprit_checks::case::{JudgedExplanation, machines::not_read};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::coverage::StateSourceCoverage;
use culprit_protocol::{StateSnapshotDescription, derived_diagnosis::DerivedMachines};
use culprit_yugabyte_knowledge::storage_wait::{
    YSQL_ASH_SOURCE, YsqlStorageOperation, YsqlStorageRequest, YsqlStorageWaitEvidence,
};

const GB: u64 = 1 << 30;
const OPENED: [&str; 2] = ["2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z"];
const BEFORE: [&str; 2] = ["2020-01-01T11:59:00Z", "2020-01-01T11:59:01Z"];
const AFTER: [&str; 2] = ["2020-01-01T12:04:00Z", "2020-01-01T12:04:01Z"];
const LONG_AFTER: [&str; 2] = ["2020-01-01T12:09:00Z", "2020-01-01T12:09:01Z"];

async fn captured(sequence: u64, (source, rows): (CollectionDescription, Vec<TelemetryRecord>)) -> EvidenceCapture {
    let families = [EvidenceFamily::OperationalSamples];
    ReadOnlyFixture::capture_selected(source, rows, sequence, "2020-01-01T12:10:00Z", &families).await
}

async fn nodes(sequence: u64, at: [&str; 2], gb: u64) -> EvidenceCapture {
    captured(sequence, node_reading(at, Ok(&[Node(NODE, gb * GB, 0.5)]))).await
}

/// Three samples show a request in the same storage wait. This read didn't ask the nodes.
async fn request_waits() -> EvidenceCapture {
    let wait = YsqlStorageWaitEvidence {
        request: YsqlStorageRequest {
            node: NODE.into(),
            database_oid: 16384,
            query_id: "-42".into(),
            request_id: "12345678-1111-2222-3333-444444444444".into(),
            operation: YsqlStorageOperation::Write,
        },
        samples: ["2020-01-01T11:58:58Z", "2020-01-01T11:59:24Z", "2020-01-01T11:59:28Z"].map(str::to_owned),
        transaction_conflict: false,
        process: Some(4711),
    };
    let counters = wait.counters("2020-01-01T11:55:00Z", OPENED[0]).unwrap();
    let row = TelemetryRecord::Operational(Observation::from_counters(YSQL_ASH_SOURCE, counters).unwrap());
    let (mut source, _) = node_reading(OPENED, Ok(&[]));
    let snapshot = source.observation.snapshot().unwrap().clone();
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        records: 1,
        sources: vec![StateSourceCoverage::observed(YSQL_ASH_SOURCE.into(), 1, false)],
        ..snapshot
    });
    captured(1, (source, vec![row])).await
}

fn incident(opened: &NativeProjection<'_>) -> DiagnosticEpisode {
    let (reference, record) = (opened.reference(0).unwrap(), &opened.records()[0].row().record);
    let rows = [DiagnosticOriginalRow { reference: &reference, record }];
    let at = "2020-01-01T12:00:02Z";
    let update = observe_diagnostic_original(opened.source(), opened.original(), &rows, None, &[], at).unwrap();
    let [revision] = update.revisions.as_slice() else { panic!("one incident") };
    revision.episode.clone()
}

fn machines(answer: &JudgedExplanation) -> &DerivedMachines {
    answer.explanation.machines.as_ref().unwrap()
}

/// The one sentence about the node.
fn said(answer: &JudgedExplanation) -> &str {
    let [node] = machines(answer).said.as_slice() else { panic!("{:?}", machines(answer).said) };
    node.text()
}

#[tokio::test]
async fn an_incident_cites_the_read_of_the_nodes_that_is_closest_to_its_beginning() {
    let captures = [request_waits().await, nodes(2, BEFORE, 1).await, nodes(3, AFTER, 9).await];
    let [opened, before, after] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let episode = incident(&opened);
    let answer = answered(&[&opened, &before, &after], &episode, &EarlierAnswers::default());
    assert_eq!(machines(&answer).read.as_ref().unwrap().until, BEFORE[1]);
    assert!(said(&answer).starts_with(&format!("At {}, node {NODE} had 1.0 GB", BEFORE[1])), "{}", said(&answer));
    let cited = |original: &NativeProjection<'_>| {
        let capture = original.original();
        answer.explanation.context_evidence.iter().filter(|cited| cited.capture == *capture).count()
    };
    assert_eq!([cited(&before), cited(&after)], [1, 0]);
    assert!(!answer.explanation.claims.iter().any(|(_, claim)| claim.render().contains("GB")), "it is no cause");
}

#[tokio::test]
async fn a_later_answer_keeps_the_closer_read_after_that_is_gone_and_says_it_once() {
    let captures = [request_waits().await, nodes(2, BEFORE, 1).await, nodes(3, AFTER, 9).await];
    let [opened, before, after] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let episode = incident(&opened);
    let first = answered(&[&opened, &before], &episode, &EarlierAnswers::default());
    let (kept, next) = (saved(first.clone(), &episode), later(&episode));
    let locals: [&[&NativeProjection<'_>]; 5] =
        [&[&opened, &before, &after], &[&opened, &after], &[&opened], &[&after], &[]];
    for local in locals {
        let answer = answered(local, &next, &kept);
        assert_eq!(machines(&answer), machines(&first), "{} originals", local.len());
    }
}

#[tokio::test]
async fn an_answer_that_knew_nothing_of_the_nodes_gets_a_read_that_comes_soon_enough() {
    let captures = [request_waits().await, nodes(2, AFTER, 9).await, nodes(3, LONG_AFTER, 3).await];
    let [opened, after, long_after] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let episode = incident(&opened);
    let nothing = answered(&[&opened, &long_after], &episode, &EarlierAnswers::default());
    assert_eq!(*machines(&nothing), not_read());
    let (kept, next) = (saved(nothing, &episode), later(&episode));
    assert_eq!(machines(&answered(&[&opened, &after], &next, &kept)).read.as_ref().unwrap().until, AFTER[1]);
    assert_eq!(*machines(&answered(&[&opened, &long_after], &next, &kept)), not_read());
}
