//! Follows the samples of a node's sessions from the saved rows to the published finding.
use crate::capture_fixtures::cleanup::{CleanupCase, cleanup_evidence};
use culprit_core::{Observation, ObservationBody, telemetry::*};
use culprit_model::{
    DatabaseIdentity, StateSourceCoverage,
    derived_diagnosis::DerivedOutputCoverage,
    format,
    ledger::EarlierPages,
    waits::{ActivityEvent, ActivityPeriod},
    workload::CounterScope,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::SourcePartition;
use culprit_yugabyte_knowledge::{
    evidence::ysql_operational_source,
    operational::{OperationalRow, SampledWindow, decode_ash_event_counters, sampled_window},
    storage_wait::YSQL_ASH_SOURCE,
};

use super::{
    operational_tests::{RECORDED_AT, after, display, policy, seal_operational},
    repeated_wait_tests::keep,
};

const NODE: &str = "0123456789abcdef0123456789abcdef";
const DATABASE: u32 = 16384;
/// 2020-01-01T00:00:00Z.
const MIDNIGHT: i64 = 1_577_836_800;
const WINDOW: i64 = 1_800;

/// The samples of half an hour. Query 42 has so many of them, and other work has a hundred.
fn saved(start: i64, samples: u32, every_ms: Option<u32>) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let at = |second: i64| format::iso_from_epoch((MIDNIGHT + second) as f64);
    let (from, until) = (at(start), at(start + WINDOW));
    let event = |query: &str, samples: u32| {
        let event = ActivityEvent {
            category: "storage".into(),
            component: "YSQL".into(),
            wait_event: "TableRead".into(),
            query_id: Some(query.into()),
            node: Some(NODE.into()),
            observations: samples.into(),
            weighted_observations: samples.into(),
        };
        decode_ash_event_counters(NODE, DATABASE, &from, &until, event).unwrap()
    };
    let period = ActivityPeriod {
        source: culprit_model::LocalizedText::engine("samples"),
        requested_start: from.clone(),
        requested_end: until.clone(),
        first_sample: None,
        last_sample: None,
        scope: CounterScope::Node,
        nodes: vec![NODE.into()],
        observations: 0.0,
        weighted_observations: 0.0,
        partial: false,
        notes: vec![],
    };
    let window = SampledWindow { whole_from: Some(from.clone()), every_ms };
    let mut read = vec![sampled_window(NODE, DATABASE, &period, window).unwrap(), event("7", 100)];
    read.extend((samples > 0).then(|| event("42", samples)));
    let rows: Vec<_> = read
        .into_iter()
        .map(|row| {
            let OperationalRow::Counters(counters) = row else { panic!("counters") };
            let key = counters.key().unwrap();
            TelemetryRecord::Operational(Observation::sample(
                YSQL_ASH_SOURCE,
                key,
                ObservationBody::CounterSet(Box::new(counters)),
            ))
        })
        .collect();

    let (mut source, _) = cleanup_evidence(CleanupCase::QualifiedEmptyRetention);
    source.target = DatabaseIdentity::server(engine_ids::YUGABYTE, "app", "yb.example.invalid", 5433, None).into();
    source.source = ysql_operational_source(NODE);
    source.partition = SourcePartition::Target;
    let snapshot = source.observation.snapshot().unwrap().clone();
    let count = u32::try_from(rows.len()).unwrap();
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        records: count,
        sources: vec![StateSourceCoverage::collected(YSQL_ASH_SOURCE.into(), count)],
        ..snapshot
    });
    (source, rows)
}

struct Said {
    findings: Vec<culprit_core::Finding>,
    rows: Vec<usize>,
}

/// What each half hour says. The collector keeps the hours between them.
async fn published(halves: &[u32], every_ms: Option<u32>) -> Vec<Said> {
    let policy = policy();
    let mut kept = EarlierPages::default();
    let mut said = Vec::new();
    for (half, &samples) in halves.iter().enumerate() {
        let (source, rows) = saved(half as i64 * WINDOW, samples, every_ms);
        let capture = seal_operational(source, rows).await;
        let original = capture.verified_original().unwrap();
        let (originals, display) = ([&original], display());
        let replayed = policy.replay(&originals, RECORDED_AT, &display, vec![], after(&kept));
        let (output, hours) = replayed.map(|replayed| (replayed.diagnosis, replayed.hours)).unwrap();
        keep(&mut kept, hours);
        output.validate().unwrap();
        assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
        let rows = output.findings.iter().map(|row| row.inputs.len()).collect();
        said.push(Said { findings: output.findings.into_iter().map(|row| row.finding).collect(), rows });
    }
    said
}

#[tokio::test]
async fn a_statement_that_was_active_far_longer_than_before_is_reported_after_its_hour() {
    let said = published(&[60, 60, 60, 60, 60, 60, 600, 600, 0], Some(1_000)).await;
    let (last, before) = said.split_last().unwrap();
    assert!(before.iter().all(|said| said.findings.is_empty()), "the hour wasn't over");
    let [finding] = last.findings.as_slice() else { panic!("{} findings", last.findings.len()) };
    assert_eq!(finding.id.to_string(), "sampled-share:42");
    assert!(finding.title.starts_with("Query 42 was active for about 20 min"), "{}", finding.title);
    let hour = finding.facts.sampled_hour.as_deref().unwrap();
    assert_eq!((hour.own.samples, hour.whole.samples, hour.watched_seconds), (1_200, 1_400, 3_600));
    assert_eq!(last.rows, [1], "no sample of it is left, so the reading stands for it");
}

#[tokio::test]
async fn a_statement_that_is_always_busy_isnt_reported() {
    let said = published(&[600; 9], Some(1_000)).await;
    assert!(said.iter().all(|said| said.findings.is_empty()));
}

#[tokio::test]
async fn without_the_interval_of_the_samples_nothing_is_estimated() {
    let said = published(&[60, 60, 60, 60, 60, 60, 600, 600, 0], None).await;
    assert!(said.iter().all(|said| said.findings.is_empty()));
}
