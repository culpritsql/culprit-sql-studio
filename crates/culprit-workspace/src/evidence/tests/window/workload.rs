//! The workload of a window, read out of an archive that has more about it than one allowance pays for.
use super::*;
use crate::capture_fixtures::{
    blocking::{BlockingCase, blocking_evidence},
    settings_findings::{SettingsFindingCase, settings_finding_evidence},
    window::{case, window},
};
use culprit_model::{MeasurementScope, coverage::StateSourceCoverage};
use culprit_protocol::{ActivityPopulation, ActivitySnapshotDescription, CollectionTarget, SourcePartition};

const EPOCH: Option<&str> = Some("window-original-epoch");
const STATEMENTS: &str = "running-statements";
const RARE: &str = "a-second-look-at-the-statements";

fn database() -> CollectionTarget {
    case(6, EPOCH).0.target
}

/// What one look at the running statements saw. It needs a query for its publication, one for the audit, and one for its
/// rows.
fn look(name: &str, at: &str, saw_something: bool) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (template, mut rows) = blocking_evidence(BlockingCase::Matched);
    if !saw_something {
        rows.clear();
    }
    let seen = rows.len() as u32;
    let observation = SourceObservation::plain_activity(ActivitySnapshotDescription {
        epoch: Some("statements".into()),
        database_writable: Some(true),
        observed_from: at.into(),
        observed_until: at.into(),
        at: at.into(),
        scope: MeasurementScope::Database,
        population: ActivityPopulation::ClientBackends,
        native_rows: seen,
        counted: Default::default(),
        observations: seen,
        coverage: StateSourceCoverage::collected(template.source.clone(), seen),
    });
    let source = CollectionDescription {
        target: database(),
        partition: SourcePartition::Target,
        source: name.into(),
        observation,
        ..template
    };
    (source, rows)
}

async fn append_look(fixture: &Fixture, name: &str, at: &str, saw_something: bool, sequence: u64) -> String {
    let (source, rows) = look(name, at, saw_something);
    fixture.append_capture(source, rows, sequence).await.manifest().capture.observation_id.clone()
}

async fn workload(fixture: &Fixture, request: &WarehouseWindowQuery, max_queries: u32) -> WarehouseWindowReport {
    let budget = EvidenceReadBudget { max_queries, ..Default::default() };
    fixture.service.window(request, budget, &CancellationToken::new()).await.unwrap()
}

fn has(report: &WarehouseWindowReport, observation: &str) -> bool {
    report.originals.iter().any(|read| read.original.capture.observation_id == observation)
}

fn is_cut(report: &WarehouseWindowReport) -> bool {
    let told = report.gaps.iter().any(|gap| matches!(gap, WarehouseWindowGap::ReadLimitReached));
    assert_eq!(told, !report.discovery_complete, "{:?}", report.gaps);
    told
}

#[tokio::test]
async fn a_workload_that_cannot_read_everything_has_the_history_the_worst_case_and_something_of_every_kind() {
    let (fixture, request) = fixture().await;
    publish_current_findings(&fixture, 100_100, PublishedCase::Genuine).await;
    let mut looks = Vec::new();
    for minute in 0..40_u32 {
        let at = format!("2020-01-01T06:{minute:02}:00Z");
        // Every second one saw nothing, and the newest is one of those.
        looks.push(append_look(&fixture, STATEMENTS, &at, minute % 2 == 0, 100_200 + u64::from(minute)).await);
    }
    let rare = append_look(&fixture, RARE, "2020-01-01T06:00:30Z", true, 100_300).await;
    let report = workload(&fixture, &request, 64).await;
    assert!(is_cut(&report));
    assert!(report.next.is_none(), "this view has no pages");
    assert_eq!(report.workload.analysis().unwrap().sections.len(), 1, "the whole query history");
    let [worst] = report.published.as_slice() else { panic!("the worst case: {}", report.published.len()) };
    assert!(!worst.findings.is_empty());
    assert!(has(&report, &rare), "one that is there once isn't displaced by forty of another kind");
    let read: Vec<_> = (0..40).filter(|minute| has(&report, &looks[*minute])).collect();
    let newest_that_saw_something: Vec<_> = (0..40).filter(|minute| minute % 2 == 0).rev().take(read.len()).collect();
    assert!((1..20).contains(&read.len()), "{read:?}");
    assert_eq!(read, newest_that_saw_something.into_iter().rev().collect::<Vec<_>>());
    assert_eq!(report.telemetry.unwrap().activity.len(), read.len() + 1);

    let whole = workload(&fixture, &request, 256).await;
    assert!(!is_cut(&whole), "{:?}", whole.gaps);
    assert!(looks.iter().all(|look| has(&whole, look)));
}

#[tokio::test]
async fn what_an_archive_has_of_other_hours_costs_the_workload_of_a_window_nothing() {
    let read = async |other_hours: u32| {
        let (fixture, request) = fixture().await;
        append_look(&fixture, STATEMENTS, "2020-01-01T06:10:00Z", true, 100_100).await;
        for minute in 0..other_hours {
            let at = format!("2020-01-01T{:02}:{:02}:00Z", 9 + minute / 60, minute % 60);
            append_look(&fixture, STATEMENTS, &at, true, 100_200 + u64::from(minute)).await;
        }
        let report = workload(&fixture, &request, 128).await;
        assert!(!is_cut(&report), "{:?}", report.gaps);
        let work = &report.archive_work;
        (report.originals.len(), work.queries, work.selected_rows, work.proof_bytes)
    };
    let few = read(2).await;
    assert_eq!(few.0, 2, "one history and one look");
    assert_eq!(few, read(90).await);
}

#[tokio::test]
async fn a_history_comes_with_the_settings_that_were_known_when_it_was_read() {
    let (fixture, request) = fixture().await;
    let settings = async |case, collected: [&str; 2], sequence| {
        let (mut source, rows) = settings_finding_evidence(case);
        source.target = database();
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
        [snapshot.observed_from, snapshot.observed_until] = collected.map(String::from);
        fixture.append_collected(source, rows, sequence, collected).await.manifest().capture.observation_id.clone()
    };
    // The history was read at noon.
    let older = settings(SettingsFindingCase::Enabled, ["2020-01-01T04:00:00Z", "2020-01-01T04:00:01Z"], 100_100).await;
    let known =
        settings(SettingsFindingCase::Disabled, ["2020-01-01T05:00:00Z", "2020-01-01T05:00:01Z"], 100_101).await;
    let later = settings(SettingsFindingCase::Enabled, ["2020-01-01T13:00:00Z", "2020-01-01T13:00:01Z"], 100_102).await;
    let report = workload(&fixture, &request, 128).await;
    assert!(!is_cut(&report), "{:?}", report.gaps);
    assert_eq!([&older, &known, &later].map(|capture| has(&report, capture)), [false, true, false]);

    // Without a history, the settings are those of the end of the window.
    let nothing_ran = WarehouseWindowQuery { window: window(13, 14), ..request };
    let report = workload(&fixture, &nothing_ran, 128).await;
    assert_eq!([&older, &known, &later].map(|capture| has(&report, capture)), [false, false, true]);
}
