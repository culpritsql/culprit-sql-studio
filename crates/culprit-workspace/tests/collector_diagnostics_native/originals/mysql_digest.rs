use super::*;
use crate::capture_fixtures::mysql_digest::MYSQL_DIGEST_FIXTURE_BIRTH as BIRTH;
use crate::capture_fixtures::mysql_digest::MYSQL_DIGEST_FIXTURE_ID as DIGEST;
use crate::capture_fixtures::mysql_digest::mysql_digest_sample;
use culprit_model::MeasurementScope;
use culprit_model::coverage::StateSourceCoverage;
use culprit_mysql_knowledge::digest_history::MYSQL_DIGEST_SOURCE;
use culprit_mysql_knowledge::own_histories::MysqlChange;
use culprit_protocol::{CollectionStop, SourcePartition};

fn digest_frame(second: u32, calls: u64, elapsed_ms: u64, tables: u64, birth: &str) -> Frame {
    let (source, records) = mysql_digest_sample(second, calls, elapsed_ms, tables, birth);
    Frame { source, records }
}

#[test]
fn digest_history_keeps_two_predecessors_but_stops_at_an_unqualified_database_capture() {
    let [first, mut middle, current] =
        crate::capture_fixtures::mysql_digest::mysql_digest_windows().map(|(source, _)| source);
    let series = culprit_protocol::capture_digest(&("mysql-digest-cost-history-v2", &current.target)).unwrap();
    assert_eq!(counter_history_series_key(&current, "current-scope").unwrap(), series);
    assert_eq!(counter_history_depth(&current), 2);
    assert_eq!(counter_history_predecessors(&current, [(1, &middle), (0, &first)]).unwrap(), [1, 0]);

    middle.partition = SourcePartition::Target;
    middle.observation = SourceObservation::plain_snapshot(middle.observation.snapshot().unwrap().clone());
    assert_eq!(counter_history_series_key(&middle, "unknown-scope").unwrap(), series);
    assert_eq!(counter_history_depth(&middle), 0);
    assert!(counter_history_barrier(&middle));
    assert!(counter_history_predecessors(&current, [(1, &middle), (0, &first)]).unwrap().is_empty());
}

#[tokio::test]
async fn two_windows_open_one_regression_and_offline_replay_authenticates_all_three_originals() {
    let mut history = sealed_history::SealedHistory::new().await;
    let mut originals = Vec::new();
    for frame in
        [digest_frame(0, 3, 3, 0, BIRTH), digest_frame(3, 27, 27, 0, BIRTH), digest_frame(6, 39, 507, 24, BIRTH)]
    {
        let capture = history.capture(frame).await;
        let revisions = history.analyze_and_replay(&capture).await;
        originals.push(capture);
        if originals.len() < 3 {
            assert!(revisions.is_empty());
            continue;
        }
        let [revision] = revisions.as_slice() else { panic!("one confirmed digest slowdown") };
        let Some(CounterIncidentInterval::Mysql(MysqlChange::Digest(change))) =
            revision.episode.signal.counter_interval()
        else {
            panic!("expected digest comparison")
        };
        for (point, original) in [&change.start, &change.middle, &change.end].into_iter().zip(&originals) {
            assert_eq!(&point.reference.capture, original);
            assert!(revision.inputs.contains(&point.reference));
        }
        assert_eq!(change.digest.query_id, DIGEST);
        let mut substituted = revision.episode.signal.clone();
        let DiagnosticSignal::OriginalObservation {
            native_key: culprit_protocol::NativeRecordIdentity::Operational { key, .. },
            ..
        } = &mut substituted
        else {
            panic!("expected an operational identity")
        };
        *key = digest(b"a second digest in the same source");
        assert!(revision.episode.signal.is_valid());
        assert!(!substituted.is_valid());
        assert!(change.title().render().contains("40 ms"));
        assert!(change.recorded_details().iter().any(|detail| detail.render().contains("24 disk temporary tables")));
        assert_eq!(revision.episode.scope.measurement_scope, MeasurementScope::Database);
    }
}

#[tokio::test]
async fn stopped_capture_digest_recreation_and_missing_read_owner_break_window_continuity() {
    let mut history = sealed_history::SealedHistory::new().await;
    let mut partial = digest_frame(3, 27, 27, 0, BIRTH);
    let SourceObservation::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::Acquisition { .. }), .. } =
        &mut partial.source.observation
    else {
        unreachable!()
    };
    let mut stopped = StateSourceCoverage::observed(MYSQL_DIGEST_SOURCE.into(), 1, false);
    stopped.stopped = Some(CollectionStop::RowLimit);
    snapshot.sources = vec![stopped];
    let mut raw = digest_frame(15, 150, 900, 110, BIRTH);
    raw.source.partition = SourcePartition::Target;
    raw.source.observation = SourceObservation::plain_snapshot(raw.source.observation.snapshot().unwrap().clone());
    let newer_birth = "1577836801000000";
    for frame in [
        digest_frame(0, 3, 3, 0, BIRTH),
        partial,
        digest_frame(6, 39, 507, 24, BIRTH),
        digest_frame(9, 63, 531, 24, BIRTH),
        digest_frame(12, 80, 850, 80, newer_birth),
        raw,
        digest_frame(18, 110, 880, 85, newer_birth),
        digest_frame(21, 125, 2000, 150, newer_birth),
    ] {
        let eligible = diagnostic_original_source_kind(&frame.source).is_some();
        let capture = history.capture(frame).await;
        if eligible {
            assert!(history.analyze_and_replay(&capture).await.is_empty());
        }
    }
}
