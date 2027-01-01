//! When something happened, and when the collector read it. The first is the server's time, however late the read was.

use super::*;
use crate::capture_fixtures::window::move_interval;
use culprit_protocol::{
    FileFeedPosition, FileFeedRange, StateSnapshotDescription, derived_diagnosis::DerivedDiagnosisDescription,
};

const NOON: &str = "2020-01-02T12:00:00Z";

async fn judged_at_noon(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    families: &[EvidenceFamily],
) -> DerivedDiagnosisDescription {
    let capture = ReadOnlyFixture::capture_selected(source, rows, 302, NOON, families).await;
    let original = capture.verified_original().unwrap();
    policy(false).analyze_originals(&[&original], "2020-01-02T12:01:00Z", &display(), vec![]).unwrap().description
}

fn times(times: [&str; 2]) -> [String; 2] {
    times.map(|at| canonical_time(at).unwrap())
}

fn observed(description: &DerivedDiagnosisDescription) -> [String; 2] {
    [description.observed_from.clone(), description.observed_until.clone()]
}

fn read(description: &DerivedDiagnosisDescription) -> [String; 2] {
    [description.judged_read_from.clone(), description.judged_read_until.clone()]
}

#[tokio::test]
async fn an_hour_that_is_read_late_stays_the_hour_that_it_was() {
    let (source, rows) = recorded_hour();
    let late = judged_at_noon(source, rows, QUERY_FAMILIES).await;
    assert_eq!(observed(&late), times(["2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z"]));
    assert_eq!(read(&late), times([NOON, "2020-01-02T12:00:01Z"]));
    assert!(!late.context_issues.contains(&DerivedContextIssue::UnknownServerTime));
}

#[tokio::test]
async fn the_last_hour_of_a_day_ends_at_midnight_and_was_read_on_the_next_day() {
    let (mut source, mut rows) = recorded_hour();
    move_interval(&mut source, &mut rows, 23, 24);
    let last = judged_at_noon(source, rows, QUERY_FAMILIES).await;
    assert_eq!(observed(&last), times(["2020-01-01T23:00:00Z", "2020-01-02T00:00:00Z"]));
    assert_eq!(read(&last), times([NOON, "2020-01-02T12:00:01Z"]));
}

/// The collector reads the files of a server without a connection, so nobody has said what time it was there.
#[tokio::test]
async fn an_analysis_of_a_file_says_that_it_only_knows_when_the_file_was_read() {
    use culprit_core::telemetry::{SnapshotCaptureHeader, SnapshotDataset};
    use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind, plan::digest};
    let member = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::POSTGRES,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("log-cluster"),
        native: NativeIdentity::new("log-instance"),
    };
    let end = FileFeedPosition {
        segment: 0,
        file_id: digest(b"file-id"),
        offset: 3,
        anchor: digest(b"abc"),
        sealed: false,
        began: None,
    };
    let range = FileFeedRange { feed_id: digest(b"feed"), previous: None, from: None, end };
    let source = CollectionDescription {
        target: CollectionTarget::Shared(member.clone()),
        source: range.source_id(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("native-start".into()) },
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Snapshot {
            snapshot: StateSnapshotDescription {
                dataset: SnapshotDataset::NativeFailures,
                observed_from: NOON.into(),
                observed_until: "2020-01-02T12:00:01Z".into(),
                records: 0,
                sources: vec![StateSourceCoverage::collected("native-failures".into(), 0)],
            },
            header: Some(SnapshotCaptureHeader::FileFeed(Box::new(range))),
            scope: None,
        },
    };
    let description = judged_at_noon(source, vec![], &[EvidenceFamily::OperationalSamples]).await;
    assert_eq!(observed(&description), read(&description));
    assert_eq!(description.context_issues, [DerivedContextIssue::UnknownServerTime]);
    assert_eq!(
        description.limitations().last().unwrap(),
        "The server's time isn't known for this read. The time given here is the time at which the collector read it."
    );
}
