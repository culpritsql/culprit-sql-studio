//! Some troubles of a PostgreSQL server are only in the files of its log. If nobody read them, whoever reads the hours of one
//! of its databases has to know that.
use super::*;
use crate::capture_fixtures::activity::activity_evidence_cases;
use culprit_model::{DatabaseIdentity, SharedResourceIdentity};
use culprit_portable_roster::engine_ids::MYSQL;
use culprit_protocol::{
    FileFeedPosition, FileFeedRange, PublishedResourceWindow, StateSnapshotDescription, WarehouseWindowGap,
    WarehouseWindowQuery, WarehouseWindowView,
};

const POLLED_AT: [&str; 2] = ["2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z"];

fn server() -> SharedResourceIdentity {
    culprit_postgres_knowledge::instance::endpoint("10.4.0.9", "5432", "4711").unwrap()
}

fn partition(member: SharedResourceIdentity) -> SourcePartition {
    SourcePartition::InstanceLocal { member: Some(member), epoch: Some("its start".into()) }
}

/// The poll of a database at a moment when nobody did anything.
fn poll(member: SharedResourceIdentity) -> CollectionDescription {
    let (mut poll, rows) = activity_evidence_cases().remove(2);
    assert_eq!(rows, []);
    poll.target = DatabaseIdentity::server(member.engine.clone(), "shop", "fixture.invalid", 5_432, None).into();
    poll.partition = partition(member);
    let SourceObservation::Activity { snapshot, .. } = &mut poll.observation else { panic!("no poll") };
    snapshot.epoch = poll.partition.native_epoch().map(str::to_owned);
    poll
}

/// The collector looked into the files, and nothing had failed.
fn log() -> CollectionDescription {
    let end = FileFeedPosition {
        segment: 0,
        file_id: digest(b"file"),
        offset: 3,
        anchor: digest(b"abc"),
        sealed: false,
        began: None,
    };
    let range = FileFeedRange { feed_id: digest(b"feed"), previous: None, end };
    let [from, until] = POLLED_AT.map(str::to_owned);
    CollectionDescription {
        target: CollectionTarget::Shared(server()),
        source: range.source_id(),
        partition: partition(server()),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Snapshot {
            snapshot: StateSnapshotDescription {
                dataset: SnapshotDataset::NativeFailures,
                observed_from: from,
                observed_until: until,
                records: 0,
                sources: vec![StateSourceCoverage::collected("native-failures".into(), 0)],
            },
            header: Some(SnapshotCaptureHeader::FileFeed(Box::new(range))),
            scope: None,
        },
    }
}

/// What a person reads about the hours of this database: what it says of logs, and all of it.
async fn read(fixture: &Fixture, view: WarehouseWindowView) -> (Vec<String>, String) {
    let token = CancellationToken::new();
    let everything = culprit_protocol::PublishedResourceRequest::default();
    let found = fixture.service.resources(&everything, EvidenceReadBudget::default(), &token).await.unwrap();
    let [database] = found.resources.as_slice() else { panic!("one database: {:#?}", found.resources) };
    let request = WarehouseWindowQuery {
        resource: database.selector.clone(),
        window: PublishedResourceWindow { from: "2020-01-01T11:55:00Z".into(), until: "2020-01-01T12:05:00Z".into() },
        as_of: chrono::Utc::now().to_rfc3339(),
        view,
        page_rows: 8,
        after: None,
    };
    fixture.candidate_pages(vec![vec![]; 2]);
    let report = fixture.service.window(&request, IncidentRequest::default_budget(), &token).await.unwrap();
    let of_a_log = report.gaps.iter().filter(|gap| matches!(gap, WarehouseWindowGap::LogNotRead { .. }));
    let gaps = of_a_log.map(|gap| gap.explanation().to_string()).collect();
    let says = crate::presentation::native::window(&report, &culprit_portable_roster::builtin_roster()).unwrap();
    (gaps, says)
}

#[tokio::test]
async fn a_window_says_that_nobody_read_the_log_of_its_server() {
    for view in [WarehouseWindowView::PublishedAnswers, WarehouseWindowView::CompatibleWorkload] {
        let fixture = Fixture::capture_collected(poll(server()), vec![], POLLED_AT).await;
        let (gaps, says) = read(&fixture, view).await;
        let [gap] = gaps.as_slice() else { panic!("{view:?}: {gaps:?}") };
        assert!(gap.contains("10.4.0.9") && says.contains(gap.as_str()), "{view:?}: {gap}\n{says}");

        fixture.append_collected(log(), vec![], 100_001, POLLED_AT).await;
        assert_eq!(read(&fixture, view).await.0, [""; 0], "{view:?}");
    }
}

/// Every read of the archive costs something, and nothing of this engine is only in a file.
#[tokio::test]
async fn an_engine_whose_reads_show_everything_has_no_unread_log() {
    let other = SharedResourceIdentity { engine: MYSQL, ..server() };
    let fixture = Fixture::capture_collected(poll(other), vec![], POLLED_AT).await;
    assert_eq!(read(&fixture, WarehouseWindowView::PublishedAnswers).await.0, [""; 0]);
}
