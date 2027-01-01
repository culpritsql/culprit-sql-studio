//! Some troubles of a PostgreSQL server are only in the files of its log. If nobody read them, whoever reads the hours of one
//! of its databases has to know that.
use super::*;
use crate::capture_fixtures::activity::activity_evidence_cases;
use culprit_model::{DatabaseIdentity, Result, SharedResourceIdentity};
use culprit_native_collector::collector_service::test_support::file_feed;
use culprit_portable_roster::engine_ids::MYSQL;
use culprit_protocol::{PublishedResourceWindow, WarehouseWindowGap, WarehouseWindowQuery, WarehouseWindowView};

type Read = (CollectionDescription, Vec<TelemetryRecord>);

const POLLED_AT: [&str; 2] = ["2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z"];

fn server() -> SharedResourceIdentity {
    culprit_postgres_knowledge::instance::endpoint("10.4.0.9", "5432", "4711").unwrap()
}

/// A node of YugabyteDB, whose log has the format of PostgreSQL.
fn node() -> SharedResourceIdentity {
    culprit_yugabyte_knowledge::statements::node_member("0123456789abcdef0123456789abcdef").unwrap()
}

/// An entry of a structured log at the time of the polls.
fn entry(code: &str, zone: &str) -> String {
    file_feed::line_at(code, &format!("2020-01-01 12:00:00.500 {zone}"))
}

/// An entry about anything but a failure.
fn quiet_entry(zone: &str) -> String {
    entry("00000", zone).replace("ERROR", "LOG")
}

/// The entry begins like any other one, and its line ends too early.
fn cut_entry() -> String {
    format!("{}\n", &entry("53200", "UTC")[..60])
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

/// What the collector reads one after the other while the server adds these lines to its log.
fn reads_of(server: &SharedResourceIdentity, format: &str, added: &[&[String]]) -> Result<Vec<Read>> {
    let mut folder = file_feed::Fixture::in_folder("*.log").written_by(server, format);
    folder.started_at = UtcInstant::parse("2020-01-01T11:00:00Z").ok();
    let (mut log, mut end) = (String::new(), None);
    let read = |lines: &&[String]| -> Result<Read> {
        log.push_str(&lines.concat());
        std::fs::write(folder.path("log").join("server.log"), &log).unwrap();
        let (mut source, rows) = folder.read_after(end.take())?;
        end = source.observation.file_feed_range().map(|range| range.end.clone());
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("no read of a log") };
        [snapshot.observed_from, snapshot.observed_until] = POLLED_AT.map(str::to_owned);
        Ok((source, rows))
    };
    added.iter().map(read).collect()
}

async fn append(fixture: &Fixture, reads: Vec<Read>) {
    for (sequence, (source, rows)) in (100_001..).zip(reads) {
        fixture.append_collected(source, rows, sequence, POLLED_AT).await;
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
    let of_a_log = report.gaps.iter().filter(|gap| {
        matches!(gap, WarehouseWindowGap::LogNotRead { .. } | WarehouseWindowGap::LogEntriesMissing { .. })
    });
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

        append(&fixture, reads_of(&server(), "json", &[&[entry("53200", "UTC")]]).unwrap()).await;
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

/// The setup of PostgreSQL takes the time zone of the machine, and a format is easily mixed up. Then the collector finds
/// the files and can't use a single entry.
#[tokio::test]
async fn a_window_says_which_setting_kept_the_log_from_being_read() {
    const NOT_READ: &str = "Culprit didn't read the log of";
    const NOT_ALL: &str = "but couldn't use all of it.";
    let zone_of_one = "The time of 1 entry in the server's log doesn't say how it relates to UTC";
    let zone_of_two = "The times of 2 entries in the server's log don't say how they relate to UTC";
    let format_of_one = "1 entry of the server's log was left out, because it's too long or doesn't follow the format";
    let failure = |zone| entry("53200", zone);
    for (server, json) in [(server(), "json"), (node(), "yugabyte-json")] {
        let (good, without_zone) = (&[failure("UTC")][..], &[failure("CET")][..]);
        let both_wrong = &[failure("CET"), cut_entry()][..];
        for (what, added, expected) in [
            ("good", &[good][..], &[][..]),
            ("quiet", &[&[quiet_entry("CET")]], &[]),
            ("without a zone", &[&[failure("CET"), failure("CET")]], &[NOT_READ, zone_of_two, "log_timezone"]),
            ("in another format", &[&[cut_entry()]], &[NOT_READ, format_of_one, "file_feeds"]),
            ("both", &[both_wrong], &[NOT_READ, zone_of_one, format_of_one, "log_timezone"]),
            ("mixed", &[&[failure("CET"), failure("UTC"), cut_entry()]], &[NOT_ALL, zone_of_one, format_of_one]),
            (
                "quiet, and then without a zone",
                &[&[quiet_entry("CET")], without_zone, without_zone],
                &[NOT_READ, zone_of_two, "log_timezone"],
            ),
            ("without a zone, and then good", &[without_zone, good], &[NOT_ALL, zone_of_one]),
        ] {
            for view in [WarehouseWindowView::PublishedAnswers, WarehouseWindowView::CompatibleWorkload] {
                let of = format!("{} {what} {view:?}", server.engine);
                let fixture = Fixture::capture_collected(poll(server.clone()), vec![], POLLED_AT).await;
                append(&fixture, reads_of(&server, json, added).unwrap()).await;
                let (gaps, says) = read(&fixture, view).await;
                assert_eq!(gaps.len(), usize::from(!expected.is_empty()), "{of}: {gaps:?}");
                for gap in &gaps {
                    assert!(says.contains(gap.as_str()) && gap.contains(server.native.id.as_str()), "{of}: {says}");
                    let missing = expected.iter().filter(|part| !gap.contains(**part)).collect::<Vec<_>>();
                    assert!(missing.is_empty() && !gap.contains("more such entries"), "{of}: {missing:?} in {gap}");
                }
            }
        }
    }
}

/// A log of another kind never begins like one of this format, so nothing of it is published.
#[tokio::test]
async fn a_csv_log_that_is_followed_as_json_counts_as_not_read() {
    let line = "2020-01-01 12:00:00.500 UTC,\"app\",\"shop\",77\n".to_owned();
    for (server, json) in [(server(), "json"), (node(), "yugabyte-json")] {
        let error = reads_of(&server, json, &[std::slice::from_ref(&line)]).unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
        let fixture = Fixture::capture_collected(poll(server), vec![], POLLED_AT).await;
        let (gaps, _) = read(&fixture, WarehouseWindowView::PublishedAnswers).await;
        let [gap] = gaps.as_slice() else { panic!("{gaps:?}") };
        assert!(gap.contains("jsonlog") && gap.contains("file_feeds"), "{gap}");
    }
}

/// One question to the archive has to do, however often the log was read. So the window doesn't pretend to know the number
/// of entries.
#[tokio::test]
async fn a_window_with_many_unusable_reads_says_that_there_are_more() {
    let fixture = Fixture::capture_collected(poll(server()), vec![], POLLED_AT).await;
    let without_zone = [entry("53200", "CET")];
    let added = vec![&without_zone[..]; culprit_protocol::MAX_PUBLISHED_RESOURCE_PAGE_ROWS as usize + 1];
    append(&fixture, reads_of(&server(), "json", &added).unwrap()).await;
    let (gaps, _) = read(&fixture, WarehouseWindowView::PublishedAnswers).await;
    let [gap] = gaps.as_slice() else { panic!("{gaps:?}") };
    assert!(gap.contains("The times of 32 entries") && gap.contains("There are more such entries"), "{gap}");
}

/// Nobody knows what a damaged row had. So the window says that there is one, and not that nobody read the log.
#[tokio::test]
async fn a_damaged_read_of_the_log_still_counts() {
    let (log, rows) = reads_of(&server(), "json", &[&[entry("53200", "UTC")]]).unwrap().remove(0);
    let fixture = Fixture::capture_collected(log, rows, POLLED_AT).await;
    append(&fixture, vec![(poll(server()), vec![])]).await;
    fixture.store.replace_publication("SchemaDigest", "another".into());
    let (gaps, says) = read(&fixture, WarehouseWindowView::PublishedAnswers).await;
    assert_eq!(gaps, [""; 0]);
    assert!(says.contains("of the archive is damaged"), "{says}");
}
