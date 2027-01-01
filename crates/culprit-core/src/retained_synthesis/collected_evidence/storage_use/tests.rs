//! Which captures make somebody look for the statements that used a storage, and which of them count for its files.
use super::{counted_before, newest_counters};
use crate::{
    ObservationBody,
    evidence::EvidenceCapture,
    facts::{EngineFact, MssqlFact},
    retained_synthesis::collected_evidence::reads_a_history,
    telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord},
    test_support::captures::{self, ReadOnlyFixture},
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{Counter, coverage::StateSourceCoverage};
use culprit_postgres_knowledge::instance::endpoint;
use culprit_protocol::SourcePartition;

/// The data file of a SQL Server database that took this many milliseconds for each read.
async fn files(average: u64, sequence: u64) -> EvidenceCapture {
    const READS: u64 = 500_000;
    let (mut source, _) = captures::storage();
    let header = snapshot(&mut source);
    header.records = 1;
    header.sources = vec![StateSourceCoverage::collected(crate::source_id::FILE_LATENCY.into(), 1)];
    let TelemetryRecord::Operational(mut row) = captures::file_io_row() else { panic!("a row of a file") };
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::FileIo(file))) = &mut row.body else {
        panic!("a file of SQL Server")
    };
    file.database = Some(source.target.database().unwrap().database.clone());
    file.reads = Counter::new(READS);
    file.read_ms = Some(Counter::new(READS * average));
    file.queued_read_ms = None;
    let rows = vec![TelemetryRecord::Operational(row)];
    let families = [EvidenceFamily::OperationalSamples];
    ReadOnlyFixture::capture_selected(source, rows, sequence, "2020-01-01T12:00:00Z", &families).await
}

#[tokio::test]
async fn only_files_that_were_slow_make_somebody_look_for_the_statements() {
    for (average, asks) in [(20, true), (19, false)] {
        let capture = files(average, 480 + average).await;
        let original = capture.verified_original().unwrap();
        assert_eq!(reads_a_history(original.source(), || Ok(original.clone())), asks, "{average} ms");
    }
    let (tables, _) = captures::table_storage();
    assert!(!reads_a_history(&tables, || panic!("only a capture of files is opened for this")));
}

fn snapshot(source: &mut CollectionDescription) -> &mut StateSnapshotDescription {
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    snapshot
}

/// What a PostgreSQL server at this address was asked for in the first second of this hour. Nothing was there.
fn asked(server: &str, dataset: SnapshotDataset, hour: u32) -> CollectionDescription {
    let (mut source, _) = captures::statement_work();
    source.partition = SourcePartition::InstanceLocal {
        member: Some(endpoint(server, "5432", "7").unwrap()),
        epoch: Some("one start".into()),
    };
    let header = snapshot(&mut source);
    header.dataset = dataset;
    header.observed_from = format!("2020-01-01T{hour:02}:00:00Z");
    header.observed_until = format!("2020-01-01T{hour:02}:00:01Z");
    header.records = 0;
    header.sources = vec![StateSourceCoverage::collected("pg_stat_statements".into(), 0)];
    source
}

const FILES: SnapshotDataset = SnapshotDataset::Operational;
const STATEMENTS: SnapshotDataset = SnapshotDataset::StatementCounters;

#[test]
fn only_what_the_same_server_had_counted_before_says_who_used_its_files() {
    let counts =
        |statements: &CollectionDescription, files: &CollectionDescription| counted_before(statements, files).unwrap();
    let (mut files, statements) = (asked("10.0.0.5", FILES, 12), asked("10.0.0.5", STATEMENTS, 11));
    assert!(counts(&statements, &files));
    snapshot(&mut files).observed_from = "2020-01-01T11:00:01Z".into();
    assert!(counts(&statements, &files), "they were counted right before it");
    snapshot(&mut files).observed_from = "2020-01-01T11:00:00Z".into();
    assert!(!counts(&statements, &files), "some can have run after it");

    let files = asked("10.0.0.5", FILES, 12);
    assert!(!counts(&asked("10.0.0.6", STATEMENTS, 11), &files), "another server");
    assert!(!counts(&asked("10.0.0.5", SnapshotDataset::Tables, 11), &files), "no statements");
    let nowhere = |mut source: CollectionDescription| {
        source.partition = SourcePartition::Target;
        source
    };
    assert!(!counts(&nowhere(statements), &nowhere(files)), "nobody knows whether it was the same server");
}

#[tokio::test]
async fn the_newest_numbers_of_a_database_count_and_no_others() {
    let read = async |dataset, hour, sequence| {
        let source = asked("10.0.0.5", dataset, hour);
        let at = format!("2020-01-01T{hour:02}:00:00Z");
        ReadOnlyFixture::capture_selected(source, vec![], sequence, &at, &[EvidenceFamily::OperationalSamples]).await
    };
    let files = read(FILES, 12, 510).await;
    let (old, new) = (read(STATEMENTS, 10, 511).await, read(STATEMENTS, 11, 512).await);
    let (files, old, new) =
        (files.verified_original().unwrap(), old.verified_original().unwrap(), new.verified_original().unwrap());
    for originals in [[&files, &old, &new], [&files, &new, &old]] {
        let newest = newest_counters(&files, &originals).unwrap();
        let newest: Vec<_> = newest.into_iter().map(|counters| counters.capture()).collect();
        assert_eq!(newest, [new.capture()]);
    }
}
