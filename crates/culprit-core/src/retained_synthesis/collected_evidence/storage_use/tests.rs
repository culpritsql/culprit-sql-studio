//! Which captures make somebody look for the statements that used a storage.
use crate::{
    ObservationBody,
    evidence::EvidenceCapture,
    facts::{EngineFact, MssqlFact},
    retained_synthesis::collected_evidence::reads_a_history,
    telemetry::{SourceObservation, TelemetryRecord},
    test_support::captures::{self, ReadOnlyFixture},
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{Counter, coverage::StateSourceCoverage};

/// The data file of a SQL Server database that took this many milliseconds for each read.
async fn files(average: u64, sequence: u64) -> EvidenceCapture {
    const READS: u64 = 500_000;
    let (mut source, _) = captures::storage();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    snapshot.records = 1;
    snapshot.sources = vec![StateSourceCoverage::collected(crate::source_id::FILE_LATENCY.into(), 1)];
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
