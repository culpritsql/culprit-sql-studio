use super::*;
use culprit_check_kit::declared_incident::{IncidentCase, KnownCase};
use culprit_core::evidence::EvidenceCapture;
use culprit_mysql_knowledge::own_histories::MysqlChange;
use culprit_protocol::derived_diagnosis::participants::{
    DerivedParticipantStatement as Statement, DerivedStatementIdentity,
};

async fn digest_originals() -> Vec<EvidenceCapture> {
    let mut captures = Vec::new();
    for (sequence, (source, records)) in
        crate::capture_fixtures::mysql_digest::mysql_digest_windows().into_iter().enumerate()
    {
        let header = source.observation.snapshot().unwrap();
        let (from, until) = (header.observed_from.clone(), header.observed_until.clone());
        let fixture = ReadOnlyFixture::capture_at(source, records, sequence as u64 + 20, &from, &until).await;
        let warehouse = Warehouse::open(fixture, false).await;
        captures.push(hydrate(&warehouse, EvidenceFamily::OperationalSamples).await);
    }
    captures
}

fn evidence(capture: &EvidenceCapture) -> DiagnosticOriginalEvidence {
    let original = capture.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    DiagnosticOriginalEvidence::new(
        original.source(),
        original.original(),
        &[DiagnosticOriginalRow { reference: &reference, record: &original.records()[0].row().record }],
    )
    .unwrap()
}

#[tokio::test]
async fn archived_digest_regression_identifies_affected_work_and_requires_its_exact_baseline() {
    let captures = digest_originals().await;
    let start = evidence(&captures[0]);
    let middle = evidence(&captures[1]);
    let end = evidence(&captures[2]);
    let frames = [middle.counter_frame().unwrap().clone(), start.counter_frame().unwrap().clone()];
    let current = evidence(&captures[2]).with_counter_predecessors(None, &frames).unwrap();
    let update = current.observe(None, &[], RECORDED_AT).unwrap();
    let [revision] = update.revisions.as_slice() else { panic!("one digest regression") };
    let interval = revision.episode.signal.counter_interval().unwrap();
    assert!(interval.authenticates_with_baseline(Some(&start), &middle, &end).unwrap());
    assert!(!interval.authenticates(&middle, &end).unwrap());
    assert!(!interval.authenticates_with_baseline(Some(&middle), &start, &end).unwrap());

    let CounterIncidentInterval::Mysql(MysqlChange::Digest(regression)) = interval else { unreachable!() };
    let mut without_temporary_measurements = regression.clone();
    for point in [
        &mut without_temporary_measurements.start,
        &mut without_temporary_measurements.middle,
        &mut without_temporary_measurements.end,
    ] {
        point.disk_tables = None;
    }
    assert!(without_temporary_measurements.is_valid());
    assert!(!without_temporary_measurements.title().render().contains("temporary tables"));
    assert_eq!(without_temporary_measurements.recorded_details().len(), 1);
    let mut fewer_recent_calls = regression.clone();
    fewer_recent_calls.end.executions = culprit_model::Counter::new(36);
    assert!(!fewer_recent_calls.is_valid());
    let mut tiny_change = regression.clone();
    tiny_change.end.elapsed_picoseconds = culprit_model::Counter::new(51_000_000_000);
    assert!(!tiny_change.is_valid());
    let mut reset_counter = regression.clone();
    reset_counter.start.disk_tables = Some(culprit_model::Counter::new(10));
    assert!(!reset_counter.is_valid());

    let mut altered = regression.clone();
    altered.start.executions = culprit_model::Counter::new(2);
    assert!(altered.is_valid());
    assert!(
        !CounterIncidentInterval::Mysql(MysqlChange::Digest(&altered))
            .authenticates_with_baseline(Some(&start), &middle, &end)
            .unwrap()
    );
    let last = captures[2].verified_original().unwrap();
    let affected = revision.episode.signal.incident_statement();
    assert_eq!(affected, Some(&regression.digest));
    let measured = queries::from_record(&last, 0, affected).unwrap().unwrap();
    let [Statement::Suffered { statement }] = measured.statements.as_slice() else { panic!("its own totals") };
    assert_eq!(statement.identity, Some(DerivedStatementIdentity::StatementCounters(regression.digest.clone())));
    assert!(measured.actor.is_none() && measured.client.is_none());
    assert_eq!(measured.evidence.as_slice(), std::slice::from_ref(&regression.end.reference));
}
