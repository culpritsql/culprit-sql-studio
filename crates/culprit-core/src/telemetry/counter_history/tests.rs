//! InnoDB says that it had to wait for changed rows to be written. The statement counters can say who changed them.
use super::counts_statements;
use crate::{
    Observation, ObservationBody,
    telemetry::{CollectionDescription, DiagnosticOriginalEvidence, DiagnosticOriginalRow, TelemetryRecord},
    test_support::captures::{
        ReadOnlyFixture,
        mysql_digest::{MYSQL_DIGEST_FIXTURE_BIRTH, mysql_digest_sample, mysql_free_page_waits},
    },
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter};

/// The rows that a statement has changed since the server was started.
fn digest(second: u32, changed: u64) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (source, mut rows) = mysql_digest_sample(second, 3, 3, 0, MYSQL_DIGEST_FIXTURE_BIRTH);
    let [TelemetryRecord::Operational(Observation { body: ObservationBody::StatementCounterBlock(block), .. })] =
        rows.as_mut_slice()
    else {
        panic!("one digest")
    };
    block.samples[0].totals.push(StatementCounter {
        key: RuntimeMetricKey::Native("mysql.rows-affected".into()),
        unit: RuntimeMetricUnit::Count,
        total: MeasurementValue::count(changed),
    });
    (source, rows)
}

#[test]
fn only_counters_of_statements_can_name_one_later() {
    assert!(counts_statements(&digest(0, 0).0));
    assert!(!counts_statements(&mysql_free_page_waits(0, 0).0), "these have a history too, but no statements");
}

#[tokio::test]
async fn an_incident_keeps_the_first_two_reads_that_say_who_changed_the_rows() {
    let reads = [digest(0, 0), mysql_free_page_waits(10, 0), mysql_free_page_waits(20, 50), digest(30, 900)];
    let mut captures = Vec::new();
    for (sequence, (source, rows)) in (1..).zip(reads) {
        let at = source.observation.snapshot().unwrap().observed_from.clone();
        let families = [EvidenceFamily::OperationalSamples];
        captures.push(ReadOnlyFixture::capture_selected(source, rows, sequence, &at, &families).await);
    }
    let originals: Vec<_> = captures.iter().map(|capture| capture.verified_original().unwrap()).collect();
    let [earlier, before, waited, later] = [0, 1, 2, 3].map(|at| {
        let reference = originals[at].reference(0).unwrap();
        let row = DiagnosticOriginalRow { reference: &reference, record: &originals[at].records()[0].row().record };
        DiagnosticOriginalEvidence::new(originals[at].source(), originals[at].original(), &[row]).unwrap()
    });
    let waited = waited.with_counter_predecessors(None, &[before.counter_frame().unwrap().clone()]).unwrap();
    let update = waited.observe(None, &[], "2020-01-01T12:00:21Z").unwrap();
    let [revision] = update.revisions.as_slice() else { panic!("one incident: {:?}", update.revisions) };

    let (now, earlier) = (later.counter_frame().unwrap(), earlier.counter_frame());
    let counted = revision.episode.counted_by(now, earlier).expect("one statement changed all of these rows");
    assert_eq!((&counted.before, &counted.after), (originals[0].original(), originals[3].original()));
    let named = revision.episode.with_counted_around(counted, "2020-01-01T12:00:31Z").unwrap().unwrap().episode;
    assert!(named.changed_most_rows(now, earlier).is_some(), "the same reads still say it");
    assert_eq!(named.counted_by(now, earlier), None, "but the incident has its two reads");
}
