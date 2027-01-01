//! InnoDB says that it had to wait for changed rows to be written, and not who changed them. The statement counters say it,
//! and they are read at other moments. So the read that encloses the wait comes after the incident.
use super::{
    answers::{SeenIncidents, analyze_all, real_analysis},
    later_history::{answers, compare, diagnose},
    *,
};
use crate::capture_fixtures::mysql_digest::{MYSQL_DIGEST_FIXTURE_BIRTH, mysql_digest_sample, mysql_free_page_waits};
use culprit_core::{Observation, ObservationBody, telemetry::SourceObservation};
use culprit_model::{
    derived_diagnosis::DerivedParticipantRole,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
};
use culprit_mysql_knowledge::digest_history::{self, DigestDefinition, MYSQL_DIGEST_SOURCE};
use culprit_protocol::{
    DiagnosticLifecycle, ShownStatements, StatementCounterBlock,
    derived_diagnosis::participants::{
        DerivedParticipantStatement, DerivedStatementIdentity, DerivedStatementSupport, DerivedWhen,
    },
};

const SQL: &str = "UPDATE `orders` SET `state` = ?";

/// The rows that the first and the second statement have changed since the server was started, and the text of the first.
fn digests(second: u32, changed: [u64; 2]) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, rows) = mysql_digest_sample(second, 3, 3, 0, MYSQL_DIGEST_FIXTURE_BIRTH);
    let [TelemetryRecord::Operational(Observation { body: ObservationBody::StatementCounterBlock(block), .. })] =
        rows.as_slice()
    else {
        panic!("one digest: {rows:?}")
    };
    let statement = |(id, changed): (&str, u64)| {
        let mut sample = block.samples[0].clone();
        sample.identity.query_id = id.repeat(32);
        sample.totals.push(StatementCounter {
            key: RuntimeMetricKey::Native("mysql.rows-affected".into()),
            unit: RuntimeMetricUnit::Count,
            total: MeasurementValue::count(changed),
        });
        let block = StatementCounterBlock { samples: vec![sample.clone()], earlier: None };
        let body = ObservationBody::StatementCounterBlock(Box::new(block));
        TelemetryRecord::Operational(Observation::sample(MYSQL_DIGEST_SOURCE, sample.key().unwrap(), body))
    };
    let mut rows: Vec<_> = ["a", "b"].into_iter().zip(changed).map(statement).collect();
    let identity = NativeQueryIdentity { query_id: "a".repeat(32), ..block.samples[0].identity.clone() };
    let sql = DefinitionPayload::from_redacted_text(SQL.into());
    let text =
        digest_history::shown(vec![DigestDefinition { identity, sql, source_text_bytes: None }], &source).unwrap();
    let text = ObservationBody::ShownStatements(Box::new(text));
    rows.push(TelemetryRecord::Operational(Observation::sample(MYSQL_DIGEST_SOURCE, ShownStatements::KEY, text)));
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    snapshot.records = 3;
    snapshot.sources = vec![StateSourceCoverage::collected(MYSQL_DIGEST_SOURCE.into(), 3)];
    (source, rows)
}

async fn read(outbox: &mut Outbox, (source, rows): (CollectionDescription, Vec<TelemetryRecord>)) {
    captured_fixture(outbox, source, rows).await;
    diagnose(outbox).await;
}

/// A statement with its text, the rows that it changed and that all of them changed, and when.
type ChangedRows<'a> = (String, Option<&'a str>, [u64; 2], Option<DerivedWhen>);

/// The statements that an answer names.
fn changed(answer: &DerivedIncident) -> Vec<ChangedRows<'_>> {
    let entries = answer.case.participants.entries.iter();
    let entries = entries.filter(|entry| entry.is(DerivedParticipantRole::Contributor));
    let supported = entries.flat_map(|entry| &entry.statements).filter_map(|known| match known {
        DerivedParticipantStatement::Supported { statement, support } => Some((statement, support)),
        _ => None,
    });
    let named = supported.filter_map(|(statement, support)| match (&statement.identity, support.as_slice()) {
        (Some(DerivedStatementIdentity::StatementCounters(query)), [reason]) => match &reason.why {
            DerivedStatementSupport::ChangedMostRows { rows, of_all } => {
                let when = reason.relations.first().map(|relation| relation.when.clone());
                Some((query.query_id.clone(), statement.sql.whole_text(), [rows.get(), of_all.get()], when))
            }
            _ => None,
        },
        _ => None,
    });
    named.collect()
}

#[tokio::test]
async fn a_wait_for_a_free_page_gets_the_statement_that_changed_the_most_rows_from_the_counters_read_after_it() {
    for (after, names) in [([900, 100], Some("a")), ([500, 500], None)] {
        let temp = tempfile::tempdir().unwrap();
        let (_, mut outbox) = box_at(&temp);
        let seen = SeenIncidents::default();
        let analysis = real_analysis(&seen);
        install(&mut outbox, &analysis).await;
        read(&mut outbox, digests(0, [0, 0])).await;
        read(&mut outbox, mysql_free_page_waits(10, 0)).await;
        read(&mut outbox, mysql_free_page_waits(20, 50)).await;
        analyze_all(&outbox, &analysis).await;
        let before = answers(&seen).pop().expect("InnoDB had to wait");
        assert_eq!((changed(&before), before.entry.lifecycle), (vec![], DiagnosticLifecycle::Happened));
        while compare(&mut outbox).await.unwrap() {}
        assert_eq!(answers(&seen).len(), 1, "the counters before it don't enclose the wait");

        read(&mut outbox, digests(30, after)).await;
        let says_more = compare(&mut outbox).await.unwrap();
        assert!(says_more, "every incident is compared with the counters");
        while compare(&mut outbox).await.unwrap() {}
        analyze_all(&outbox, &analysis).await;
        let Some(name) = names else {
            assert_eq!(answers(&seen).len(), 1, "nobody changed more than half of the rows");
            continue;
        };
        let answer = answers(&seen).pop().unwrap();
        assert_eq!(answer.entry.episode_id, before.entry.episode_id);
        assert_eq!(answer.entry.revision.get(), before.entry.revision.get() + 1);
        assert_eq!(answer.entry.lifecycle, before.entry.lifecycle, "it stays over");
        let when = DerivedWhen::measured("2020-01-01T12:00:01Z", "2020-01-01T12:00:30Z");
        assert_eq!(changed(&answer), [(name.repeat(32), Some(SQL), [after[0], after[0] + after[1]], when)]);

        // The first two reads that say it are enough.
        read(&mut outbox, digests(40, [900, 9_000])).await;
        while compare(&mut outbox).await.unwrap() {}
        analyze_all(&outbox, &analysis).await;
        assert_eq!(answers(&seen).len(), 2);
    }
}
