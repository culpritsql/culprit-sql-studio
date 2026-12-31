use super::*;
use culprit_check_kit::declared_incident::{IncidentCase, KnownCase};
use culprit_core::evidence::EvidenceCapture;
use culprit_mysql_knowledge::{digest_history::DigestDefinition, own_histories::MysqlChange};
use culprit_protocol::{
    ShownStatements,
    derived_diagnosis::participants::{DerivedParticipantStatement as Statement, DerivedStatementIdentity},
};

const TEXT: &str = "SELECT `name` FROM `orders` WHERE `id` = ?";

/// The same read with the SQL of its digest, as the server keeps it.
fn with_its_text(source: &mut CollectionDescription, records: &mut Vec<TelemetryRecord>) {
    let listed = SourceObservation::listed_statements(source, records[0].operational().unwrap()).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let grammar = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap().grammar();
    let bytes = Some(TEXT.len() as u64);
    let digest = listed[0].sample().identity.clone();
    let digest = DigestDefinition::from_row(digest, bytes, Some(TEXT.into()), 16_384, grammar).unwrap();
    let shown = culprit_mysql_knowledge::digest_history::shown(vec![digest], &*source).unwrap();
    let body = culprit_core::ObservationBody::ShownStatements(Box::new(shown));
    let from = culprit_mysql_knowledge::digest_history::MYSQL_DIGEST_SOURCE;
    records.push(TelemetryRecord::Operational(culprit_core::Observation::sample(from, ShownStatements::KEY, body)));
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("one read") };
    (snapshot.records, snapshot.sources[0].records) = (2, 2);
}

async fn digest_originals() -> Vec<EvidenceCapture> {
    let mut captures = Vec::new();
    for (sequence, (mut source, mut records)) in
        crate::capture_fixtures::mysql_digest::mysql_digest_windows().into_iter().enumerate()
    {
        // In the reads before, it did too little to lead them.
        if sequence == 2 {
            with_its_text(&mut source, &mut records);
        }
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
    let references: Vec<_> =
        (0..original.records().len()).map(|position| original.reference(position).unwrap()).collect();
    let rows = references.iter().zip(original.records());
    let rows: Vec<_> =
        rows.map(|(reference, record)| DiagnosticOriginalRow { reference, record: &record.row().record }).collect();
    DiagnosticOriginalEvidence::new(original.source(), original.original(), &rows).unwrap()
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
    let [Statement::Suffered { statement }] = measured.statements.as_slice() else { panic!("a row knows no reason") };
    assert_eq!(statement.identity, Some(DerivedStatementIdentity::StatementCounters(regression.digest.clone())));
    assert_eq!(statement.sql.whole_text(), Some(TEXT), "the read has it beside the counters");
    let before = queries::from_record(&captures[1].verified_original().unwrap(), 0, affected).unwrap().unwrap();
    let [Statement::Suffered { statement }] = before.statements.as_slice() else { panic!("its own totals") };
    let not_collected = culprit_model::plan::PayloadUnavailable::NotCollected;
    assert_eq!(statement.sql, DefinitionPayload::Unavailable { reason: not_collected });
    assert!(measured.actor.is_none() && measured.client.is_none());
    assert_eq!(measured.evidence.as_slice(), std::slice::from_ref(&regression.end.reference));

    // Each run wrote two tables to the disk, and none did before. That is its own work.
    let originals = [0, 1, 2].map(|capture| captures[capture].verified_original().unwrap());
    let explained = explanations::IncidentExplanations::new(&originals.each_ref())
        .for_episode_in(&revision.episode, crate::fixture_admission::fixture_roster())
        .unwrap();
    assert_eq!(explained.verdict.status, DerivedAttributionStatus::StatementConfirmed);
    let [one] = explained.explanation.participants.entries.as_slice() else { panic!("only the statement") };
    let [Statement::Responsible { statement: responsible }] = one.statements.as_slice() else { panic!("{one:?}") };
    assert_eq!(responsible.statement().identity, statement.identity);
    assert!(one.actor.is_none() && one.is(Role::Contributor) && !one.is(Role::Affected));
}
