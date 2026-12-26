//! MySQL and MariaDB count the work of their statements, and list the texts in another read. A finding needs both to name
//! the statement that did most of the work.
use super::*;
use crate::capture_fixtures::mysql_digest::{MYSQL_DIGEST_FIXTURE_BIRTH, MYSQL_DIGEST_FIXTURE_ID, mysql_digest_sample};
use culprit_mysql_knowledge::{instance::resource, reads::Flavor};
use culprit_protocol::{SourcePartition, derived_diagnosis::participants::DerivedHistoryMatch};

const ORDERS: &str = "SELECT id FROM orders WHERE customer_id = ?";
const STOCK: &str = "SELECT amount FROM stock WHERE article_id = ?";

/// Since the read an hour before, the orders took 900 seconds, and the stock took 100.
fn counted(server: (Flavor, &str)) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, _) = mysql_digest_sample(0, 1, 1, 0, MYSQL_DIGEST_FIXTURE_BIRTH);
    let member = Some(resource(server.0, server.1).unwrap());
    source.partition = SourcePartition::InstanceLocal { member, epoch: Some("its-start".into()) };
    let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }), .. } =
        &mut source.observation
    else {
        panic!("a read of one server")
    };
    execution.partition = source.partition.clone();
    let view = view_of(&source);
    let read = |at: &str, calls: u64, times: [u64; 2]| {
        let row = |(digest, ms): (&str, u64)| {
            let (_, rows) = mysql_digest_sample(0, calls, ms, 0, MYSQL_DIGEST_FIXTURE_BIRTH);
            let mut counted = sample(&rows[0]);
            counted.identity.query_id = digest.into();
            counted.observed_at = culprit_model::UtcInstant::parse(at).unwrap();
            one_record_of(&view, StatementCounterBlock::pack(vec![counted]))
        };
        [MYSQL_DIGEST_FIXTURE_ID, "fedcba9876543210fedcba9876543210"]
            .into_iter()
            .zip(times)
            .map(row)
            .collect::<Vec<_>>()
    };
    let before = read("2020-01-01T11:00:00Z", 100, [5_000, 5_000]);
    compared((source, read("2020-01-01T12:00:00Z", 1_100, [905_000, 105_000])), &before)
}

#[tokio::test]
async fn a_finding_on_mysql_names_the_heavy_statement_with_the_text_from_the_other_read() {
    names_the_heavy_statement((Flavor::Mysql, "3e11fa47-71ca-11e1-9e33-c80aa9429562")).await;
}

#[tokio::test]
async fn a_finding_on_mariadb_names_the_heavy_statement_with_the_text_from_the_other_read() {
    names_the_heavy_statement((Flavor::Mariadb, "abcdefghijklmnopqrstuvwxyzA=")).await;
}

async fn names_the_heavy_statement(server: (Flavor, &str)) {
    let (source, rows) = counted(server);
    let grammar = crate::fixture_admission::fixture_engine(engine_ids::MYSQL).grammar();
    let TelemetryRecord::Operational(culprit_core::Observation {
        body: culprit_core::ObservationBody::StatementCounterBlock(listed),
        ..
    }) = &rows[0]
    else {
        panic!("its statements")
    };
    let texts = listed.samples.iter().map(|counted| {
        let text = if counted.identity.query_id == MYSQL_DIGEST_FIXTURE_ID { ORDERS } else { STOCK };
        let sql = DefinitionPayload::sql_with_grammar(text, grammar);
        (counted.identity.clone(), StatementOrigin::Unknown, sql)
    });
    let (from, until) = ("2020-01-01T11:50:00Z", "2020-01-01T11:50:01Z");
    let (texts_source, texts) = definition_capture_from(&source, from, until, texts.collect());
    let texts = seal_stream(texts_source, texts, EvidenceFamily::ObjectDefinitions, from, until).await;
    let (from, until) = ("2020-01-01T12:00:00Z", "2020-01-01T12:00:02Z");
    let counters = seal_stream(source, rows, EvidenceFamily::OperationalSamples, from, until).await;

    // A case that isn't accepted takes the whole analysis of this capture with it.
    let output = project_with_context(&counters, &[&texts]);
    output.validate().unwrap();
    assert_eq!(output.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    // It has most of the time and needs the most time. That is one case, and the check of the time speaks for both.
    let findings = output.findings.iter();
    let most = findings.filter(|row| row.case.first_sql().as_deref() == Some(ORDERS)).collect::<Vec<_>>();
    let [most] = most.as_slice() else { panic!("{} findings about it", most.len()) };
    assert_eq!(most.finding.check, "heavy-query");

    let [named] = most.case.participants.entries.as_slice() else { panic!("{:#?}", most.case.participants) };
    let [known] = named.statements.as_slice() else { panic!("{named:#?}") };
    let Some(DerivedHistoryMatch::Recorded { evidence, .. }) = &known.statement().history else { panic!("{known:#?}") };
    for (read, what) in [(&counters, "its work"), (&texts, "its text")] {
        let read = read.verified_original().unwrap().original().clone();
        assert!(evidence.iter().any(|row| row.capture_ref() == read), "{what}: {evidence:#?}");
    }
}
