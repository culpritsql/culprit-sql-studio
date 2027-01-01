//! MySQL and MariaDB count the work of their statements, and list the texts in another read. A finding needs both to name
//! the statement that did most of the work.
use super::{
    busy_hour::{NOW, analyzed, calm, display, opened, policy},
    *,
};
use crate::{
    capture_fixtures::mysql_digest::{MYSQL_DIGEST_FIXTURE_BIRTH, MYSQL_DIGEST_FIXTURE_ID, mysql_digest_sample},
    checks_synthesis::warehouse_tests::seal_diagnostics,
};
use culprit_checks::blocking::{SeenAt, seen_in_hour, taking_part};
use culprit_core::retained_synthesis::EarlierAnalyses;
use culprit_model::{UtcInstant, derived_diagnosis::DerivedParticipantRole as Role, ledger::EarlierPages};
use culprit_mysql_knowledge::{
    digest_history::LOCK_TIME_METRIC, frozen_capture::FrozenCapture, instance::resource, reads::Flavor,
};
use culprit_mysql_provider::native_test_support::{RowHolder, acquire_row_lock_fixture};
use culprit_protocol::{
    ActivityWaitOwner, CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, SourcePartition,
    activity::ActivityIndex,
    blocking::{SeenWait, SeenWaits},
    derived_diagnosis::participants::DerivedHistoryMatch,
};
use culprit_provider_roster::mysql::test_support::bind_mysql_frozen;

const ORDERS: &str = "SELECT id FROM orders WHERE customer_id = ?";
const STOCK: &str = "SELECT amount FROM stock WHERE article_id = ?";

/// Since the read an hour before, the orders took 900 seconds, and the stock took 100. Of these, the orders waited for
/// locks for so long.
fn counted(server: (Flavor, &str), waited_ms: u64) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, _) = mysql_digest_sample(0, 1, 1, 0, MYSQL_DIGEST_FIXTURE_BIRTH);
    let member = Some(resource(server.0, server.1).unwrap());
    source.partition = SourcePartition::InstanceLocal { member, epoch: Some("its-start".into()) };
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        ..
    } = &mut source.observation
    else {
        panic!("a read of one server")
    };
    (snapshot.observed_from, snapshot.observed_until) = ("2020-01-01T11:00:00Z".into(), "2020-01-01T11:00:01Z".into());
    (execution.observed_from, execution.observed_until) =
        (snapshot.observed_from.clone(), snapshot.observed_until.clone());
    execution.partition = source.partition.clone();
    let view = view_of(&source);
    let read = |at: &str, calls: u64, times: [u64; 2], waited_ms: u64| {
        let row = |(digest, ms, waited_ms): (&str, u64, u64)| {
            let (_, rows) = mysql_digest_sample(0, calls, ms, 0, MYSQL_DIGEST_FIXTURE_BIRTH);
            let mut counted = sample(&rows[0]);
            counted.identity.query_id = digest.into();
            counted.observed_at = UtcInstant::parse(at).unwrap();
            counted.totals.push(StatementCounter {
                key: RuntimeMetricKey::Native(LOCK_TIME_METRIC.into()),
                unit: RuntimeMetricUnit::Picoseconds,
                total: MeasurementValue::count(waited_ms * 1_000_000_000),
            });
            one_record_of(&view, StatementCounterBlock::pack(vec![counted]))
        };
        let [orders, stock] = times;
        vec![row((MYSQL_DIGEST_FIXTURE_ID, orders, waited_ms)), row(("fedcba9876543210fedcba9876543210", stock, 0))]
    };
    let before = read("2020-01-01T10:00:00Z", 100, [5_000, 5_000], 0);
    compared((source, read("2020-01-01T11:00:00Z", 1_100, [905_000, 105_000], waited_ms)), &before)
}

/// The counters of that hour, and the texts of its statements.
async fn captured(server: (Flavor, &str), waited_ms: u64) -> [EvidenceCapture; 2] {
    let (source, rows) = counted(server, waited_ms);
    let grammar = crate::fixture_admission::fixture_engine(engine_ids::MYSQL).grammar();
    let TelemetryRecord::Operational(culprit_core::Observation {
        body: culprit_core::ObservationBody::StatementCounterBlock(listed),
        ..
    }) = &rows[0]
    else {
        panic!("its statements")
    };
    let listed = listed.samples.iter().map(|counted| {
        let text = if counted.identity.query_id == MYSQL_DIGEST_FIXTURE_ID { ORDERS } else { STOCK };
        let sql = DefinitionPayload::sql_with_grammar(text, grammar);
        (counted.identity.clone(), StatementOrigin::Unknown, sql)
    });
    let (from, until) = ("2020-01-01T10:50:00Z", "2020-01-01T10:50:01Z");
    let (texts_source, texts) = definition_capture_from(&source, from, until, listed.collect());
    let texts = seal_stream(texts_source, texts, EvidenceFamily::ObjectDefinitions, from, until).await;
    let (from, until) = ("2020-01-01T11:00:00Z", "2020-01-01T11:00:02Z");
    [seal_stream(source, rows, EvidenceFamily::OperationalSamples, from, until).await, texts]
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
    let [counters, texts] = captured(server, 0).await;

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

/// In this hour, a poll saw session 1 run the query of the orders and wait for a row that session 2 held.
async fn seen_waiting(row: &DiagnosticEvidenceRef) -> SeenWaits {
    let (polled, _) = acquire_row_lock_fixture(RowHolder::Asleep).await.unwrap();
    let (subject, budget) = (CollectionSubject::Database, CollectionBudget::default());
    let request = CollectionRequest { subject, selection: CollectionSelection::plain_activity(), budget };
    let polled = bind_mysql_frozen(FrozenCapture::Activity(polled), &request).unwrap();
    let [TelemetryRecord::Activity(waiter)] = polled.records.as_slice() else { panic!("the session that waits") };
    let mut waiter = (**waiter).clone();
    waiter.query_hash = Some(MYSQL_DIGEST_FIXTURE_ID.into());
    let holder = ActivityWaitOwner::Session { id: "2".into(), generation: Some("102".into()) };
    waiter.wait.as_mut().expect("it waits").owners = vec![holder];
    let (index, at) = (ActivityIndex::with_authority([&waiter], |_| true).unwrap(), "2020-01-01T10:30:00Z");
    let receipts = [(waiter.key.clone(), row)].into();
    let owner = culprit_portable_roster::profile_for_id(&engine_ids::MYSQL).unwrap();
    let taken = taking_part(&SeenAt::new(&index, &receipts, at, true), &waiter.key, None, owner).unwrap();
    let longest = Some(Counter::new(40_000));
    let at = UtcInstant::parse(at).unwrap();
    seen_in_hour(None, None, SeenWait { at, capture: row.capture_ref(), waiting: 1, longest, taken }).unwrap()
}

/// The counters only say how long a statement waited for locks. For whom, a poll of the same hour saw.
#[tokio::test]
async fn an_hour_on_mysql_names_who_held_up_the_statement_that_needed_most_of_it() {
    let server = (Flavor::Mysql, "3e11fa47-71ca-11e1-9e33-c80aa9429562");
    for (number, (waited_ms, is_held_up)) in [(800_000, true), (100, false)].into_iter().enumerate() {
        let [counters, texts] = captured(server, waited_ms).await;
        let (hour_read, texts_read) = (counters.verified_original().unwrap(), texts.verified_original().unwrap());
        let originals = [&hour_read, &texts_read];
        let before = calm(&analyzed(&originals, &EarlierPages::default()).page);
        let hour = analyzed(&originals, &EarlierPages { hours: before.clone(), ..Default::default() });
        let diagnosis = seal_diagnostics(opened(&hour_read, &hour, before), 8_400_101 + number as u64).await;
        let incident = diagnosis.verified_original().unwrap();

        let polls = [seen_waiting(&hour_read.reference(0).unwrap()).await];
        let holders = |polls: &[SeenWaits]| {
            let earlier = EarlierAnalyses { polls, ..EarlierAnalyses::default() };
            let all = [&incident, &hour_read, &texts_read];
            let diagnosis = policy().replay(&all, NOW, &display(), vec![], earlier).unwrap().diagnosis;
            diagnosis.validate().unwrap();
            let [answer] = diagnosis.incidents.as_slice() else { panic!("one incident") };
            assert_eq!(answer.case.first_sql().as_deref(), Some(ORDERS));
            // The poll has no row of session 2, so nobody knows whether it waits itself.
            let blockers = answer.case.participants.entries.iter().filter(|entry| entry.is(Role::LastKnownBlocker));
            blockers.map(|entry| entry.id().to_owned()).collect::<Vec<_>>()
        };
        assert_eq!(holders(&[]), Vec::<String>::new());
        assert_eq!(holders(&polls), if is_held_up { vec!["2"] } else { vec![] }, "{waited_ms}");
    }
}
