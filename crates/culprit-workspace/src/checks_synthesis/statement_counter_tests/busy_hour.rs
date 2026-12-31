//! A statement of PostgreSQL that suddenly needs most of an hour opens an incident. Its counters and its text are in two
//! captures.
use super::*;
use crate::checks_synthesis::warehouse_tests::seal_diagnostics;
use culprit_checks::ledger::{Ledger, hours_to_follow};
use culprit_core::{
    evidence::NativeProjection, retained_synthesis::EarlierAnalyses, telemetry::HeavyStatementEvidence,
};
use culprit_model::{
    derived_diagnosis::DerivedAttributionStatus,
    error_detail::DeliveryProblem,
    ledger::{EarlierPages, HourPage, LedgerMeasure, LedgerValue},
    workload::share::WorkMeasure,
};
use culprit_protocol::AnalyzedHour;

const ORDERS: &str = "SELECT id FROM public.orders WHERE customer_id = $1";
const STOCK: &str = "SELECT amount FROM public.stock WHERE article_id = $1";
pub(super) const NOW: &str = "2020-01-01T11:05:00Z";

/// Two users run the query of the orders. Nobody ran the last one in this hour.
fn queries() -> [NativeQueryIdentity; 4] {
    [("301", "41"), ("301", "42"), ("302", "41"), ("303", "41")]
        .map(|(query, user)| identity_for(query, user, true, "2020-01-01T08:00:00Z"))
}

/// From ten to eleven, the orders took 900 seconds, and the stock took 100.
async fn counters() -> EvidenceCapture {
    seal_counters(counted(1_100, BUSY)).await
}

const BUSY: [f64; 3] = [605_000.0, 305_000.0, 105_000.0];

async fn seal_counters((source, rows): (CollectionDescription, Vec<TelemetryRecord>)) -> EvidenceCapture {
    seal_stream(source, rows, EvidenceFamily::OperationalSamples, "2020-01-01T11:00:00Z", "2020-01-01T11:00:02Z").await
}

/// The counters at eleven. At ten there were 100 calls and 5 seconds for each query.
fn counted(calls: u64, times: [f64; 3]) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let rows = |at: &str, calls: u64, times: [f64; 3]| {
        let row = |(query, ms)| counter_row(query, at, calls, ms, 100, 20, calls);
        queries().into_iter().zip(times).map(row).collect::<Vec<_>>()
    };
    let (mut source, _) = evidence(true, 1);
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        scope: None,
    } = &mut source.observation
    else {
        panic!()
    };
    (snapshot.observed_from, snapshot.observed_until) = ("2020-01-01T11:00:00Z".into(), "2020-01-01T11:00:01Z".into());
    (execution.observed_from, execution.observed_until) =
        (snapshot.observed_from.clone(), snapshot.observed_until.clone());
    let before = rows("2020-01-01T10:00:00Z", 100, [5_000.0, 5_000.0, 5_000.0]);
    let after = rows("2020-01-01T11:00:00Z", calls, times);
    compared((source, after), &before)
}

fn sql(text: &str) -> DefinitionPayload {
    DefinitionPayload::sql_with_grammar(text, crate::fixture_admission::fixture_engine(engine_ids::POSTGRES).grammar())
}

async fn texts(counters: &EvidenceCapture) -> EvidenceCapture {
    listed(counters, [ORDERS, ORDERS, STOCK, "SELECT 1"].map(sql)).await
}

/// The server's own list of the four queries.
async fn listed(counters: &EvidenceCapture, texts: [DefinitionPayload; 4]) -> EvidenceCapture {
    listed_with(counters, texts, "numbers").await
}

/// The reader saves with each text what the server puts into an ID for a table: its number, or from version 18 its name.
fn with_tables(definition: QueryDefinition, tables: &str) -> QueryDefinition {
    QueryDefinition { context: [("queryid-tables".into(), tables.into())].into(), ..definition }
}

async fn listed_with(counters: &EvidenceCapture, texts: [DefinitionPayload; 4], tables: &str) -> EvidenceCapture {
    let entries = queries().into_iter().zip(texts).map(|(query, sql)| (query, StatementOrigin::Application, sql));
    let (from, until) = ("2020-01-01T10:50:00Z", "2020-01-01T10:50:01Z");
    let (source, mut rows) = definition_capture_from(counters.source(), from, until, entries.collect());
    for row in &mut rows {
        let TelemetryRecord::ObjectDefinition(one) = row else { panic!("a text") };
        let ObjectDefinitionFact::Statement(text) = one.fact.clone() else { panic!("a statement") };
        let fact = ObjectDefinitionFact::Statement(Box::new(with_tables(*text, tables)));
        *row = TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(one.source.clone(), fact).unwrap());
    }
    seal_stream(source, rows, EvidenceFamily::ObjectDefinitions, from, until).await
}

pub(super) fn policy() -> ChecksSynthesizer {
    let pipeline = Arc::new(culprit_core::analysis::Pipeline::builtin());
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    ChecksSynthesizer::new_in(pipeline, "controlled-busy-hour-1", roster).unwrap()
}

pub(super) fn display() -> DerivedDisplayContext {
    DerivedDisplayContext { connection_alias: "orders".into(), environment: None, database_name: None }
}

pub(super) fn analyzed(originals: &[&NativeProjection<'_>], earlier: &EarlierPages) -> AnalyzedHour {
    let earlier = EarlierAnalyses { hours: Some(earlier), ..EarlierAnalyses::default() };
    let hours = policy().replay(originals, NOW, &display(), vec![], earlier).unwrap().hours;
    let [hour] = <[_; 1]>::try_from(hours).unwrap();
    hour
}

/// The three hours before, with a tenth of the work.
pub(super) fn calm(page: &HourPage) -> Vec<HourPage> {
    let calm = |before| {
        let mut page = HourPage { hour: page.hour.earlier(before), ..page.clone() };
        for value in page.entries.values_mut() {
            if let LedgerValue::Sum { amount, .. } = value {
                *amount /= 10.0;
            }
        }
        page
    };
    (1..=3).map(calm).collect()
}

/// The incident that the hour opens.
pub(super) fn opened(counters: &NativeProjection<'_>, hour: &AnalyzedHour, before: Vec<HourPage>) -> DiagnosticEpisode {
    let references = (0..counters.records().len()).map(|row| counters.reference(row).unwrap()).collect::<Vec<_>>();
    let rows = references.iter().zip(counters.records());
    let rows = rows.map(|(reference, row)| DiagnosticOriginalRow { reference, record: &row.row().record });
    let recorded = hour.recorded.as_ref().expect("statements");
    let evidence =
        HeavyStatementEvidence::new(counters.source(), counters.original(), &rows.collect::<Vec<_>>(), recorded);
    let ledger = Ledger::of(before.into_iter().chain([hour.page.clone()]), hours_to_follow(hour.page.hour));
    let update = evidence.unwrap().observe(None, &ledger, NOW).unwrap().expect("an incident");
    let [revision] = <[_; 1]>::try_from(update.revisions).unwrap();
    revision.episode
}

#[tokio::test]
async fn the_incident_of_a_busy_hour_names_its_statement_with_the_text_from_another_capture() {
    let counters = counters().await;
    let texts = texts(&counters).await;
    let (hour_read, texts_read) = (counters.verified_original().unwrap(), texts.verified_original().unwrap());
    let originals = [&hour_read, &texts_read];
    let before = calm(&analyzed(&originals, &EarlierPages::default()).page);
    let hour = analyzed(&originals, &EarlierPages { hours: before.clone(), ..Default::default() });
    let incident = opened(&hour_read, &hour, before);
    let heavy = incident.signal.heavy_statement().unwrap();
    assert_eq!(heavy.queries.len(), 2, "one statement for both users");
    let report = incident.report.clone().unwrap();
    let own = [0, 1].map(|row| texts_read.reference(row).unwrap());
    assert_eq!((report.evidence(), report.definitions()), (&hour_read.reference(0).unwrap(), own.as_slice()));

    let answer = |diagnosis: EvidenceCapture, context: Vec<&EvidenceCapture>| {
        policy().synthesize_captures(&diagnosis, &context, NOW, &display())
    };
    let named = answer(seal_diagnostics(incident.clone(), 8_400_001).await, vec![&counters, &texts]).unwrap();
    let [answered] = named.incidents.as_slice() else { panic!("one incident") };
    assert_eq!(answered.case.status, DerivedAttributionStatus::StatementConfirmed, "{:#?}", answered.case);
    assert_eq!(answered.case.first_sql().as_deref(), Some(ORDERS));

    // Without its text, nobody knows any more which entries are one statement.
    let unnamed = answer(seal_diagnostics(incident.clone(), 8_400_002).await, vec![&counters]).unwrap();
    assert!(unnamed.incidents[0].case.participants.is_empty() && !unnamed.incidents[0].case.claims.is_empty());

    let mut foreign = incident;
    let Some(DiagnosticReport::OriginalObservation { definitions, .. }) = &mut foreign.report else { panic!() };
    *definitions = vec![texts_read.reference(3).unwrap()];
    let refused = answer(seal_diagnostics(foreign, 8_400_003).await, vec![&counters, &texts]).unwrap();
    let [refused] = refused.incidents.as_slice() else { panic!("one incident") };
    assert!(refused.case.participants.is_empty(), "nobody counted the query that this text belongs to");
    let says = culprit_checks::case::CasePart::StatementText.missing(&DeliveryProblem::Integrity.error());
    assert!(refused.entry.reasons.iter().any(|reason| reason.source() == Some(&says)), "{:?}", refused.entry.reasons);
    assert_eq!(refused.case.claims, unnamed.incidents[0].case.claims, "what the hour measured stays");
}

/// The server hides the text that belongs to the first user, and a session has shown it. The other user's is in the list.
#[tokio::test]
async fn an_incident_adds_up_its_statement_if_the_texts_come_from_two_reads() {
    let (source, rows) = counted(1_100, BUSY);
    let shown = definition(&source, queries()[0].clone(), StatementOrigin::Application, sql(ORDERS));
    let shown = with_tables(shown, "numbers");
    let counters = seal_counters(with_shown((source, rows), vec![shown])).await;
    let hidden = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    let texts = listed(&counters, [hidden, sql(ORDERS), sql(STOCK), sql("SELECT 1")]).await;
    let (hour_read, texts_read) = (counters.verified_original().unwrap(), texts.verified_original().unwrap());
    let originals = [&hour_read, &texts_read];
    let before = calm(&analyzed(&originals, &EarlierPages::default()).page);
    let hour = analyzed(&originals, &EarlierPages { hours: before.clone(), ..Default::default() });
    let incident = opened(&hour_read, &hour, before);
    let both = [hour_read.reference(2).unwrap(), texts_read.reference(1).unwrap()];
    assert_eq!(incident.report.as_ref().unwrap().definitions(), both);

    let diagnosis = seal_diagnostics(incident, 8_400_004).await;
    let answered = policy().synthesize_captures(&diagnosis, &[&counters, &texts], NOW, &display()).unwrap();
    let [answered] = answered.incidents.as_slice() else { panic!("one incident") };
    assert_eq!(answered.case.first_sql().as_deref(), Some(ORDERS));
    let time = answered.case.impact.shares.iter().find(|share| share.measure == WorkMeasure::Elapsed).unwrap();
    assert!((time.own / time.whole - 0.9).abs() < 1e-9, "the work of both users: {time:?}");
}

/// Two tables can have one name in two schemas, and then two statements have one ID there.
#[tokio::test]
async fn a_statement_stays_only_possible_if_its_id_does_not_say_which_tables_it_reads() {
    let counters = counters().await;
    let texts = listed_with(&counters, [ORDERS, ORDERS, STOCK, "SELECT 1"].map(sql), "names").await;
    let (hour_read, texts_read) = (counters.verified_original().unwrap(), texts.verified_original().unwrap());
    let originals = [&hour_read, &texts_read];
    let before = calm(&analyzed(&originals, &EarlierPages::default()).page);
    let hour = analyzed(&originals, &EarlierPages { hours: before.clone(), ..Default::default() });
    let diagnosis = seal_diagnostics(opened(&hour_read, &hour, before), 8_400_005).await;

    let answered = policy().synthesize_captures(&diagnosis, &[&counters, &texts], NOW, &display()).unwrap();
    let [answered] = answered.incidents.as_slice() else { panic!("one incident") };
    assert_eq!(answered.case.status, DerivedAttributionStatus::CandidatesOnly, "{:#?}", answered.case);
    assert_eq!(answered.case.first_sql().as_deref(), Some(ORDERS));
}

#[tokio::test]
async fn an_hour_in_which_nothing_ran_is_known_to_be_quiet() {
    let quiet = seal_counters(counted(100, [5_000.0; 3])).await;
    let texts = texts(&quiet).await;
    let (hour_read, texts_read) = (quiet.verified_original().unwrap(), texts.verified_original().unwrap());
    let hour = analyzed(&[&hour_read, &texts_read], &EarlierPages::default());
    assert!(hour.page.covered.is_whole() && hour.page.entries.is_empty(), "{:?}", hour.page.entries);
    assert!(hour.page.measured.contains(&LedgerMeasure::Work(WorkMeasure::Elapsed)) && hour.page.left_out.is_empty());
    assert!(hour.recorded.is_some_and(|recorded| recorded.heavy.is_empty()));
}

/// What a server counted before a restart can't be compared with what it counts now, so nobody makes up a share. The
/// incident waits for the next read, which is compared with this one.
#[tokio::test]
async fn the_first_read_of_a_server_that_started_again_has_no_hour() {
    use culprit_core::{Observation, ObservationBody};
    let (source, mut rows) = counted(1_100, BUSY);
    let [
        TelemetryRecord::Operational(Observation { body: ObservationBody::StatementCounterBlock(listed), .. }),
        TelemetryRecord::Operational(Observation { body: ObservationBody::StatementPopulation(all), .. }),
    ] = rows.as_mut_slice()
    else {
        panic!("its statements and their sum")
    };
    all.since = None;
    let listed = one_record(StatementCounterBlock::pack(listed.samples.clone()));
    rows[0] = listed;
    let first = seal_counters((source, rows)).await;
    let texts = texts(&first).await;
    let (read, texts_read) = (first.verified_original().unwrap(), texts.verified_original().unwrap());
    let (policy, display, captures) = (policy(), display(), [&read, &texts_read]);
    let replayed = policy.replay(&captures, NOW, &display, vec![], EarlierAnalyses::default()).unwrap();
    assert!(replayed.hours.is_empty(), "{:?}", replayed.hours);
}
