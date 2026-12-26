//! An analyzed hour leaves its numbers behind for later comparisons.
use super::*;
use crate::collector::{ledger::SavedPages, synthesis::LostMemory};
use culprit_checks::ledger::{HoursBefore, Ledger};
use culprit_model::{
    Digest, UtcInstant,
    cause::CauseSubject,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::{
        AnalyzedHour, Covered, EarlierPages, HourPage, LedgerKey, LedgerMeasure, LedgerValue, NotRead, Reading, UtcHour,
    },
    workload::{family::WorkExtent, heavy::RecordedHour, share::WorkMeasure},
};
use std::collections::BTreeMap;

/// Finds 300 ms of work in the same hour of every original, and keeps which hours it got to compare with.
struct HourAnalysis {
    queue: QueueAnalysis,
    earlier: Arc<Mutex<Vec<EarlierPages>>>,
}

const ELAPSED: LedgerMeasure = LedgerMeasure::Work(WorkMeasure::Elapsed);

fn database() -> LedgerKey {
    LedgerKey { subject: CauseSubject::Database, by: None, measure: ELAPSED }
}

fn hour() -> UtcHour {
    let source = source();
    UtcHour::containing(&UtcInstant::parse(&source.query_history().unwrap().interval.from).unwrap())
}

impl Synthesizer for HourAnalysis {
    fn analyzer(&self) -> ComponentVersion {
        self.queue.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.queue.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        self.earlier.lock().unwrap().push(input.earlier_hours().clone());
        let original = input.primary();
        let page = HourPage {
            scope: original.source().target.telemetry_id()?,
            source: original.source().source.clone(),
            hour: hour(),
            epoch: "first".into(),
            text_rules: None,
            read_at: UtcInstant::parse(original.collected_until()).unwrap(),
            input: Digest::json(original.original()).unwrap(),
            covered: Covered::whole(),
            skipped: false,
            measured: [ELAPSED].into(),
            entries: [(database(), LedgerValue::Sum { amount: 300.0, extent: WorkExtent::Exact })].into(),
            left_out: BTreeMap::new(),
            partly_listed: Default::default(),
            large_so_far: Default::default(),
            matching_calls: BTreeMap::new(),
            followed: BTreeMap::new(),
        };
        let recorded = RecordedHour {
            history: CollectedQueryPopulation::Unpartitioned,
            hour: page.hour.start().unwrap(),
            until: page.hour.end().unwrap(),
            heavy: vec![],
            finished: vec![],
        };
        let hour = AnalyzedHour { page, next: None, recorded: Some(recorded) };
        Ok(Synthesis { hours: vec![hour], ..self.queue.synthesize(input)? })
    }
}

fn analysis() -> AutomaticSynthesis {
    analysis_with(Arc::default())
}

fn analysis_with(earlier: Arc<Mutex<Vec<EarlierPages>>>) -> AutomaticSynthesis {
    let analysis = HourAnalysis { queue: QueueAnalysis { seen: Arc::default(), cancel: None }, earlier };
    AutomaticSynthesis::new(Arc::new(analysis), CompletedCaptureBudget::default()).unwrap()
}

/// The elapsed time in the hour of the fixture.
async fn saved(outbox: &Outbox) -> Reading {
    outbox
        .files
        .run(|| {
            |files| {
                files.journal.with_conn(|conn| {
                    let scope = source().target.telemetry_id()?;
                    let window = HoursBefore { before: UtcHour(hour().0 + 1), hours: 1 };
                    let ledger = Ledger::open(&SavedPages(conn), &scope, window)?;
                    let [(_, reading)] = ledger.hours(&database()).collect::<Vec<_>>()[..] else { panic!("one hour") };
                    Ok(reading)
                })
            }
        })
        .await
        .unwrap()
}

fn all_of_it() -> Reading {
    Reading::known(LedgerValue::Sum { amount: 300.0, extent: WorkExtent::Exact })
}

#[tokio::test]
async fn an_analyzed_hour_is_saved_once() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let automatic = analysis();
    install(&mut outbox, &automatic).await;
    complete(&mut outbox).await;
    assert_eq!(saved(&outbox).await, Reading::NotRead(NotRead::NoPage));
    let SynthesisTurn::Committed { lost, .. } = turn(&outbox, &automatic).await else { panic!() };
    assert_eq!(lost, None);
    assert_eq!(saved(&outbox).await, all_of_it());

    complete(&mut outbox).await;
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Committed { lost: None, .. }));
    assert_eq!(saved(&outbox).await, all_of_it(), "the same hour from a second capture isn't more work");
}

#[tokio::test]
async fn an_hour_that_cannot_be_saved_is_reported_and_does_not_stop_the_queue() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let automatic = analysis();
    install(&mut outbox, &automatic).await;
    complete(&mut outbox).await;
    journal_fault(
        &outbox,
        "CREATE TRIGGER fail_hour BEFORE INSERT ON ledger_hours BEGIN SELECT RAISE(ABORT,'controlled'); END",
    )
    .await;
    let SynthesisTurn::Committed { queue_retired, lost, .. } = turn(&outbox, &automatic).await else { panic!() };
    assert_eq!((queue_retired, lost), (true, Some(LostMemory::Hours)));
    assert_eq!(counts(&outbox).await, (0, 1, 1, 0));
    assert_eq!(saved(&outbox).await, Reading::NotRead(NotRead::NoPage));
}

#[tokio::test]
async fn an_analysis_that_stays_queued_saves_its_hour_the_next_time() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let automatic = analysis();
    install(&mut outbox, &automatic).await;
    complete(&mut outbox).await;
    journal_fault(
        &outbox,
        "CREATE TRIGGER fail_synthesis_ack BEFORE DELETE ON synthesis_jobs BEGIN SELECT RAISE(ABORT,'controlled'); END",
    )
    .await;
    let SynthesisTurn::Committed { queue_retired, lost, .. } = turn(&outbox, &automatic).await else { panic!() };
    assert_eq!((queue_retired, lost), (false, None), "nothing is lost yet");
    assert_eq!(saved(&outbox).await, Reading::NotRead(NotRead::NoPage));
    journal_fault(&outbox, "DROP TRIGGER fail_synthesis_ack").await;
    let SynthesisTurn::Committed { queue_retired, lost, .. } = turn(&outbox, &automatic).await else { panic!() };
    assert_eq!((queue_retired, lost), (true, None));
    assert_eq!(saved(&outbox).await, all_of_it());
}

#[tokio::test]
async fn an_analysis_gets_what_was_read_before_it() {
    let temp = tempfile::tempdir().unwrap();
    let (_, mut outbox) = box_at(&temp);
    let earlier = Arc::default();
    let automatic = analysis_with(Arc::clone(&earlier));
    install(&mut outbox, &automatic).await;
    for _ in 0..2 {
        complete(&mut outbox).await;
        assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Committed { lost: None, .. }));
    }
    let earlier = earlier.lock().unwrap();
    let [nothing, first] = &earlier[..] else { panic!("two analyses") };
    assert_eq!(nothing, &EarlierPages::default());
    assert_eq!(
        first.hours.iter().map(|page| (page.hour, page.entries[&database()].size())).collect::<Vec<_>>(),
        [(hour(), 300.0)]
    );
}
