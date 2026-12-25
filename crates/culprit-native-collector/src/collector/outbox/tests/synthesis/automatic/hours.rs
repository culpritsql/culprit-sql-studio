//! An analyzed hour leaves its numbers behind for later comparisons.
use super::*;
use crate::collector::ledger::SavedPages;
use culprit_checks::ledger::{HoursBefore, Ledger};
use culprit_model::{
    Digest, UtcInstant,
    cause::CauseSubject,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, NotRead, Reading, UtcHour},
    workload::{family::WorkExtent, share::WorkMeasure},
};
use std::collections::BTreeMap;

/// Finds 300 ms of work in the same hour of every original.
struct HourAnalysis(QueueAnalysis);

const ELAPSED: LedgerMeasure = LedgerMeasure::Work(WorkMeasure::Elapsed);

fn database() -> LedgerKey {
    LedgerKey { subject: CauseSubject::Database, by: None, measure: ELAPSED }
}

fn hour() -> UtcHour {
    UtcHour::containing(&UtcInstant::parse("2020-01-01T06:00:00Z").unwrap())
}

impl Synthesizer for HourAnalysis {
    fn analyzer(&self) -> ComponentVersion {
        self.0.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.0.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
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
        };
        Ok(Synthesis { hours: vec![page], ..self.0.synthesize(input)? })
    }
}

fn analysis() -> AutomaticSynthesis {
    let analysis = HourAnalysis(QueueAnalysis { seen: Arc::default(), cancel: None });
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
    let SynthesisTurn::Committed { hours_saved, .. } = turn(&outbox, &automatic).await else { panic!() };
    assert!(hours_saved);
    assert_eq!(saved(&outbox).await, all_of_it());

    complete(&mut outbox).await;
    assert!(matches!(turn(&outbox, &automatic).await, SynthesisTurn::Committed { hours_saved: true, .. }));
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
    let SynthesisTurn::Committed { queue_retired, hours_saved, .. } = turn(&outbox, &automatic).await else { panic!() };
    assert_eq!((queue_retired, hours_saved), (true, false));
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
    let SynthesisTurn::Committed { queue_retired, hours_saved, .. } = turn(&outbox, &automatic).await else { panic!() };
    assert_eq!((queue_retired, hours_saved), (false, true), "nothing is lost yet");
    assert_eq!(saved(&outbox).await, Reading::NotRead(NotRead::NoPage));
    journal_fault(&outbox, "DROP TRIGGER fail_synthesis_ack").await;
    let SynthesisTurn::Committed { queue_retired, hours_saved, .. } = turn(&outbox, &automatic).await else { panic!() };
    assert_eq!((queue_retired, hours_saved), (true, true));
    assert_eq!(saved(&outbox).await, all_of_it());
}
