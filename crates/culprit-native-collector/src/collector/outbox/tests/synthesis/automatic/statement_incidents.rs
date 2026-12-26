//! The analysis of an hour names the statements that needed most of it, and their incidents follow.
use super::*;
use crate::collector::{
    diagnostics::{DiagnosticPolicies, Planted, analyze_pending, follow_hour},
    ledger::SavedPages,
    outbox::records::diagnostics as waiting,
    synthesis::SynthesisCapture,
};
use culprit_checks::{
    ledger::{Ledger, hours_to_follow, scope},
    query_family::recorded::TEXT_RULES,
};
use culprit_core::telemetry::{DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticEpisode, HeavyStatementEvidence};
use culprit_model::{
    Digest, SharedResourceIdentity, SharedResourceKind, UtcInstant,
    cause::CauseSubject,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, UtcHour},
    workload::{
        RuntimePopulationMembership,
        family::{StatementId, WorkExtent},
        heavy::{HeavyMeasure, HeavyStatement, HeavyWork},
        share::WorkMeasure,
    },
};
use culprit_protocol::{
    AnalyzedHour, DiagnosticLifecycle, NativeReadContext, RecordedHour, SourcePartition,
    runtime_population::NativeRuntimePopulationCatalog,
};
use tokio_util::sync::CancellationToken;

/// Says that the only query of the capture needed more of these hours than ever before, and nothing of the others.
struct HeavyAnalysis {
    queue: QueueAnalysis,
    query: NativeQueryIdentity,
    heavy: &'static [i64],
}

/// The request of the shared fixture, for an hour that comes so many hours later.
fn request_of(later: i64) -> CollectionRequest {
    let (from, until) = request().bounds().unwrap();
    let at = |time: chrono::DateTime<chrono::Utc>| (time + chrono::TimeDelta::hours(later)).to_rfc3339();
    let selection = culprit_core::telemetry::CollectionSelection::QueryHistory { from: at(from), until: at(until) };
    CollectionRequest { selection, ..request() }
}

/// Unlike the shared fixture, this one names the instance that it was read from.
pub(super) fn owned_source(later: i64) -> CollectionDescription {
    let mut source = source();
    let (from, until) = request_of(later).bounds().unwrap();
    let owner = NativeReadContext {
        target: source.target.clone(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("machine"),
                native: NativeIdentity::new("instance"),
            }),
            epoch: Some("process-and-database".into()),
        },
        observed_from: (until + chrono::TimeDelta::seconds(60)).to_rfc3339(),
        observed_until: (until + chrono::TimeDelta::seconds(61)).to_rfc3339(),
        database_writable: Some(true),
    };
    let culprit_core::telemetry::SourceObservation::QueryHistory(history) = &mut source.observation else {
        panic!("a query history")
    };
    history.interval = culprit_model::TelemetryInterval {
        native_id: (8 + later).to_string(),
        from: from.to_rfc3339(),
        until: until.to_rfc3339(),
    };
    history.acquisition_owner = Some(Box::new(owner));
    history.population_catalog = Some(NativeRuntimePopulationCatalog {
        source: "replicas".into(),
        membership: RuntimePopulationMembership::NativeCatalog,
        partitioned: false,
        requires_selection: false,
        populations: vec![],
    });
    history.population_binding = culprit_protocol::QueryHistoryPopulationBinding::Unpartitioned;
    source
}

/// The records of the shared fixture. Only in its own hour are the times of its runs right.
fn records_of(later: i64) -> impl Fn(TelemetryStream) -> Vec<TelemetryRecord> {
    move |stream| {
        let mut records = records(stream);
        for record in &mut records {
            if let TelemetryRecord::QueryRuntime(runtime) = record
                && later > 0
            {
                (runtime.first_execution_at, runtime.last_execution_at) = (None, None);
            }
        }
        records
    }
}

fn hour_of(source: &CollectionDescription) -> UtcHour {
    UtcHour::containing(&UtcInstant::parse(&source.query_history().unwrap().interval.from).unwrap())
}

pub(super) fn recorded(query: NativeQueryIdentity) -> RecordedHour {
    recorded_in(hour_of(&source()), query)
}

fn recorded_in(hour: UtcHour, query: NativeQueryIdentity) -> RecordedHour {
    let work = HeavyWork {
        measure: HeavyMeasure::Elapsed,
        own: 900,
        whole: 1_000,
        extent: WorkExtent::Exact,
        highest_before: 20,
        hours_read: 24,
        last: None,
        is_unusual: true,
    };
    let heavy = HeavyStatement {
        statement: StatementId::HashOnly { hash: "0123456789ABCDEF".into(), schema: None },
        text_rules: TEXT_RULES,
        hour: hour.start().unwrap(),
        so_far: None,
        queries: vec![query],
        work: vec![work],
    };
    let (history, until) = (CollectedQueryPopulation::Unpartitioned, hour.end().unwrap());
    RecordedHour { heavy: vec![heavy.clone()], ..RecordedHour::new(history, heavy.hour, until) }
}

impl Synthesizer for HeavyAnalysis {
    fn analyzer(&self) -> ComponentVersion {
        self.queue.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.queue.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        let original = input.primary();
        if original.source().query_history().is_none() {
            return self.queue.synthesize(input);
        }
        let hour = hour_of(original.source());
        let mut recorded = recorded_in(hour, self.query.clone());
        if !self.heavy.contains(&(hour.0 - hour_of(&source()).0)) {
            recorded.heavy.clear();
        }
        Ok(Synthesis { hours: vec![analyzed_as(original, recorded)?], ..self.queue.synthesize(input)? })
    }
}

/// The analysis of a capture says this about its hour, and that its database worked as long as in every other one.
pub(super) fn analyzed_as(original: &SynthesisCapture, recorded: RecordedHour) -> Result<AnalyzedHour> {
    let elapsed = LedgerMeasure::Work(WorkMeasure::Elapsed);
    let whole = LedgerKey { subject: CauseSubject::Database, by: None, measure: elapsed };
    let page = HourPage {
        scope: scope(&original.source().target.telemetry_id()?, &recorded.history)?.expect("a known history"),
        source: original.source().source.clone(),
        hour: UtcHour::containing(&recorded.hour),
        epoch: "first".into(),
        text_rules: Some(TEXT_RULES),
        read_at: UtcInstant::parse(original.collected_until()).unwrap(),
        input: Digest::json(original.original()).unwrap(),
        covered: Covered::whole(),
        skipped: false,
        measured: [elapsed].into(),
        entries: [(whole, LedgerValue::Sum { amount: 1_000_000.0, extent: WorkExtent::Exact })].into(),
        left_out: Default::default(),
        partly_listed: Default::default(),
        large_so_far: Default::default(),
        matching_calls: Default::default(),
        plans: Default::default(),
        followed: Default::default(),
        events: Default::default(),
    };
    Ok(AnalyzedHour { page, next: None, recorded: Some(recorded) })
}

/// A queue with one hour that is read and analyzed, but not yet diagnosed.
async fn analyzed(temp: &tempfile::TempDir, query: NativeQueryIdentity) -> Outbox {
    let (_, mut outbox) = box_at(temp);
    let automatic = analysis(query, &[0]);
    install(&mut outbox, &automatic).await;
    read_hour(&mut outbox, &automatic, 0).await;
    outbox
}

fn analysis(query: NativeQueryIdentity, heavy: &'static [i64]) -> AutomaticSynthesis {
    let queue = QueueAnalysis { seen: Arc::default(), cancel: None };
    let analysis = Arc::new(HeavyAnalysis { queue, query, heavy });
    AutomaticSynthesis::new(analysis, CompletedCaptureBudget::default()).unwrap()
}

/// Read and analyze the hour that comes so many hours after the first one.
async fn read_hour(outbox: &mut Outbox, automatic: &AutomaticSynthesis, later: i64) {
    let request = request_of(later);
    let mut lease = outbox.reserve("fixture", &request).await.unwrap();
    seal_requested_records(&mut lease, request, owned_source(later), records_of(later)).await;
    lease.finish().await.unwrap();
    // The capture of an earlier incident waits too, and it has its turn before the hour.
    let mut analyzed = 0;
    loop {
        match turn(outbox, automatic).await {
            SynthesisTurn::Committed { lost: None, .. } => analyzed += 1,
            SynthesisTurn::Idle => break,
            turn => panic!("expected an analysis: {turn:?}"),
        }
    }
    assert!(analyzed > 0);
}

fn policies() -> DiagnosticPolicies {
    DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default()).unwrap()
}

pub(super) async fn follow(outbox: &mut Outbox) -> culprit_model::Result<bool> {
    follow_hour(outbox, &std::sync::Arc::new(policies())).await
}

pub(super) async fn diagnose(outbox: &mut Outbox) {
    let policies = policies();
    assert_eq!(analyze_pending(outbox, &policies, &CancellationToken::new(), 1, None).await.unwrap(), 1);
}

async fn incidents(outbox: &Outbox) -> Vec<DiagnosticEpisode> {
    incidents_of(outbox, &source().target).await
}

pub(super) async fn incidents_of(outbox: &Outbox, target: &CollectionTarget) -> Vec<DiagnosticEpisode> {
    let checkpoint = outbox.diagnostic_checkpoint(target, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
    checkpoint.map(|checkpoint| checkpoint.episodes).unwrap_or_default()
}

/// The captures with a diagnosis that are in the queue.
async fn diagnoses(outbox: &Outbox) -> u32 {
    let count = "SELECT count(*) FROM diagnostic_steps";
    outbox
        .files
        .run(|| move |files| Ok(files.journal.test_conn().query_row(count, [], |row| row.get(0)).unwrap()))
        .await
        .unwrap()
}

#[tokio::test]
async fn an_analyzed_hour_opens_the_incident_of_its_statement_once() {
    let temp = tempfile::tempdir().unwrap();
    let mut outbox = analyzed(&temp, plan().query).await;
    assert!(!follow(&mut outbox).await.unwrap(), "the capture's own diagnosis comes first");
    diagnose(&mut outbox).await;
    assert_eq!(incidents(&outbox).await, []);
    let database = source().target.telemetry_id().unwrap();
    outbox.returning().owes_diagnosis(&database);
    assert!(!follow(&mut outbox).await.unwrap(), "only the archive knows its earlier incidents");
    outbox.returning().settled_diagnosis(&database);
    assert!(follow(&mut outbox).await.unwrap());
    let opened = incidents(&outbox).await;
    let [incident] = opened.as_slice() else { panic!("one incident") };
    assert_eq!(incident.signal.heavy_statement(), Some(&recorded(plan().query).heavy[0]));
    let saved = diagnoses(&outbox).await;
    assert!(!follow(&mut outbox).await.unwrap(), "nothing else waits");

    // The process ended after the incident was saved, and before the hour was removed.
    let again = recorded(plan().query);
    let id = incident.first.capture.observation_id.clone();
    outbox
        .files
        .run(|| move |files| files.journal.with_accounted_tx(|tx| waiting::save_hour(tx, &id, &again)))
        .await
        .unwrap();
    assert!(follow(&mut outbox).await.unwrap());
    assert_eq!((incidents(&outbox).await, diagnoses(&outbox).await), (opened, saved));
}

/// The counters of an hour are captured first. The texts that are missing then are only in the next capture of it.
#[tokio::test]
async fn an_hour_that_is_captured_again_brings_its_incident_to_the_new_capture() {
    let temp = tempfile::tempdir().unwrap();
    let automatic = analysis(plan().query, &[0]);
    let (_, mut outbox) = box_at(&temp);
    install(&mut outbox, &automatic).await;
    let mut seen = Vec::new();
    for _ in 0..2 {
        read_hour(&mut outbox, &automatic, 0).await;
        diagnose(&mut outbox).await;
        assert!(follow(&mut outbox).await.unwrap());
        seen.extend(incidents(&outbox).await);
    }
    let [opened, now] = seen.as_slice() else { panic!("one incident after each capture") };
    assert_eq!((&now.id, &now.first, &now.last_seen_at), (&opened.id, &opened.first, &opened.last_seen_at));
    assert_eq!((&opened.latest, opened.lifecycle), (&opened.first, now.lifecycle));
    assert_ne!(now.latest.capture, opened.latest.capture, "its SQL is looked up where it was read last");
}

#[tokio::test]
async fn an_incident_that_is_over_comes_back_after_a_restart_in_the_pause() {
    let temp = tempfile::tempdir().unwrap();
    let automatic = analysis(plan().query, &[0, 6]);
    let (path, mut outbox) = box_at(&temp);
    install(&mut outbox, &automatic).await;
    for later in 0..=3 {
        read_hour(&mut outbox, &automatic, later).await;
        diagnose(&mut outbox).await;
        assert!(follow(&mut outbox).await.unwrap());
    }
    let ended = incidents(&outbox).await;
    let [before] = ended.as_slice() else { panic!("one incident") };
    assert_eq!(before.lifecycle, DiagnosticLifecycle::Resolved);
    drop(outbox);

    let mut outbox = Outbox::open(crate::collector::capture::test_capture_admission(), &path).unwrap();
    install(&mut outbox, &automatic).await;
    assert_eq!(incidents(&outbox).await, ended);
    read_hour(&mut outbox, &automatic, 6).await;
    diagnose(&mut outbox).await;
    assert!(follow(&mut outbox).await.unwrap());
    let back = incidents(&outbox).await;
    let [after] = back.as_slice() else { panic!("one incident") };
    assert_eq!((&after.id, &after.first_seen_at, &after.first), (&before.id, &before.first_seen_at, &before.first));
    assert_eq!(after.lifecycle, DiagnosticLifecycle::Active);
    assert_eq!(after.came_back_at().map(UtcHour::containing), Some(hour_of(&owned_source(6))));
    let saved = diagnoses(&outbox).await;
    assert!(!follow(&mut outbox).await.unwrap());
    assert_eq!((incidents(&outbox).await, diagnoses(&outbox).await), (back, saved), "it came back once");
}

#[tokio::test]
async fn a_statement_that_the_capture_does_not_have_is_refused_and_does_not_stop_the_queue() {
    let temp = tempfile::tempdir().unwrap();
    let unknown = NativeQueryIdentity { query_id: "404".into(), ..plan().query };
    let mut outbox = analyzed(&temp, unknown).await;
    diagnose(&mut outbox).await;
    let saved = diagnoses(&outbox).await;
    assert!(follow(&mut outbox).await.unwrap());
    assert_eq!((incidents(&outbox).await.len(), diagnoses(&outbox).await), (0, saved));
    assert!(!follow(&mut outbox).await.unwrap());
}

/// From now on, the incident that the waiting hour opens breaks a rule.
async fn refuse_waiting(outbox: &mut Outbox) {
    let plan = || {
        |files: &mut crate::collector::outbox::Files| {
            let next = files.journal.with_conn(|conn| waiting::next_hour(conn, DIAGNOSTIC_CONTROLLER_VERSION, &[]))?;
            let hour = next.expect("an hour waits");
            let recorded = hour.recorded()?;
            let input = files.diagnostic_input(&hour.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
            let of = scope(&input.source.target.telemetry_id()?, &recorded.history)?.expect("a known history");
            let window = hours_to_follow(UtcHour::containing(&recorded.hour));
            let ledger = files.journal.with_conn(|conn| Ledger::open(&SavedPages(conn), &of, window))?;
            let rows = input.original_rows();
            let evidence = HeavyStatementEvidence::new(&input.source, &input.parent, &rows, &recorded)?;
            let opened = evidence.observe(input.checkpoint.as_ref(), &ledger, "2020-01-01T10:00:00Z")?;
            let opened = opened.expect("the hour opens an incident").revisions;
            let ids: Vec<_> = opened.into_iter().map(|revision| revision.episode.id.clone()).collect();
            files.planted =
                Some(Box::new(move |change| ids.contains(&change.episode.id).then_some(Planted::BrokenRule)));
            Ok(())
        }
    };
    outbox.files.run(plan).await.unwrap();
}

#[tokio::test]
async fn an_incident_that_the_history_refuses_costs_only_its_hour() {
    let temp = tempfile::tempdir().unwrap();
    let mut outbox = analyzed(&temp, plan().query).await;
    diagnose(&mut outbox).await;
    refuse_waiting(&mut outbox).await;
    let saved = diagnoses(&outbox).await;
    assert!(follow(&mut outbox).await.unwrap(), "the collector goes on");
    assert_eq!((incidents(&outbox).await.len(), diagnoses(&outbox).await), (0, saved));
    assert!(!follow(&mut outbox).await.unwrap(), "it isn't tried again");
}
