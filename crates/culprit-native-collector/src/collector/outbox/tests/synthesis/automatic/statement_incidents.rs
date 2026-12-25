//! The analysis of an hour names the statements that needed most of it, and their incidents follow.
use super::*;
use crate::collector::{
    diagnostics::{DiagnosticPolicies, Planted, analyze_pending, follow_hour},
    ledger::SavedPages,
    outbox::records::diagnostics as waiting,
};
use culprit_checks::{
    ledger::{Ledger, hours_to_follow, scope},
    query_family::recorded::TEXT_RULES,
};
use culprit_core::telemetry::{DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticEpisode, HeavyStatementEvidence};
use culprit_model::{
    Digest, SharedResourceIdentity, SharedResourceKind, UtcInstant,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::{AnalyzedHour, Covered, HourPage, UtcHour},
    workload::{
        RuntimePopulationMembership,
        family::StatementId,
        heavy::{HeavyStatement, HeavyWork, RecordedHour},
        share::WorkMeasure,
    },
};
use culprit_protocol::{NativeReadContext, SourcePartition, runtime_population::NativeRuntimePopulationCatalog};
use tokio_util::sync::CancellationToken;

/// Says that the only query of the capture needed more of the hour than ever before.
struct HeavyAnalysis {
    queue: QueueAnalysis,
    query: NativeQueryIdentity,
}

/// Unlike the shared fixture, this one names the instance that it was read from.
fn owned_source() -> CollectionDescription {
    let mut source = source();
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
        observed_from: "2020-01-01T07:01:00Z".into(),
        observed_until: "2020-01-01T07:01:01Z".into(),
        database_writable: Some(true),
    };
    let culprit_core::telemetry::SourceObservation::QueryHistory(history) = &mut source.observation else {
        panic!("a query history")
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

fn recorded(query: NativeQueryIdentity) -> RecordedHour {
    let source = source();
    let hour = UtcHour::containing(&UtcInstant::parse(&source.query_history().unwrap().interval.from).unwrap());
    let work = HeavyWork {
        measure: WorkMeasure::Elapsed,
        own_seconds: 900,
        whole_seconds: 1_000,
        highest_before_seconds: 20,
        hours_read: 24,
        last: None,
        is_unusual: true,
    };
    let heavy = HeavyStatement {
        statement: StatementId::HashOnly { hash: "0123456789ABCDEF".into(), schema: None },
        text_rules: TEXT_RULES,
        hour: hour.start().unwrap(),
        queries: vec![query],
        work: vec![work],
    };
    RecordedHour { history: CollectedQueryPopulation::Unpartitioned, hour: heavy.hour.clone(), heavy: vec![heavy] }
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
        let recorded = recorded(self.query.clone());
        let page = HourPage {
            scope: original.source().target.telemetry_id()?,
            source: original.source().source.clone(),
            hour: UtcHour::containing(&recorded.hour),
            epoch: "first".into(),
            text_rules: Some(TEXT_RULES),
            read_at: UtcInstant::parse(original.collected_until()).unwrap(),
            input: Digest::json(original.original()).unwrap(),
            covered: Covered::whole(),
            skipped: false,
            measured: Default::default(),
            entries: Default::default(),
            left_out: Default::default(),
            matching_calls: Default::default(),
            followed: Default::default(),
        };
        Ok(Synthesis { hours: vec![AnalyzedHour { page, recorded }], ..self.queue.synthesize(input)? })
    }
}

/// A queue with one hour that is read and analyzed, but not yet diagnosed.
async fn analyzed(temp: &tempfile::TempDir, query: NativeQueryIdentity) -> Outbox {
    let (_, mut outbox) = box_at(temp);
    let queue = QueueAnalysis { seen: Arc::default(), cancel: None };
    let analysis = Arc::new(HeavyAnalysis { queue, query });
    let automatic = AutomaticSynthesis::new(analysis, CompletedCaptureBudget::default()).unwrap();
    install(&mut outbox, &automatic).await;
    let mut lease = outbox.reserve("fixture", &request()).await.unwrap();
    seal_source_records(&mut lease, owned_source(), records).await;
    lease.finish().await.unwrap();
    let SynthesisTurn::Committed { hours_saved, .. } = turn(&outbox, &automatic).await else { panic!("analyzed") };
    assert!(hours_saved);
    outbox
}

async fn diagnose(outbox: &mut Outbox) {
    let policies =
        DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default()).unwrap();
    assert_eq!(analyze_pending(outbox, &policies, &CancellationToken::new(), 1, None).await.unwrap(), 1);
}

async fn incidents(outbox: &Outbox) -> Vec<DiagnosticEpisode> {
    let checkpoint = outbox.diagnostic_checkpoint(&source().target, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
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
    assert!(!follow_hour(&mut outbox).await.unwrap(), "the capture's own diagnosis comes first");
    diagnose(&mut outbox).await;
    assert_eq!(incidents(&outbox).await, []);
    assert!(follow_hour(&mut outbox).await.unwrap());
    let opened = incidents(&outbox).await;
    let [incident] = opened.as_slice() else { panic!("one incident") };
    assert_eq!(incident.signal.heavy_statement(), Some(&recorded(plan().query).heavy[0]));
    let saved = diagnoses(&outbox).await;
    assert!(!follow_hour(&mut outbox).await.unwrap(), "nothing else waits");

    // The process ended after the incident was saved, and before the hour was removed.
    let again = recorded(plan().query);
    let id = incident.first.capture.observation_id.clone();
    outbox
        .files
        .run(|| move |files| files.journal.with_accounted_tx(|tx| waiting::save_hour(tx, &id, &again)))
        .await
        .unwrap();
    assert!(follow_hour(&mut outbox).await.unwrap());
    assert_eq!((incidents(&outbox).await, diagnoses(&outbox).await), (opened, saved));
}

#[tokio::test]
async fn a_statement_that_the_capture_does_not_have_is_refused_and_does_not_stop_the_queue() {
    let temp = tempfile::tempdir().unwrap();
    let unknown = NativeQueryIdentity { query_id: "404".into(), ..plan().query };
    let mut outbox = analyzed(&temp, unknown).await;
    diagnose(&mut outbox).await;
    let saved = diagnoses(&outbox).await;
    assert!(follow_hour(&mut outbox).await.unwrap());
    assert_eq!((incidents(&outbox).await.len(), diagnoses(&outbox).await), (0, saved));
    assert!(!follow_hour(&mut outbox).await.unwrap());
}

/// From now on, the incident that the waiting hour opens breaks a rule.
async fn refuse_waiting(outbox: &mut Outbox) {
    let plan = || {
        |files: &mut crate::collector::outbox::Files| {
            let next = files.journal.with_conn(|conn| waiting::next_hour(conn, DIAGNOSTIC_CONTROLLER_VERSION))?;
            let hour = next.expect("an hour waits");
            let input = files.diagnostic_input(&hour.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
            let of = scope(&input.source.target.telemetry_id()?, &hour.recorded.history)?.expect("a known history");
            let window = hours_to_follow(UtcHour::containing(&hour.recorded.hour));
            let ledger = files.journal.with_conn(|conn| Ledger::open(&SavedPages(conn), &of, window))?;
            let rows = input.original_rows();
            let evidence = HeavyStatementEvidence::new(&input.source, &input.parent, &rows, &hour.recorded)?;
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
    assert!(follow_hour(&mut outbox).await.unwrap(), "the collector goes on");
    assert_eq!((incidents(&outbox).await.len(), diagnoses(&outbox).await), (0, saved));
    assert!(!follow_hour(&mut outbox).await.unwrap(), "it isn't tried again");
}
