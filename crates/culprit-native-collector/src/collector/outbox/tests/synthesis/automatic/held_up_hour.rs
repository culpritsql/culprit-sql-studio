//! An hour in which a statement waited for a lock, and only a poll saw who had it. The analysis of the hour doesn't read that
//! poll, so it names whose rows it uses, and the collector checks that it had kept them.
use super::{
    answers::{SeenIncidents, analyze_all, real_rules},
    later_history::{TEXT, named_update},
    statement_incidents::{diagnose, follow, owned_source, recorded},
    *,
};
use crate::collector::outbox::{records::diagnostics as waiting, tests::eviction};
use culprit_core::telemetry::ActivityWait;
use culprit_model::{
    Counter, identity::NativeActivityIdentity, plan::PayloadUnavailable, runtime_measurement::WaitMeasurement,
    waits::WaitClass,
};
use culprit_mssql::query_store::definitions::STATEMENT_HANDLE;
use culprit_protocol::{
    activity::ActivityWaitOwner,
    wait_semantics::{NativeWaitMeaning, QueryWaitSemantics, WaitCaptureCoverage, WaitCaptureState, WaitDisposition},
};

type Told = Arc<Mutex<Vec<DerivedDiagnosis>>>;

/// The rules of the product, and what `change` makes of their result.
struct Changed<Rules> {
    rules: Rules,
    change: fn(&mut DerivedDiagnosis),
    told: Told,
}

impl<Rules: Synthesizer> Synthesizer for Changed<Rules> {
    fn analyzer(&self) -> ComponentVersion {
        self.rules.analyzer()
    }

    fn rules_version(&self) -> &str {
        self.rules.rules_version()
    }

    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        let mut output = self.rules.synthesize(input)?;
        (self.change)(&mut output.diagnosis);
        self.told.lock().unwrap().push(output.diagnosis.clone());
        Ok(output)
    }
}

fn analysis(told: &Told, change: fn(&mut DerivedDiagnosis)) -> AutomaticSynthesis {
    let analysis = Changed { rules: real_rules(&SeenIncidents::default()), change, told: told.clone() };
    AutomaticSynthesis::new(Arc::new(analysis), CompletedCaptureBudget::default()).unwrap()
}

/// The update waits for the lock of session 62 for so short a time that no incident opens.
fn waiting_and_holding() -> [ActivityObservation; 2] {
    let without_text = || DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let mut holder = restored_diagnostics::observation();
    holder.key.session = NativeActivityIdentity { id: "62".into(), generation: "2020-01-01T06:29:00.0000000".into() };
    holder.elapsed_ms = Some(Counter::new(200));
    let mut waiter = ActivityObservation { statement: without_text(), ..named_update() };
    waiter.elapsed_ms = Some(Counter::new(60));
    waiter.waiting_on_lock = Some(true);
    waiter.wait = Some(lock_of(&holder, Counter::new(40)));
    [waiter, holder]
}

pub(super) fn lock_of(holder: &ActivityObservation, waited_ms: Counter) -> ActivityWait {
    let session = &holder.key.session;
    ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("LCK_M_X".into()),
        elapsed_ms: Some(waited_ms),
        owners: vec![ActivityWaitOwner::Session {
            id: session.id.clone(),
            generation: Some(session.generation.clone()),
        }],
        resources: None,
    }
}

/// The update ran for 100 seconds in this hour, and for so long it waited for locks.
pub(super) async fn read_hour(outbox: &mut Outbox, waited_ms: u64) -> CollectionManifest {
    let mut source = owned_source(0);
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!("a query history") };
    let lock = NativeWaitMeaning { native_name: "Lock".into(), disposition: WaitDisposition::Analyze(WaitClass::Lock) };
    history.waits = Some(QueryWaitSemantics {
        capture: WaitCaptureState::Enabled,
        coverage: WaitCaptureCoverage::Qualified,
        categories: [("3".into(), lock)].into(),
    });
    let ran = || {
        let Some(TelemetryRecord::QueryRuntime(mut ran)) = records(TelemetryStream::QueryRuntime).pop() else {
            panic!("the runs of the hour")
        };
        ran.executions = Counter::new(100);
        ran.metrics = vec![
            RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds, 1_000.0),
            RuntimeMetric::average(RuntimeMetricKey::CpuTime, RuntimeMetricUnit::Milliseconds, 10.0),
        ];
        ran
    };
    let page = |stream| match stream {
        TelemetryStream::QueryRuntime => vec![TelemetryRecord::QueryRuntime(ran())],
        TelemetryStream::QueryWaits => {
            let mut key = ran().key;
            key.native = key.native.qualified("wait_category", "3");
            vec![TelemetryRecord::QueryWaits(WaitMeasurement {
                key,
                category: "3".into(),
                unit: RuntimeMetricUnit::Milliseconds,
                total: Some(MeasurementValue::count(waited_ms)),
                average: None,
                minimum: None,
                maximum: None,
                last: None,
                standard_deviation: None,
                category_description: Some("Lock".into()),
                outcome_description: None,
            })]
        }
        stream => {
            let mut rows = records(stream);
            for row in &mut rows {
                if let TelemetryRecord::QueryDefinition(query) = row {
                    query.origin = StatementOrigin::Application;
                    query.context.insert(STATEMENT_HANDLE.into(), TEXT.into());
                }
            }
            rows
        }
    };
    let mut lease = outbox.reserve("fixture", &request()).await.unwrap();
    let manifest = seal_requested_records(&mut lease, request(), source, page).await;
    lease.finish().await.unwrap();
    manifest
}

/// The poll of this hour, and then the hour itself. Nothing has analyzed them yet.
async fn collect(outbox: &mut Outbox) -> [CollectionManifest; 2] {
    let at = "2020-01-01T06:30:00Z";
    let poll = eviction::activity_in_partition(outbox, at, waiting_and_holding(), SourcePartition::Target).await;
    diagnose(outbox).await;
    [poll, read_hour(outbox, 90_000).await]
}

/// The findings and incidents that cite a row of this capture.
fn citing(told: &Told, poll: &DiagnosticCaptureRef) -> Vec<DerivedCase> {
    let told = told.lock().unwrap();
    let findings = told.iter().flat_map(|diagnosis| &diagnosis.findings).map(|finding| &finding.case);
    let incidents = told.iter().flat_map(|diagnosis| &diagnosis.incidents).map(|incident| &incident.case);
    let cites = |case: &&DerivedCase| case.participants.evidence().any(|row| row.belongs_to(poll));
    findings.chain(incidents).filter(cites).cloned().collect()
}

#[tokio::test]
async fn an_hour_and_its_incident_name_the_holder_that_only_a_poll_saw() {
    let temp = tempfile::tempdir().unwrap();
    let (root, mut outbox) = box_at(&temp);
    let told = Told::default();
    let analysis = analysis(&told, |_| {});
    install(&mut outbox, &analysis).await;
    let [poll, hour] = collect(&mut outbox).await;
    let poll = original(&root, &poll);
    // Every analysis has to be saved, and none of them may fail.
    analyze_all(&outbox, &analysis).await;
    let found = citing(&told, &poll);
    assert!(!found.is_empty(), "{:#?}", told.lock().unwrap());
    for case in &found {
        assert!(case.participants.edges.iter().any(|edge| edge.blocker_id().is_some()), "{case:#?}");
        assert_eq!(case.kept_captures, std::slice::from_ref(&poll));
    }

    let id = hour.capture.observation_id.clone();
    diagnose(&mut outbox).await;
    let opens = recorded(plan().query);
    outbox
        .files
        .run(|| move |files| files.journal.with_accounted_tx(|tx| waiting::save_hour(tx, &id, &opens)))
        .await
        .unwrap();
    assert!(follow(&mut outbox).await.unwrap());
    told.lock().unwrap().clear();
    analyze_all(&outbox, &analysis).await;
    let [incident] = citing(&told, &poll).try_into().unwrap_or_else(|_| panic!("{:#?}", told.lock().unwrap()));
    assert_eq!(incident.kept_captures, [poll]);
}

/// Nobody kept a row with this content.
fn invent_a_row(diagnosis: &mut DerivedDiagnosis) {
    for finding in &mut diagnosis.findings {
        let Some(kept) = finding.case.kept_captures.first().cloned() else { continue };
        let row = finding.case.participants.evidence().find(|row| row.belongs_to(&kept)).unwrap().record_id.clone();
        let changed =
            serde_json::to_string(&finding.case).unwrap().replace(row.as_str(), &digest(b"a row that nobody kept"));
        finding.case = serde_json::from_str(&changed).unwrap();
    }
}

fn say_nothing_of_the_poll(diagnosis: &mut DerivedDiagnosis) {
    diagnosis.findings.iter_mut().for_each(|finding| finding.case.kept_captures.clear());
}

#[tokio::test]
async fn an_hour_that_cites_a_row_that_nobody_kept_is_refused_with_the_name_of_that_rule() {
    type Change = fn(&mut DerivedDiagnosis);
    for (change, is_named) in [(invent_a_row as Change, true), (say_nothing_of_the_poll, false)] {
        let temp = tempfile::tempdir().unwrap();
        let (root, mut outbox) = box_at(&temp);
        let told = Told::default();
        let analysis = analysis(&told, change);
        install(&mut outbox, &analysis).await;
        let [_, hour] = collect(&mut outbox).await;
        let hour = original(&root, &hour);
        let mut refused = Vec::new();
        loop {
            match turn(&outbox, &analysis).await {
                SynthesisTurn::Committed { .. } => {}
                SynthesisTurn::Failed { primary, rule, .. } => refused.push((primary, rule)),
                SynthesisTurn::Idle => break,
                other => panic!("{other:?}"),
            }
        }
        let [(primary, rule)] = refused.as_slice() else { panic!("{refused:?}") };
        assert_eq!(*primary, hour);
        assert_eq!(rule == "synthesis.evidence.never_kept", is_named, "{rule}");
    }
}
