use super::*;
use crate::collector::service::{ServiceReporter, SourceNotice, collect_fleet};
use culprit_collector::failing::{Failed, Stage};
use culprit_model::{ErrorCode, Result};
use culprit_protocol::{DiagnosisRefusal, HeldCaptures, recipes::ReadUse};

/// What a run without a service said beside its reads.
#[derive(Default)]
struct Told(std::sync::Mutex<Vec<String>>);
impl Told {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}
impl ServiceReporter for Told {
    fn diagnosis_refused(&self, connection: &str, refusal: &DiagnosisRefusal, samples: u64) -> Result<()> {
        self.0.lock().unwrap().push(format!("{connection} {} {samples}", refusal.reason()));
        Ok(())
    }
    fn captures_held(&self, connection: &str, held: HeldCaptures) -> Result<()> {
        let HeldCaptures { unconfirmed, quarantined } = held;
        self.0.lock().unwrap().push(format!("{connection} {quarantined} quarantined, {unconfirmed} unconfirmed"));
        Ok(())
    }
    fn collection(&self, _: &culprit_protocol::FleetCollectionEvent) -> Result<()> {
        unreachable!("the run reports its reads itself")
    }
    fn delivery(
        &self,
        _: Option<&culprit_protocol::DeliveryEntry>,
        _: Result<culprit_protocol::DeliveryEntry>,
    ) -> Result<()> {
        unreachable!("nothing delivers")
    }
    fn source_notice(&self, _: &SourceNotice) -> Result<()> {
        unreachable!("every connection can be used")
    }
}

/// "first" and "second" share a pool. The wrong connection of "first" says nothing about it.
#[tokio::test(start_paused = true)]
async fn a_connection_that_cannot_be_used_is_named_once_and_holds_no_other_read() {
    let root = tempfile::tempdir().unwrap();
    let inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    backend.wrong.lock().unwrap().push("first");
    let started = tokio::time::Instant::now();
    let (mut named, mut answers) = (vec![], vec![]);
    let notice = |notice: &SourceNotice| {
        let SourceNotice::Unusable { connection, cause } = notice else { panic!("no read was lost") };
        named.push((connection.clone(), cause.clone()));
        Ok(())
    };
    let report = |event: &culprit_protocol::FleetCollectionEvent| {
        answers.push((event.connection.clone(), event.error_code, started.elapsed()));
        Ok(())
    };
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    runner.run_reporting(&CancellationToken::new(), Some(3), |_| Ok(()), notice, report).await.unwrap();
    assert_eq!(named, [("first".into(), "first is wrong".into())]);
    let code = |name: &str| answers.iter().find(|(connection, ..)| connection == name).unwrap().1;
    assert_eq!((code("first"), code("second"), code("other")), (Some(ErrorCode::InvalidInput), None, None));
    // Two reads of one server are a minute apart. This one wasn't asked before.
    assert!(answers.iter().all(|(.., at)| at.is_zero()), "{answers:?}");
    let mut read = backend.reads.lock().unwrap().clone();
    read.sort();
    assert_eq!(read, ["other", "second"]);
}

#[tokio::test(start_paused = true)]
async fn an_invalid_list_of_reads_costs_only_the_connection_of_its_engine() {
    let root = tempfile::tempdir().unwrap();
    let mut inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    // Only a connection whose polls can raise questions needs the list.
    inventory.targets[0].schedules[0].collection = ScheduledCollection::Activity { policy: Default::default() };
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    let without_version = culprit_core::telemetry::RecipeDescriptor {
        id: "fixture".into(),
        version: 0,
        purpose: culprit_protocol::RecipePurpose::Investigation,
        selector: RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution),
        subjects: vec![culprit_protocol::recipes::RecipeSubject::Database],
        budget: culprit_protocol::CollectionBudget::default(),
        admission: RecipeAdmission::Unqualified,
        keeps_seconds: None,
        uses: None,
        late_by_seconds: 0,
    };
    *backend.recipes.lock().unwrap() = Some(("first", vec![without_version]));
    let mut named = vec![];
    let notice = |notice: &SourceNotice| {
        let SourceNotice::Unusable { connection, cause } = notice else { panic!("no read was lost") };
        named.push((connection.clone(), cause.clone()));
        Ok(())
    };
    let records = outbox.records().clone();
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    runner.run_reporting(&CancellationToken::new(), Some(6), |_| Ok(()), notice, |_| Ok(())).await.unwrap();
    assert_eq!(named, [("first".into(), culprit_model::t!("collector.source.invalid_reads"))]);
    // Two are left, so what fails for one of them alone is no broken stage.
    for (piece, connection) in [("1", "second"), ("2", "second"), ("3", "second"), ("4", "other")] {
        let now = culprit_collector::clock::now().timestamp_millis();
        assert_eq!(records.failing().broken(Stage::Questions, now), None, "before {piece}");
        let failed = Failed { connection: Some(connection), ..Failed::new(Stage::Questions, piece) };
        records.failed(failed, &Error::invalid("odd")).await.unwrap();
    }
    let now = culprit_collector::clock::now().timestamp_millis();
    assert!(records.failing().broken(Stage::Questions, now).is_some());
    let read = backend.reads.lock().unwrap().clone();
    assert!(["second", "other"].iter().all(|name| read.iter().any(|other| other == name)), "{read:?}");
}

/// What is wrong with a connection can end while the fleet runs, so after each of its reads it's asked again. Once its
/// settings are wrong at the start, and once its engine has an invalid list. Somebody corrects it after its first read.
#[tokio::test(start_paused = true)]
async fn a_connection_that_could_not_answer_at_the_start_is_used_from_its_next_read_on() {
    let frugal = ReadUse { workers: false, ..ReadUse::EVERYTHING };
    let right = culprit_core::telemetry::RecipeDescriptor {
        id: "fixture".into(),
        version: 1,
        purpose: culprit_protocol::RecipePurpose::Baseline,
        selector: RecipeSelector::Collection(TelemetryCollection::Activity),
        subjects: vec![culprit_protocol::recipes::RecipeSubject::Database],
        budget: culprit_protocol::CollectionBudget::default(),
        admission: RecipeAdmission::Unqualified,
        keeps_seconds: Some(7_200),
        uses: Some(frugal),
        late_by_seconds: 0,
    };
    for (is_refused, version) in [(true, 1), (false, 0)] {
        let root = tempfile::tempdir().unwrap();
        let mut inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
        inventory.targets[0].schedules[0].collection = ScheduledCollection::Activity { policy: Default::default() };
        let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
        let mut outbox = outbox(&root.path().join("outbox")).await;
        let records = outbox.records().clone();
        let backend = Backend::new();
        let answers = |version| {
            let list = vec![culprit_core::telemetry::RecipeDescriptor { version, ..right.clone() }];
            *backend.recipes.lock().unwrap() = Some(("first", list));
        };
        answers(version);
        backend.wrong.lock().unwrap().extend(is_refused.then_some("first"));
        let jobs = Scheduler::new(&inventory, "one").unwrap();
        let first = jobs.periodic_jobs().find(|job| job.connection == "first").unwrap().key.clone();
        let read = Some((culprit_collector::clock::now() - chrono::TimeDelta::hours(1)).to_rfc3339());
        journal.save(&first, &Checkpoint { last_until: read, ..Default::default() }).await.unwrap();

        let mut told = vec![];
        let notice = |notice: &SourceNotice| {
            told.push(notice.clone());
            Ok(())
        };
        let mut reads = 0;
        let report = |event: &culprit_protocol::FleetCollectionEvent| {
            if event.connection == "first" {
                reads += 1;
                backend.wrong.lock().unwrap().clear();
                answers(1);
            }
            Ok(())
        };
        let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
        assert_eq!(runner.scheduler.use_of_read(&first), ReadUse::EVERYTHING);
        runner.run_reporting(&CancellationToken::new(), Some(9), |_| Ok(()), notice, report).await.unwrap();

        assert!(reads >= 2, "{reads}");
        let connection = || "first".to_owned();
        let cause =
            if is_refused { "first is wrong".into() } else { culprit_model::t!("collector.source.invalid_reads") };
        let expected = [
            SourceNotice::Unusable { connection: connection(), cause },
            SourceNotice::Usable { connection: connection() },
        ];
        assert_eq!(told, expected);
        // From now on it counts like one that was right from the start.
        assert_eq!(runner.scheduler.use_of_read(&first), frugal);
        assert!(runner.scheduler.loses_at(&first).is_some());
        assert_eq!(runner.diagnostics.recipes_of("first"), Some(&[right.clone()][..]));
        for (piece, connection) in [("1", "second"), ("2", "second"), ("3", "other")] {
            let failed = Failed { connection: Some(connection), ..Failed::new(Stage::Questions, piece) };
            records.failed(failed, &Error::invalid("odd")).await.unwrap();
        }
        let now = culprit_collector::clock::now().timestamp_millis();
        assert_eq!(records.failing().broken(Stage::Questions, now), None, "two of three connections");
    }
}

/// Nobody reads the health state of such a run, so its output is the only place that can say it.
#[tokio::test(start_paused = true)]
async fn a_run_without_a_service_tells_what_the_analysis_lost() {
    let root = tempfile::tempdir().unwrap();
    let inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let (backend, told, delivery) = (Backend::new(), Told::default(), outbox.delivery());
    let lose = |question: &str| {
        let refusal = DiagnosisRefusal::Question { question: question.into(), rule: None };
        delivery.lose_answers("orders", [refusal]);
    };
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    let mut reads = 0;
    let report = |_: &culprit_protocol::FleetCollectionEvent| {
        reads += 1;
        if reads <= 2 {
            lose("first question");
        }
        Ok(())
    };
    collect_fleet(&mut runner, &delivery, &CancellationToken::new(), Some(2), &told, report).await.unwrap();
    assert_eq!(reads, 2);
    assert_eq!(told.take(), ["orders first question 1"], "told once, behind the read that lost it");
    lose("second question");
    let stopped = CancellationToken::new();
    stopped.cancel();
    collect_fleet(&mut runner, &delivery, &stopped, None, &told, |_| panic!("nothing is read")).await.unwrap();
    assert_eq!(told.take(), ["orders first question 2", "orders second question 1"]);
}

#[tokio::test(start_paused = true)]
async fn a_run_says_once_for_each_database_what_earlier_runs_left() {
    let root = tempfile::tempdir().unwrap();
    let inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    // The backend of these tests saves nothing itself.
    for connection in ["first", "second"] {
        crate::collector::outbox::tests::complete_for(&mut outbox, connection).await;
    }
    let (backend, told, delivery) = (Backend::new(), Told::default(), outbox.delivery());
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    collect_fleet(&mut runner, &delivery, &CancellationToken::new(), Some(3), &told, |_| Ok(())).await.unwrap();
    assert_eq!(told.take(), [""; 0], "every capture is complete");

    for left in [
        "UPDATE captures SET state='\"quarantined\"' WHERE connection='first'",
        "UPDATE captures SET source_work='\"unconfirmed\"' WHERE connection='second'",
    ] {
        let change = || {
            move |files: &mut crate::collector::outbox::Files| Ok(files.journal.test_conn().execute(left, []).unwrap())
        };
        assert_eq!(delivery.files.run(change).await.unwrap(), 1, "{left}");
    }
    let mut reads = 0;
    let report = |_: &culprit_protocol::FleetCollectionEvent| {
        reads += 1;
        Ok(())
    };
    collect_fleet(&mut runner, &delivery, &CancellationToken::new(), Some(1), &told, report).await.unwrap();
    assert_eq!(told.take(), ["first 1 quarantined, 0 unconfirmed", "second 0 quarantined, 1 unconfirmed"]);
    assert_eq!(reads, 1, "the run goes on");
}

#[tokio::test]
async fn a_run_without_any_usable_connection_says_what_is_wrong() {
    let root = tempfile::tempdir().unwrap();
    let inventory = servers(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    backend.wrong.lock().unwrap().extend(["first", "second", "other"]);
    let error = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).err().expect("nothing to read");
    assert_eq!((error.code, error.message.as_str()), (ErrorCode::InvalidInput, "first is wrong"));
}
