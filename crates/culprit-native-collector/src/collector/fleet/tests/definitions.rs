use super::*;
use culprit_model::{DatabaseIdentity, plan::DefinitionPayload};
use culprit_protocol::query_definitions::hydration::{
    BodyKind, BodyRead, BodyVersion, DefinitionBody, MissingBody, ObservedBody,
};
use culprit_protocol::{ChangedDatabase, CollectionBudget, query_definitions::seen::SeenStatement};

fn pending(id: u32) -> MissingBody {
    MissingBody {
        version: BodyVersion {
            kind: BodyKind::Plan,
            native_id: id.to_string(),
            identity: digest(&id.to_be_bytes()),
            digest: digest(&id.to_le_bytes()),
            source_bytes: 4096,
        },
        priority: false,
    }
}

fn result(id: u32) -> BodyRead {
    BodyRead {
        requested: pending(id).version,
        observed: Some(ObservedBody {
            version: pending(id).version,
            body: DefinitionBody::Plan(DefinitionPayload::from_redacted_text(format!("<ShowPlanXML Id='{id}'/>"))),
        }),
    }
}

#[tokio::test]
async fn definition_queue_is_atomic_across_restarts_rejected_settlement_and_route_changes() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 });
    let job = job(&inventory);
    let key = &job.key;
    let route = digest(b"original route");
    let journal = FleetJournal::open(root.path(), &inventory, "one").await.unwrap();
    let checkpoint = Checkpoint::default();
    journal.queue_definitions(key, &checkpoint, vec![pending(1), pending(2)]).await.unwrap();
    drop(journal);

    let journal = FleetJournal::open(root.path(), &inventory, "one").await.unwrap();
    let index = journal.definition_index(key, &route).unwrap();
    let batch = journal.pending_definitions(key, 0, &job.schedule.budget).await.unwrap();
    assert_eq!(batch, [pending(1).version, pending(2).version]);
    let next = Checkpoint { last_until: Some("2026-12-01T10:00:00Z".into()), ..Default::default() };
    assert!(journal.settle_definitions(key, &route, 0, &next, vec![result(1), result(3)]).await.is_err());
    assert_eq!(journal.load(key).await.unwrap().last_until, None);
    assert_eq!(index.lookup(&batch).await.unwrap(), [None, None]);
    journal.settle_definitions(key, &route, 0, &next, vec![result(1)]).await.unwrap();
    assert!(journal.settle_definitions(key, &route, 0, &checkpoint, vec![result(1)]).await.is_err());
    drop(index);
    drop(journal);

    let journal = FleetJournal::open(root.path(), &inventory, "one").await.unwrap();
    assert_eq!(journal.load(key).await.unwrap().last_until, next.last_until);
    assert_eq!(journal.pending_definitions(key, 1, &job.schedule.budget).await.unwrap(), [pending(2).version]);
    let original = journal.definition_index(key, &route).unwrap();
    assert_eq!(original.lookup(&batch).await.unwrap(), [result(1).observed.map(|o| o.body), None]);
    let rotated = journal.definition_index(key, &digest(b"replacement route")).unwrap();
    assert_eq!(rotated.lookup(&batch).await.unwrap(), [None, None]);
    let other = journal.definition_index("other-job", &route).unwrap();
    assert_eq!(other.lookup(&batch).await.unwrap(), [None, None]);
    let drifted = BodyRead { requested: pending(2).version, observed: None };
    journal.settle_definitions(key, &route, 1, &checkpoint, vec![drifted]).await.unwrap();
    assert_eq!(original.lookup(&batch).await.unwrap(), [result(1).observed.map(|o| o.body), None]);
    assert!(journal.pending_definitions(key, 2, &job.schedule.budget).await.is_err());
}

/// The new database gets nothing from the old one. What was lost of the old one stays on record.
#[tokio::test]
async fn an_accepted_database_starts_without_the_progress_and_the_texts_of_the_old_one() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 });
    let (key, other) = (job(&inventory).key, digest(b"another target"));
    let budget = CollectionBudget::default();
    let journal = FleetJournal::open(root.path(), &inventory, "one").await.unwrap();
    let progress = Checkpoint { last_until: Some("2026-11-02T00:00:00Z".into()), ..Default::default() };
    let routes = [digest(b"route"), digest(b"another route")];
    for job in [&key, &other] {
        for route in &routes {
            journal.queue_definitions(job, &progress, vec![pending(1), pending(2)]).await.unwrap();
            journal.settle_definitions(job, route, 0, &progress, vec![result(1)]).await.unwrap();
        }
    }
    journal.save_progress(&key, &progress, Some(backfill_gap())).await.unwrap();
    let database = |incarnation: &str| DatabaseIdentity {
        incarnation: Some(incarnation.into()),
        ..Backend::new().database.into_inner().unwrap()
    };
    let change = ChangedDatabase {
        target: "fixture".into(),
        connection: "saved".into(),
        expected: database("old"),
        found: database("new"),
    };
    assert!(accept_database(root.path(), "saved").is_err(), "nothing waits yet");
    journal.record_change(&change).await.unwrap();
    assert!(journal.accepted_changes().await.unwrap().is_empty());
    let refused = accept_database(root.path(), "fixture").unwrap_err();
    assert!(refused.message.contains("fixture") && refused.message.contains(&root.path().display().to_string()));
    // Another process does this while the collector has the journal open.
    assert_eq!(accept_database(root.path(), "saved").unwrap(), change);
    assert_eq!(journal.accepted_changes().await.unwrap(), ["fixture"]);

    journal.start_over("fixture", vec![key.clone()]).await.unwrap();
    assert!(journal.accepted_changes().await.unwrap().is_empty());
    assert!(accept_database(root.path(), "saved").is_err());
    assert_eq!(journal.load(&key).await.unwrap().last_until, None);
    assert_eq!(journal.load(&other).await.unwrap().last_until, progress.last_until);
    assert!(journal.pending_definitions(&key, 0, &budget).await.is_err(), "nothing is left to read");
    for route in &routes {
        let known = [pending(1).version];
        assert_eq!(journal.definition_index(&key, route).unwrap().lookup(&known).await.unwrap(), [None]);
        let kept = journal.definition_index(&other, route).unwrap().lookup(&known).await.unwrap();
        assert_eq!(kept, [result(1).observed.map(|observed| observed.body)]);
    }
    assert_eq!(journal.gaps(None, 10).await.unwrap().gaps, [backfill_gap()]);
}

#[tokio::test]
async fn what_the_sessions_of_one_read_showed_is_known_to_every_later_read() {
    let root = tempfile::tempdir().unwrap();
    let inventory = inventory(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
    let journal = FleetJournal::open(&root.path().join("fleet"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    let statement = SeenStatement {
        query_id: "5".into(),
        user_id: "10".into(),
        seen_at: culprit_model::UtcInstant::parse("2026-11-10T12:00:00Z").unwrap(),
        origin: culprit_model::workload::StatementOrigin::Application,
        monitoring_template_id: None,
        source_text_bytes: None,
        sql: DefinitionPayload::from_redacted_text("SELECT 1".into()),
    };
    *backend.shows.lock().unwrap() = Some(statement.clone());
    let mut runner = FleetRunner::new(&backend, &inventory, "one", &journal, &mut outbox).unwrap();
    assert_eq!(runner.run(&CancellationToken::new(), Some(1), |_| Ok(())).await.unwrap().attempts, 1);
    let database = backend.database.lock().unwrap().clone().into();
    let known = journal.seen_statements().known(&database, &["5".into(), "6".into()]).await.unwrap();
    assert_eq!(known, [Some(statement), None]);
}
