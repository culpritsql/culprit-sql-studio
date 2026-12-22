use super::*;
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::query_definitions::hydration::{
    BodyKind, BodyRead, BodyVersion, DefinitionBody, MissingBody, ObservedBody,
};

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
