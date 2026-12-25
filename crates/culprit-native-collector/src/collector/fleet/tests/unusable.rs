use super::*;
use culprit_collector::service::SourceNotice;
use culprit_model::ErrorCode;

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
