use super::*;
use crate::collector::capture::test_capture_admission;
use crate::collector::service::{ServiceReporter, recover_outbox};
use culprit_model::error_detail::OutboxProblem;
use culprit_protocol::{CollectionStatus, DiscardedQuarantine, HeldCaptures, OutboxLimits, SourceShutdown};

#[tokio::test]
async fn operator_discard_reclaims_quota_without_reusing_the_revision() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let limits = OutboxLimits { max_captures: 1, ..OutboxLimits::default() };
    let mut outbox = Outbox::create(test_capture_admission(), &path, limits).unwrap();
    let lease = outbox.reserve("fixture", &request()).await.unwrap();
    let id = lease.identity().clone();
    let directory = lease.directory().to_owned();
    crate::collector::record_verification::create(&directory, request(), id.clone(), None).unwrap().finish(0).unwrap();
    lease.finish().await.unwrap();
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 1);
    assert_eq!(kind(&outbox.reserve("fixture", &request()).await.err().unwrap()), OutboxProblem::CapturesFull);

    outbox.discard_incomplete(&id.observation_id).await.unwrap();
    assert!(!directory.exists());
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 0);
    let next = outbox.reserve("fixture", &request()).await.unwrap();
    assert_ne!(next.identity().revision, id.revision);
}

#[tokio::test]
async fn recovery_finishes_an_interrupted_operator_discard_without_touching_ready_or_unsettled_captures() {
    let root = tempfile::tempdir().unwrap();
    let (path, mut outbox) = box_at(&root);
    let ready = complete(&mut outbox).await.capture.observation_id;
    assert!(outbox.discard_incomplete(&ready).await.is_err());
    let lease = outbox.reserve("fixture", &request()).await.unwrap();
    let failed = lease.identity().observation_id.clone();
    let directory = lease.directory().to_owned();
    let manifest = crate::collector::record_verification::create(&directory, request(), lease.identity().clone(), None)
        .unwrap()
        .finish(0)
        .unwrap();
    assert!(matches!(manifest.status, CollectionStatus::Incomplete(_)));
    lease.finish().await.unwrap();
    outbox
        .files
        .run(|| {
            let failed = failed.clone();
            move |files| {
                files.journal.check_discard(&failed)?;
                files.journal.record_discard(&failed, |_, _| Ok(()))
            }
        })
        .await
        .unwrap();
    drop(outbox);

    let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    assert!(!directory.exists());
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 1);
    outbox.verify(&ready).await.unwrap();

    let mut lease = outbox.reserve("another", &request()).await.unwrap();
    let unsettled = lease.identity().observation_id.clone();
    lease.source_started().await.unwrap();
    lease.source_closed(SourceShutdown::Unconfirmed).await.unwrap();
    lease.finish().await.unwrap();
    let refused = outbox.discard_incomplete(&unsettled).await.unwrap_err();
    assert_eq!(kind(&refused), OutboxProblem::SourceUnconfirmed);
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 2);
}

#[derive(Default)]
struct Discards(std::sync::Mutex<Vec<DiscardedQuarantine>>);
impl ServiceReporter for Discards {
    fn discarded_quarantines(&self, discarded: &[DiscardedQuarantine]) -> Result<()> {
        self.0.lock().unwrap().extend_from_slice(discarded);
        Ok(())
    }
    fn collection(&self, _: &culprit_protocol::FleetCollectionEvent) -> Result<()> {
        unreachable!("nothing collects")
    }
    fn delivery(
        &self,
        _: Option<&culprit_protocol::DeliveryEntry>,
        _: Result<culprit_protocol::DeliveryEntry>,
    ) -> Result<()> {
        unreachable!("nothing delivers")
    }
    fn source_notice(&self, _: &crate::collector::service::SourceNotice) -> Result<()> {
        unreachable!("nothing collects")
    }
}

/// A complete capture whose rows changed on disk afterwards.
async fn quarantined(outbox: &mut Outbox, root: &Path) -> String {
    let id = complete(outbox).await.capture.observation_id;
    let file = root.join("captures").join(&id).join("runtime.ndjson");
    let mut bytes = fs::read(&file).unwrap();
    bytes.push(b'\n');
    fs::write(&file, bytes).unwrap();
    assert_eq!(kind(&outbox.verify(&id).await.unwrap_err()), OutboxProblem::Integrity);
    id
}

async fn change(outbox: &Outbox, sql: String) {
    let changed =
        outbox.files.run(|| move |files| files.journal.test_conn().execute_batch(&sql).map_err(|_| storage()));
    changed.await.unwrap();
}

#[tokio::test]
async fn a_queue_full_of_quarantined_captures_collects_again_after_one_is_discarded() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("outbox");
    let limits = OutboxLimits { max_captures: 3, ..OutboxLimits::default() };
    let mut outbox = Outbox::create(test_capture_admission(), &path, limits).unwrap();
    let mut ids = vec![];
    for _ in 0..3 {
        ids.push(quarantined(&mut outbox, &path).await);
    }
    assert_eq!(kind(&outbox.reserve("fixture", &request()).await.err().unwrap()), OutboxProblem::CapturesFull);
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!(status.held(), HeldCaptures { unconfirmed: 0, quarantined: 3 });
    let damaged = outbox.entry(&ids[1]).await.unwrap();
    assert!(damaged.quarantine_rule.is_some() && damaged.quarantined_at.is_some());

    let mut freed = outbox.room_freed();
    freed.mark_unchanged();
    outbox.discard_incomplete(&ids[1]).await.unwrap_err();
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 3, "a failed read was asked for");
    outbox.discard_quarantined(&ids[1]).await.unwrap();
    assert!(freed.has_changed().unwrap());
    assert!(!path.join("captures").join(&ids[1]).exists());
    let ready = complete(&mut outbox).await.capture.observation_id;
    outbox.discard_quarantined(&ready).await.unwrap_err();
    let left: Vec<_> = outbox.status(10, None).await.unwrap().entries;
    let mut left: Vec<_> = left.into_iter().map(|entry| entry.capture.observation_id).collect();
    let mut expected = vec![ids[0].clone(), ids[2].clone(), ready];
    left.sort();
    expected.sort();
    assert_eq!(left, expected);

    // An archive entry can outlive its capture. It ends in quarantine too, and nothing is left to mark.
    let id = ids[1].clone();
    outbox.files.run(|| move |files| files.quarantine_archive(&id, None)).await.unwrap();

    drop(outbox);
    let log = Discards::default();
    for _ in 0..2 {
        let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
        recover_outbox(&mut outbox, &log).await.unwrap();
    }
    let discarded = DiscardedQuarantine {
        observation_id: ids[1].clone(),
        quarantine_rule: damaged.quarantine_rule,
        quarantined_at: damaged.quarantined_at,
    };
    assert_eq!(*log.0.lock().unwrap(), [discarded], "each discard is logged once");
}

#[tokio::test]
async fn a_quarantined_capture_leaves_with_its_unfinished_analysis_but_not_while_it_is_still_needed() {
    let temporary = tempfile::tempdir().unwrap();
    let (path, mut outbox) = box_at(&temporary);
    let id = quarantined(&mut outbox, &path).await;
    let parent = complete(&mut outbox).await.capture.observation_id;
    let rows = format!(
        "INSERT INTO diagnostic_pins VALUES('focus:running','{id}'),('input:later','{id}'),('input:{id}','{parent}'),
           ('original-history:{id}','{parent}'),('derived:{id}','{parent}'),
           ('synthesis:job:{id}','{id}'),('synthesis:plan:{id}','{parent}');
         INSERT INTO synthesis_jobs VALUES('{id}','policy','{{}}',NULL,'2020-01-01T00:00:00Z')
           ON CONFLICT(primary_id) DO NOTHING;
         INSERT INTO diagnostic_steps(observation_id,input_id,controller_key,step_id,update_digest)
           VALUES('{id}','{parent}','scope','step','digest');"
    );
    change(&outbox, rows).await;
    let directory = path.join("captures").join(&id);
    let files = fs::read_dir(&directory).unwrap().count();

    let refused = outbox.discard_quarantined(&id).await.unwrap_err();
    assert_eq!(refused.diagnostic().unwrap().locator_in_test(), Some("outbox.discard.still_referenced"));
    assert_eq!(fs::read_dir(&directory).unwrap().count(), files, "nothing is deleted before the journal agrees");
    drop(outbox);
    let mut outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.recover().await.unwrap();
    assert_eq!(outbox.status(10, None).await.unwrap().captures, 2);

    change(&outbox, "DELETE FROM diagnostic_pins WHERE owner='focus:running'".into()).await;
    outbox.discard_quarantined(&id).await.unwrap();
    assert!(!directory.exists());
    let references = outbox
        .files
        .run(|| {
            move |files: &mut Files| {
                let count = "SELECT (SELECT count(*) FROM diagnostic_pins WHERE ?1 IN (observation_id,substr(owner,7),substr(owner,9),substr(owner,15),substr(owner,16),substr(owner,18)))
                    +(SELECT count(*) FROM diagnostic_inputs WHERE observation_id=?1)
                    +(SELECT count(*) FROM diagnostic_steps WHERE observation_id=?1)
                    +(SELECT count(*) FROM synthesis_jobs WHERE primary_id=?1)
                    +(SELECT count(*) FROM batches WHERE observation_id=?1)";
                files.journal.test_conn().query_row(count, [id], |row| row.get::<_, u32>(0)).map_err(|_| storage())
            }
        })
        .await
        .unwrap();
    assert_eq!(references, 0);
    outbox.verify(&parent).await.unwrap();
}
