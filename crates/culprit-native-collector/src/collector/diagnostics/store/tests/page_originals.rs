//! A question about a page was made from a poll and the row of a later read. The ledger keeps both while somebody still
//! needs them for the question, and not longer.
use super::{page_writers::WriterInvestigation, *};
use crate::capture_fixtures::mssql_test_ext::MssqlFact;
use crate::{
    capture_fixtures::page_task_holders::{PageTaskHolderCase, page_task_holder_fixture},
    collector::{
        delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects},
        diagnostics::drop_answer,
        record_verification,
    },
};
use culprit_core::{evidence::NativeRange, facts::EngineFact};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{CollectionStatus, DiagnosisRefusal, OutboxCaptureState, RangeDomain};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Answered,
    Refused,
    WithoutAnAnswer,
    NeverAsked,
}

struct Archive {
    store: ObjectRecoveryStore,
    owner: Fence,
    contract: Contract,
    sent: BTreeSet<String>,
}

impl Archive {
    /// Afterwards the archive has every whole capture, so the ledger keeps none only because it wasn't sent yet.
    async fn take(&mut self, files: &mut Files) {
        let mut entries = files.status(20, None).unwrap().entries;
        entries.retain(|entry| entry.state == OutboxCaptureState::Ready);
        entries.sort_by_key(|entry| entry.capture.revision.as_ref().unwrap().sequence.parse::<u64>().unwrap());
        for entry in entries {
            if !self.sent.insert(entry.capture.observation_id.clone()) {
                continue;
            }
            let prepared =
                files.prepare_delivery(&entry.capture.observation_id, self.contract.clone(), vec![]).unwrap();
            let head = self.store.checkpoint_head().await.unwrap();
            let committed = stage_and_commit(&self.store, &self.owner, head.as_deref(), &prepared).await.unwrap();
            files.mark_archived(&committed).unwrap();
        }
    }
}

async fn asked() -> (WriterInvestigation, Archive) {
    let root = tempfile::tempdir().unwrap();
    let contract = Contract::new("pipeline".into(), "shard".into(), "file:pages".into(), digest(b"pages")).unwrap();
    let store = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&root.path().join("recovery")),
        contract.clone(),
    )
    .await
    .unwrap();
    let owner = store.acquire().await.unwrap();
    let path = root.path().join("outbox");
    let admission = crate::collector::capture::test_capture_admission();
    let mut files = Files::create_remote(admission, &path, OutboxLimits::default(), store.id()).unwrap();
    files.recover().unwrap();
    files.begin_remote_epoch(&owner, 0).unwrap();
    (WriterInvestigation::from_files(root, files), Archive { store, owner, contract, sent: BTreeSet::new() })
}

/// For whom the ledger keeps this capture. An incident that is still open keeps its own evidence, whoever asked.
fn kept_for(files: &Files, capture: &CaptureIdentity) -> BTreeSet<String> {
    let conn = files.journal.test_conn();
    let mut query = conn.prepare("SELECT owner FROM diagnostic_pins WHERE observation_id=?1").unwrap();
    let owners = query.query_map([&capture.observation_id], |row| row.get::<_, String>(0)).unwrap();
    owners.map(Result::unwrap).filter(|owner| !owner.starts_with("head:")).collect()
}

#[tokio::test]
async fn the_poll_and_the_page_are_kept_for_a_question_only_until_it_is_over_however_it_ends() {
    for end in [End::Answered, End::Refused, End::WithoutAnAnswer, End::NeverAsked] {
        let (mut asked, mut archive) = asked().await;
        archive.take(&mut asked.files).await;
        let originals = [asked.original.clone(), asked.page.clone()];
        let kept = |files: &Files| originals.each_ref().map(|original| kept_for(files, original));
        assert_eq!(kept(&asked.files), [const { BTreeSet::new() }; 2], "{end:?}: nobody has asked yet");

        asked.files.pin_investigation_parent(&asked.intent).unwrap();
        let queued = format!("investigation:{}", asked.intent.key().unwrap());
        assert!(kept(&asked.files).iter().all(|owners| owners.contains(&queued)), "{end:?}");
        match end {
            End::NeverAsked => {}
            End::WithoutAnAnswer => {
                let request = asked.request();
                let reservation = asked.files.reserve("fixture", &request).unwrap();
                let read = format!("focus:{}", reservation.entry.identity.observation_id);
                assert!(kept(&asked.files).iter().all(|owners| owners.contains(&read)));
                let identity = reservation.entry.identity.clone();
                let writer = record_verification::create(&reservation.directory, request, identity, None).unwrap();
                assert!(matches!(writer.finish(0).unwrap().status, CollectionStatus::Incomplete(_)));
                asked.files.finish(reservation).unwrap();
                assert!(kept(&asked.files).iter().all(|owners| !owners.contains(&read)));
            }
            End::Answered | End::Refused => {
                let read = asked.native();
                let waiting = format!("focus:{}", read.observation_id);
                assert!(kept(&asked.files).iter().all(|owners| owners.contains(&waiting)), "{end:?}");
                let input = asked.files.diagnostic_input(&read.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
                let diagnosis = if end == End::Answered {
                    asked.proposal(&input).into()
                } else {
                    let broken = locate_error!(DeliveryProblem::Integrity.error(), "diagnostic.pages.planted");
                    drop_answer(&input, &broken, "2020-01-01T12:00:03Z").unwrap()
                };
                let refusals = asked.files.commit_or_refuse(&input, diagnosis).unwrap().saved().unwrap();
                let dropped = refusals.iter().any(|refusal| matches!(refusal, DiagnosisRefusal::Answer { .. }));
                assert_eq!(dropped, end == End::Refused, "{refusals:?}");
                assert!(kept(&asked.files).iter().all(|owners| !owners.contains(&waiting)), "{end:?}");
            }
        }
        asked.files.release_investigation_parent(&asked.intent.key().unwrap()).unwrap();
        archive.take(&mut asked.files).await;
        assert_eq!(kept(&asked.files), [const { BTreeSet::new() }; 2], "{end:?}");
        assert_eq!(asked.files.journal.debts().unwrap(), 0);
    }
}

/// So the archive never takes one, and never gives one back. A question can rely on it that a page's row says what its
/// read was for.
#[test]
fn a_page_read_that_does_not_say_what_it_was_for_is_no_whole_read() {
    let mut focused = WriterInvestigation::new();
    let poll = focused.files.diagnostic_input(&focused.original.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
    let for_one_request =
        focused.files.diagnostic_input(&focused.page.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap().source;
    let for_everybody = page_task_holder_fixture(PageTaskHolderCase::QualifiedBoth).page_source;
    let mut for_a_poll = for_everybody.clone();
    let SourceObservation::Snapshot {
        scope: Some(EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { original_activity, .. })),
        ..
    } = &mut for_a_poll.observation
    else {
        panic!("this read is for everybody who waits")
    };
    assert!(original_activity.replace(poll.parent).is_none());
    for (name, mut read) in [("one request", for_one_request), ("a poll", for_a_poll), ("everybody", for_everybody)] {
        assert!(NativeRange::source_is_complete(&read), "{name}");
        let SourceObservation::Snapshot { scope, .. } = &mut read.observation else { panic!("{name}") };
        *scope = None;
        assert!(!read.observation.covers_request(), "{name}");
        assert!(!read.partition_is_consistent(), "{name}");
        assert!(!NativeRange::source_is_complete(&read), "{name}");
    }
}
