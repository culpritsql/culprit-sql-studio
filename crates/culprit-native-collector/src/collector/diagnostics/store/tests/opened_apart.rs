//! Two incidents of one process can come from polls that found out different things about it. Both are saved, go on, and
//! come back from the archive as they were.
use super::{focus::page_activity, shared::seal, *};
use crate::collector::{
    capture::test_capture_admission,
    delivery::{diagnostic_recovery::load_diagnostic_checkpoint, object_store::files::FileObjects},
    diagnostics::{DiagnosticPolicies, analyze_pending},
    outbox::Outbox,
};
use culprit_evidence::delivery::contract::Contract;
use culprit_model::{SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{OutboxCaptureState, diagnostic_revision::RevisionSignal};
use std::collections::BTreeSet;
use tokio_util::sync::CancellationToken;

/// A session that waits for a page of its own.
fn page(number: u32) -> ActivityObservation {
    let mut row = page_activity();
    row.key.session.id = (40 + number).to_string();
    row.wait.as_mut().unwrap().identified_resources[0].native = NativeIdentity::new(format!("5:1:{number}"));
    row
}

pub(super) fn database() -> CollectionTarget {
    let engine = culprit_portable_roster::engine_ids::MSSQL;
    culprit_model::DatabaseIdentity::server(engine, "db", "fixture.invalid", 1433, None).into()
}

pub(super) fn poll_at(minute: u32, epoch: Option<&str>, coverage: StateSourceCoverage) -> CollectionDescription {
    let at = |second| polled_at(minute * 60 + second);
    let member = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("replica"),
        native: NativeIdentity::new("member-a"),
    };
    let epoch = epoch.map(str::to_owned);
    CollectionDescription {
        target: database(),
        partition: culprit_protocol::SourcePartition::InstanceLocal { member: Some(member), epoch: epoch.clone() },
        source: "activity".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            database_writable: Some(true),
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            epoch,
            observed_from: at(0),
            observed_until: at(1),
            at: at(0),
            scope: culprit_model::MeasurementScope::Database,
            native_rows: coverage.records,
            counted: Default::default(),
            observations: coverage.records,
            coverage,
        }),
    }
}

/// Seals a poll that saw sessions waiting for these pages.
pub(super) fn sealed(files: &mut Files, source: CollectionDescription, pages: &[u32]) -> CaptureIdentity {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget { page_bytes: 128 * 1024, total_bytes: 4 * 1024 * 1024, ..Default::default() },
    };
    let database = source.target.database().map(|database| database.database.clone());
    let rows = pages.iter().map(|number| ActivityObservation { database: database.clone(), ..page(*number) }.into());
    seal(files, request, source, rows.collect(), None)
}

struct Collector {
    _root: tempfile::TempDir,
    target: CollectionTarget,
    outbox: Outbox,
    store: ObjectRecoveryStore,
    owner: Fence,
    contract: Contract,
}

impl Collector {
    async fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let contract = Contract::new("pipeline".into(), "shard".into(), "file:test".into(), digest(b"schema")).unwrap();
        let objects = FileObjects::at(&root.path().join("recovery"));
        let store = ObjectRecoveryStore::create(NativeRecovery::fixture(), objects, contract.clone()).await.unwrap();
        let owner = store.acquire().await.unwrap();
        let (path, limits) = (root.path().join("outbox"), OutboxLimits::default());
        let mut outbox = Outbox::create_remote(test_capture_admission(), &path, limits, store.id()).unwrap();
        outbox.recover().await.unwrap();
        outbox.begin_remote_epoch(&owner, 0).await.unwrap();
        Self { _root: root, target: database(), outbox, store, owner, contract }
    }

    /// Diagnoses a poll that saw these pages and sends it to the archive. What comes back is what the next poll and a new
    /// collector go on from.
    async fn sees(
        &mut self,
        minute: u32,
        pages: &[u32],
        epoch: Option<&str>,
        says: impl Fn(StateSourceCoverage) -> StateSourceCoverage,
    ) -> DiagnosticCheckpoint {
        let count = u32::try_from(pages.len()).unwrap();
        let mut source = poll_at(minute, epoch, says(StateSourceCoverage::observed("activity".into(), count, true)));
        source.target = self.target.clone();
        let poll = || {
            let (source, pages) = (source.clone(), pages.to_vec());
            move |files: &mut Files| Ok(sealed(files, source, &pages))
        };
        let taken = self.outbox.files.run(poll).await.unwrap();

        let policies =
            DiagnosticPolicies::for_activity("fixture", CollectionSubject::Database, ActivityPolicy::default());
        let done = analyze_pending(&mut self.outbox, &policies.unwrap(), &CancellationToken::new(), 9, None).await;
        assert_eq!(done.unwrap(), 1, "minute {minute}");
        let refused = self.outbox.delivery().newest_refusals();
        assert!(refused.is_empty(), "minute {minute}: {refused:?}");
        let saved = self.outbox.diagnostic_checkpoint(&self.target, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
        let saved = saved.unwrap();
        assert_eq!(saved.input.capture, taken, "minute {minute}: this poll was diagnosed too");

        let mut waiting = self.outbox.status(20, None).await.unwrap().entries;
        waiting.retain(|entry| entry.state == OutboxCaptureState::Ready);
        waiting.sort_by_key(|entry| entry.capture.revision.as_ref().unwrap().sequence.parse::<u64>().unwrap());
        for entry in waiting {
            let id = &entry.capture.observation_id;
            let prepared = self.outbox.delivery().prepare(id, self.contract.clone(), vec![]).await.unwrap();
            let head = self.store.checkpoint_head().await.unwrap();
            let sent = stage_and_commit(&self.store, &self.owner, head.as_deref(), &prepared).await.unwrap();
            self.outbox.delivery().mark_archived(&sent).await.unwrap();
        }
        let head = self.store.diagnostic_heads(None, 1).await.unwrap().heads.remove(0);
        let archived = load_diagnostic_checkpoint(&self.store, &head).await.unwrap();
        assert_eq!(archived.into_parts().1, saved, "minute {minute}: the archive gives everything back");
        saved
    }
}

/// The open incidents about a page. Each session that waits for one also has a long request from its second poll on.
fn pages(checkpoint: &DiagnosticCheckpoint) -> Vec<&DiagnosticEpisode> {
    let open = checkpoint.episodes.iter().filter(|incident| !incident.lifecycle.has_ended());
    open.filter(|incident| incident.signal.opened_by() == "PageWait").collect()
}

fn open(checkpoint: &DiagnosticCheckpoint) -> BTreeSet<String> {
    pages(checkpoint).into_iter().map(|incident| incident.id.clone()).collect()
}

/// The two incidents are of one process, and their first polls found out different things about it.
fn opened_apart(checkpoint: &DiagnosticCheckpoint) -> BTreeSet<String> {
    let [first, second] = &pages(checkpoint)[..] else { panic!("two pages are two incidents: {checkpoint:#?}") };
    assert_eq!(first.scope.key().unwrap(), second.scope.key().unwrap());
    assert_ne!(first.scope, second.scope);
    open(checkpoint)
}

#[tokio::test]
async fn incidents_from_before_and_after_a_failover_in_one_process_go_on_together() {
    let mut collector = Collector::new().await;
    let is_only_writer = |yes| move |coverage: StateSourceCoverage| coverage.from_only_writer(yes);
    let first = collector.sees(0, &[1], Some("startup"), is_only_writer(false)).await;
    assert_eq!(open(&first).len(), 1);
    let both = opened_apart(&collector.sees(1, &[1, 2], Some("startup"), is_only_writer(true)).await);
    let later = collector.sees(2, &[1, 2], Some("startup"), is_only_writer(true)).await;
    assert_eq!(open(&later), both);
}

/// The server gives the database an ID that it keeps. Its name and the address of its server can change.
#[tokio::test]
async fn incidents_from_before_and_after_a_database_got_another_name_or_address_go_on_together() {
    for (name, host) in [("renamed", "fixture.invalid"), ("db", "moved.invalid")] {
        let mut collector = Collector::new().await;
        let with_id = |name, host| {
            let engine = culprit_portable_roster::engine_ids::MSSQL;
            let named = culprit_model::DatabaseIdentity::server(engine, name, host, 1433, None);
            CollectionTarget::from(culprit_model::DatabaseIdentity { incarnation: Some("its-id".into()), ..named })
        };
        collector.target = with_id("db", "fixture.invalid");
        assert_eq!(open(&collector.sees(0, &[1], Some("startup"), |coverage| coverage).await).len(), 1);
        collector.target = with_id(name, host);
        let both = opened_apart(&collector.sees(1, &[1, 2], Some("startup"), |coverage| coverage).await);
        let later = collector.sees(2, &[1, 2], Some("startup"), |coverage| coverage).await;
        assert_eq!(open(&later), both, "{name} at {host}");
    }
}

/// Each poll can prove for another time that its server ran, because it comes with other sessions.
#[tokio::test]
async fn incidents_of_a_server_that_hides_its_start_go_on_together_whatever_each_poll_proves() {
    let mut collector = Collector::new().await;
    let ran_since = |minute: u32| {
        move |coverage: StateSourceCoverage| {
            let answer = culprit_model::UnplacedAnswer::new("sqlserver_start_time", None).needs("a role");
            let ran_since = Some(culprit_model::UtcInstant::parse(&polled_at(minute * 60)).unwrap());
            coverage.with_hidden_start(Some(culprit_model::coverage::HiddenStart { answer, ran_since }))
        }
    };
    let first = collector.sees(2, &[1], None, ran_since(0)).await;
    assert_eq!(open(&first).len(), 1);
    let both = opened_apart(&collector.sees(3, &[1, 2], None, ran_since(1)).await);
    // Now the oldest session has gone, and the next one started after the last poll. So nobody knows whether the server
    // was restarted in between.
    let doubtful = collector.sees(6, &[1, 2], None, ran_since(5)).await;
    assert_eq!(open(&doubtful), both);
    let gaps = pages(&doubtful).into_iter().map(|incident| incident.hidden_run.as_ref().unwrap().gap.is_some());
    assert_eq!(gaps.collect::<Vec<_>>(), [false, false], "each of the two sessions is still there");
    let others = collector.sees(7, &[3], None, ran_since(6)).await;
    assert_eq!(open(&others).len(), 3, "a page that nobody waits for any more needs a quiet time to end");
}
