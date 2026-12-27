//! What one connection owes concerns its own group, and no other one. Every run here is a restart of the collector.
use super::fleet_diagnostic::CursorProvider;
use crate::{NewConnection, ProviderConstructionPolicy, ProviderRegistration, Workspace};
use culprit_admission::{SourceAdmission, SourceAdmissionScope};
use culprit_core::telemetry::*;
use culprit_model::{AuthKind, error_detail::CollectionStop};
use culprit_native_collector::collector::{
    fleet::{FleetJournal, FleetRunner},
    outbox::{CaptureRoute, Outbox},
    service::{GroupWait, SourceNotice, UnreadableRecord, WaitReason},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionBudget, CollectionStatus, CollectionSubject, OutboxLimits};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio_util::sync::CancellationToken;

/// Two servers, "first" and "other". Each has one database and a group with the name of its host.
struct Servers {
    root: tempfile::TempDir,
    workspace: Workspace,
    opened: Arc<Mutex<Vec<String>>>,
    runs: u32,
}

/// What one run did until it reported a read of the connection it was told to wait for.
struct Run {
    opened: Vec<String>,
    events: Vec<(String, CollectionStatus)>,
    notices: Vec<SourceNotice>,
}

impl Run {
    fn hold(&self) -> &GroupWait {
        let last = self.notices.iter().rev().find_map(|notice| match notice {
            SourceNotice::Wait(wait) => Some(wait),
            SourceNotice::Unreadable(_)
            | SourceNotice::Unusable { .. }
            | SourceNotice::Usable { .. }
            | SourceNotice::Changed(_)
            | SourceNotice::Accepted(_) => None,
        });
        last.expect("a group is held")
    }
    fn unreadable(&self) -> Option<&PathBuf> {
        let WaitReason::MayStillRun { unreadable, .. } = &self.hold().reason else { panic!("nothing was tried") };
        unreadable.as_ref()
    }
}

impl Servers {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let opened = Arc::new(Mutex::new(Vec::new()));
        let hosts = opened.clone();
        let provider = ProviderRegistration::new(
            engine_ids::MYSQL,
            Arc::new(move |spec, _| {
                hosts.lock().unwrap().push(spec.host.clone());
                Ok(Box::new(CursorProvider))
            }),
            ProviderConstructionPolicy::DeferredNativeWork,
            vec![],
        )
        .unwrap();
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let workspace = Workspace::open_in(root.path().join("workspace"), roster)
            .with_provider(engine_ids::MYSQL, provider)
            .unwrap();
        for name in ["first", "other"] {
            let connection = NewConnection {
                name: name.into(),
                input: format!("mysql://reader@{name}.invalid:3306/db").into(),
                engine: Some(engine_ids::MYSQL),
                auth: Some(AuthKind::NONE),
                ..Default::default()
            };
            workspace.connections().add(connection).unwrap();
        }
        Self { root, workspace, opened, runs: 0 }
    }

    fn record(&self) -> PathBuf {
        let id = self.workspace.store.get("first").unwrap().id;
        SourceAdmissionScope::saved(&id).record_file(&self.workspace.collection_admission_path())
    }

    async fn unreadable_record(&self) -> PathBuf {
        let id = self.workspace.store.get("first").unwrap().id;
        let root = self.workspace.collection_admission_path();
        drop(SourceAdmission::acquire(root, SourceAdmissionScope::saved(&id)).await.unwrap());
        std::fs::write(self.record(), b"not-json").unwrap();
        self.record()
    }

    /// The process died in the middle of a read of "first". Only the queue remembers it.
    async fn lose_a_read(&self) -> String {
        let mut outbox =
            Outbox::create(crate::capture_fixture_roster(), &self.root.path().join("outbox"), OutboxLimits::default())
                .unwrap();
        outbox.recover().await.unwrap();
        let saved = self.workspace.store.get("first").unwrap();
        let route = CaptureRoute { id: &saved.id, generation: &saved.generation };
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_activity(),
            budget: Default::default(),
        };
        let mut lease = outbox.reserve_saved("first", &request, route).await.unwrap();
        lease.source_started().await.unwrap();
        lease.identity().observation_id.clone()
    }

    async fn run(&mut self, first: &str, until: &str) -> Run {
        self.runs += 1;
        let target = |connection: &str, group: &str| FleetTarget {
            id: group.into(),
            subject: CollectionSubject::Database,
            connection: connection.into(),
            shard: "one".into(),
            admission_group: group.into(),
            schedules: vec![FleetSchedule {
                id: "test".into(),
                every_seconds: 60,
                jitter_seconds: 0,
                collection: ScheduledCollection::Snapshot { dataset: SnapshotDataset::StatementCounters },
                budget: CollectionBudget::default(),
            }],
        };
        let inventory = FleetInventory { targets: vec![target(first, "first"), target("other", "other")] };
        let queue = self.root.path().join("outbox");
        let roster = crate::capture_fixture_roster();
        let mut outbox = if queue.exists() {
            Outbox::open(roster, &queue).unwrap()
        } else {
            Outbox::create(roster, &queue, OutboxLimits::default()).unwrap()
        };
        outbox.recover().await.unwrap();
        // The schedules start again, so that no run has to wait for the back-off of the one before.
        let schedules = self.root.path().join(format!("fleet-{}", self.runs));
        let journal = FleetJournal::open(&schedules, &inventory, "one").await.unwrap();
        // A restart keeps no connection.
        self.workspace.connections().clear_cached_providers();
        self.opened.lock().unwrap().clear();
        let (stop, mut events, mut notices) = (CancellationToken::new(), Vec::new(), Vec::new());
        let mut runner = FleetRunner::new(&self.workspace, &inventory, "one", &journal, &mut outbox).unwrap();
        let notice = |notice: &SourceNotice| {
            notices.push(notice.clone());
            Ok(())
        };
        let report = |event: &culprit_protocol::FleetCollectionEvent| {
            let unfinished = event.status != CollectionStatus::Complete;
            assert_eq!(event.next_allowed_seconds.is_some(), unfinished, "{event:?}");
            events.push((event.connection.clone(), event.status.clone()));
            if event.connection == until {
                stop.cancel();
            }
            Ok(())
        };
        let run = runner.run_reporting(&stop, None, |_| Ok(()), notice, report);
        tokio::time::timeout(std::time::Duration::from_secs(50), run).await.expect("nobody waits for a group").unwrap();
        Run { opened: std::mem::take(&mut self.opened.lock().unwrap()), events, notices }
    }
}

#[tokio::test]
async fn a_lost_read_without_a_record_holds_its_group_under_the_new_name_of_its_connection() {
    let mut servers = Servers::new();
    let observation = servers.lose_a_read().await;
    servers.workspace.connections().rename("first", "renamed").unwrap();
    for _ in 0..2 {
        let run = servers.run("renamed", "other").await;
        assert_eq!(run.opened, ["other.invalid"]);
        assert!(run.events.iter().all(|(connection, _)| connection == "other"), "{:?}", run.events);
        let hold = run.hold();
        assert_eq!((hold.group.as_str(), hold.connection.as_str()), ("first", "renamed"));
        let WaitReason::MayStillRun { observation_id, unreadable, .. } = &hold.reason else {
            panic!("nothing was tried")
        };
        assert_eq!((observation_id, unreadable), (&observation, &None));
    }
    // The check wrote the record again, so the one command works.
    servers.workspace.acknowledge_collection_quiescence(&observation).await.unwrap();
    assert!(servers.run("renamed", "renamed").await.opened.contains(&"first.invalid".to_owned()));
}

#[tokio::test]
async fn an_unreadable_record_of_a_lost_read_holds_its_group_until_somebody_deletes_it() {
    let mut servers = Servers::new();
    let observation = servers.lose_a_read().await;
    let file = servers.unreadable_record().await;
    for _ in 0..2 {
        let run = servers.run("first", "other").await;
        assert_eq!(run.opened, ["other.invalid"]);
        let hold = run.hold();
        assert_eq!((hold.connection.as_str(), run.unreadable()), ("first", Some(&file)));
        assert!(!run.notices.iter().any(|notice| matches!(notice, SourceNotice::Unreadable(_))));
    }
    assert!(servers.workspace.acknowledge_collection_quiescence(&observation).await.is_err());
    std::fs::remove_file(&file).unwrap();
    let run = servers.run("first", "other").await;
    assert_eq!((run.opened.as_slice(), run.unreadable()), (&["other.invalid".to_owned()][..], None));
    servers.workspace.acknowledge_collection_quiescence(&observation).await.unwrap();
    assert!(servers.run("first", "first").await.opened.contains(&"first.invalid".to_owned()));
}

#[tokio::test]
async fn an_unreadable_record_without_a_lost_read_refuses_its_own_connection_only() {
    let mut servers = Servers::new();
    let file = servers.unreadable_record().await;
    for _ in 0..2 {
        let run = servers.run("first", "other").await;
        assert_eq!(run.opened, ["other.invalid"]);
        let refused = CollectionStatus::Incomplete(CollectionStop::StorageFailed);
        assert!(run.events.iter().all(|(connection, status)| connection == "other" || *status == refused));
        let record = UnreadableRecord { connection: Some("first".into()), file: file.clone() };
        assert_eq!(run.notices, [SourceNotice::Unreadable(record)]);
    }
    std::fs::remove_file(&file).unwrap();
    assert!(servers.run("first", "first").await.opened.contains(&"first.invalid".to_owned()));
}
