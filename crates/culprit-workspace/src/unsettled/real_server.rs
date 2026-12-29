//! A connection is cut in the middle of a statement on a real SQL Server, and the server is asked about it.
use crate::{NewConnection, Workspace, source_operation::OperationRoute};
use culprit_admission::{SourceAdmission, SourceAdmissionScope};
use culprit_core::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql_provider::native_test_support::{self, HeldStatement};
use culprit_native_collector::collector::{
    fleet::{FleetJournal, FleetRunner, PlannedWait},
    outbox::Outbox,
    service::{SourceNotice, WaitReason},
};
use culprit_protocol::{CollectionBudget, CollectionSubject, FleetCollectionEvent, OutboxLimits, lost_read::ReadEnd};
use std::{cell::Cell, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;

const PASSWORD: &str = "CULPRIT_MSSQL_SOURCE_TEST_PASSWORD";

/// Forward each connection to the server. `cut` closes the client's side only, as a gateway does that goes away.
async fn gateway(server: u16) -> (u16, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cut = CancellationToken::new();
    let first = cut.clone();
    tokio::spawn(async move {
        // The server never hears that these clients have gone.
        let mut abandoned = Vec::new();
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut server = tokio::net::TcpStream::connect(("127.0.0.1", server)).await.unwrap();
            if first.is_cancelled() {
                tokio::spawn(async move { tokio::io::copy_bidirectional(&mut client, &mut server).await });
                continue;
            }
            let copied = first.run_until_cancelled(tokio::io::copy_bidirectional(&mut client, &mut server)).await;
            let _ = client.shutdown().await;
            assert!(copied.is_none(), "the statement ended before the connection was cut");
            abandoned.push(server);
        }
    });
    (port, cut)
}

fn target(name: &str) -> FleetTarget {
    FleetTarget {
        id: name.into(),
        subject: CollectionSubject::Database,
        connection: name.into(),
        shard: "one".into(),
        admission_group: name.into(),
        schedules: vec![FleetSchedule {
            id: "settings".into(),
            every_seconds: 60,
            jitter_seconds: 0,
            collection: ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings },
            budget: CollectionBudget::default(),
        }],
    }
}

/// The statement ends once the collector holds its server. The collector asks a minute later, and its clock moves on to that.
#[tokio::test]
#[ignore = "requires loopback SQL Server with CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn a_statement_behind_a_cut_connection_holds_its_server_until_sql_server_confirms_the_end() {
    let server = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap().parse::<u16>().unwrap();
    let (port, cut) = gateway(server).await;
    let root = tempfile::tempdir().unwrap();
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let workspace = Workspace::open_in(root.path().join("workspace"), roster.clone());
    for (name, port) in [("lost", port), ("other", server)] {
        let input = format!("Server=127.0.0.1,{port};Database=master;User Id=sa;TrustServerCertificate=True");
        let password_env = Some(PASSWORD.into());
        workspace
            .connections()
            .add(NewConnection { name: name.into(), input: input.into(), password_env, ..Default::default() })
            .unwrap();
    }

    // The collector's own read, up to the point where the connection breaks.
    let connections = workspace.connections();
    let route = connections.saved_route("lost").unwrap();
    let id = "a".repeat(32);
    let owner =
        SourceAdmission::acquire(workspace.collection_admission_path(), SourceAdmissionScope::saved(&route.stored.id))
            .await
            .unwrap();
    let journal =
        owner.started_on(id.clone(), OperationRoute::saved(&route).start(), vec![], Default::default()).await.unwrap();
    let input = format!("Server=127.0.0.1,{port};Database=master;User Id=sa;TrustServerCertificate=True");
    let mut spec = crate::connstr::parse_with_roster(&input, &roster).unwrap();
    spec.password = Some(std::env::var(PASSWORD).unwrap().into());
    let provider = culprit_mssql_provider::MssqlProvider::new(&spec).unwrap();
    provider.journal_sessions(journal);
    let mut statement = Box::pin(HeldStatement::prepare(server, &std::env::var(PASSWORD).unwrap())).await;
    let read = Box::pin(native_test_support::read(&provider, HeldStatement::SQL));
    let (lost, ()) = tokio::join!(read, async {
        Box::pin(statement.until_it_runs()).await;
        cut.cancel();
    });
    assert_eq!(CollectionStop::from_error(&lost.unwrap_err()), CollectionStop::CancellationUnconfirmed);
    drop((provider, owner));
    assert_eq!(workspace.ask_about_lost_read(&id).await, ReadEnd::Running);

    let inventory = FleetInventory { targets: vec![target("lost"), target("other")] };
    let journal = FleetJournal::open(&root.path().join("fleet"), &inventory, "one").await.unwrap();
    let mut outbox = Outbox::create(roster, &root.path().join("outbox"), OutboxLimits::default()).unwrap();
    outbox.recover().await.unwrap();
    let (stop, released) = (CancellationToken::new(), Cell::new(false));
    let (hold, mut held) = mpsc::unbounded_channel();
    let (wait, mut planned) = mpsc::unbounded_channel();
    let others = Cell::new(0);
    let on_hold = |notice: &SourceNotice| {
        let SourceNotice::Wait(wait) = notice else { panic!("every record can be read") };
        let WaitReason::MayStillRun { observation_id, .. } = &wait.reason else { panic!("nothing was tried") };
        assert_eq!((wait.group.as_str(), observation_id), ("lost", &id));
        match wait.next {
            Some(question) => hold.send(Instant::now() + question).unwrap(),
            None => released.set(true),
        }
        Ok(())
    };
    let report = |event: &FleetCollectionEvent| {
        if event.connection == "other" {
            others.set(others.get() + 1);
        } else {
            assert!(released.get() && others.get() > 0, "the other server went on, and this one waited");
            stop.cancel();
        }
        Ok(())
    };
    let mut runner = FleetRunner::new(&workspace, &inventory, "one", &journal, &mut outbox).unwrap();
    let plan = |planned: PlannedWait<'_>| {
        if let PlannedWait::Turn(delay) = planned {
            wait.send(delay).unwrap();
        }
        Ok(())
    };
    let run = Box::pin(runner.run_reporting(&stop, None, plan, on_hold, report));
    let first_question = Box::pin(async {
        let question = held.recv().await.unwrap();
        assert!(!released.get(), "the statement still ran");
        statement.end().await;
        // From then on the clock stays, because the server needs its own time for the answer.
        while Instant::now() < question {
            let delay = planned.recv().await.unwrap();
            tokio::time::pause();
            tokio::time::advance(delay).await;
            tokio::time::resume();
        }
        Ok(())
    });
    let both = Box::pin(async { tokio::try_join!(run, first_question) });
    tokio::time::timeout(Duration::from_secs(150), both).await.expect("the server confirms the end").unwrap();
    assert!(workspace.collection_admission_summary().await.unwrap().is_empty());
}
