use super::*;
use crate::troubles::{SETS_UP_A_SESSION, server};
use culprit_pgwire::scripted_server::Reply;
use culprit_pgwire_host::scripted_rows::reply;
use culprit_protocol::connection::ConnectionSpec;
use culprit_yugabyte_knowledge::reads::{RELEASES, lists::indexes::Indexes, recorded};

/// The server ends the list only when it's asked to. That ends the session, and the scan keeps what it has read before.
#[tokio::test]
async fn a_list_that_has_to_be_stopped_costs_a_scan_only_the_list() {
    let release = RELEASES.last().unwrap();
    let list = PageRead::of::<Indexes>();
    let recorded = recorded::node(release);
    let version = format!("15.12-YB-{}.0.0-b1", release.name).leak();
    let node = server(version, move |sql, _| match recorded.rows(sql) {
        _ if sql.starts_with(SETS_UP_A_SESSION) => Reply::Empty,
        Some(rows) => reply(rows),
        None => Reply::RunUntilStopped,
    })
    .await;
    let spec = ConnectionSpec {
        engine: Some(culprit_yugabyte_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(node.port),
        user: Some("culprit".into()),
        password: Some("made up".into()),
        database: Some("shop".into()),
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    };
    let provider = YugabyteProvider::new(&spec).unwrap();
    let mut session = crate::read::scan(provider.connector.clone());
    let soon = provider.deadline_in(Duration::from_secs(1));
    assert!(provider.until(soon, provider.read_list(&mut session, list)).await.is_err(), "it never answers");
    node.statement_started().await;
    assert_eq!(session.finish(Ok("the scan")).await.unwrap(), "the scan");
    assert!(provider.source_shutdown() == culprit_protocol::SourceShutdown::Quiescent, "nothing runs any more");
}

#[tokio::test]
async fn a_live_scan_has_the_rows_that_a_check_looks_at() {
    use culprit_yugabyte_knowledge::reads::READS;
    let release = RELEASES.last().unwrap();
    let read = READS.iter().find(|read| read.checked.is_some()).unwrap();
    let recorded = recorded::node(release).or((read.recordings)().remove(0));
    let version = format!("15.12-YB-{}.0.0-b1", release.name).leak();
    let node = server(version, move |sql, _| match recorded.rows(sql) {
        Some(rows) if !sql.starts_with(SETS_UP_A_SESSION) => reply(rows),
        _ => Reply::Empty,
    })
    .await;
    let spec = ConnectionSpec {
        engine: Some(culprit_yugabyte_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(node.port),
        user: Some("culprit".into()),
        password: Some("made up".into()),
        database: Some("shop".into()),
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    };
    let provider = YugabyteProvider::new(&spec).unwrap();
    let scan = provider.acquire("shop", &SnapshotOptions::default()).await.unwrap();
    let (base, facts) = scan.into_parts();
    let outcome = base.fields().sources.iter().find(|outcome| outcome.source == *"local-tablets").unwrap();
    assert_eq!((outcome.state, outcome.reason_text()), (culprit_model::SourceState::Collected, None));
    assert_eq!(facts.checked.len(), 2);
    assert!(facts.checked.iter().all(|row| row.source == "local-tablets"));
}
