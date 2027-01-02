//! Live, read by a login that may not see what the sessions of others do.
use super::{ConnectionSpec, inspection, wait_until_blocked};
use crate::{ProviderReads as _, QuerySession as _, ScanSource as _, postgres::PostgresBinding};
use culprit_core::{BlockingChain, LiveState, Report, ResolvedReport, WaitSample, analysis};
use culprit_model::{
    CheckStatus,
    derived_diagnosis::DerivedParticipantRole,
    reports::dashboard::{Tile, TileKey},
    resources::signal_id,
    snapshot_options::SnapshotOptions,
    t,
};
use culprit_protocol::{blocking::HeadKind, derived_diagnosis::participants::DerivedParticipant};
use tokio_postgres::Client;

fn env(name: &str) -> String {
    std::env::var(name).unwrap()
}

fn login(user: &str, password: &str) -> ConnectionSpec {
    ConnectionSpec {
        engine: Some(culprit_postgres_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(env("CULPRIT_PREVIEW_PG_PORT").parse().unwrap()),
        database: Some(env("CULPRIT_PREVIEW_PG_DATABASE")),
        user: Some(user.into()),
        password: Some(env(password).into()),
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    }
}

fn administrator() -> ConnectionSpec {
    login("postgres", "CULPRIT_PREVIEW_PG_PASSWORD")
}

fn limited() -> ConnectionSpec {
    assert_eq!(env("CULPRIT_SMOKE_LIMITED_USER"), "smoke_reader");
    login("smoke_reader", "CULPRIT_SMOKE_LIMITED_PASSWORD")
}

async fn connect(specification: &ConnectionSpec, application: &str) -> (Client, i32) {
    let connector = inspection::connector(specification, inspection::owner()).unwrap();
    let client = connector.connect_unconfigured().await.unwrap().into_fixture_client();
    client.batch_execute(&format!("SET application_name='{application}';SET lock_timeout='20s'")).await.unwrap();
    let pid = client.query_one("SELECT pg_backend_pid()", &[]).await.unwrap().get(0);
    (client, pid)
}

async fn live_of(specification: &ConnectionSpec) -> LiveState {
    let mut live = PostgresBinding::new(specification).unwrap().live().await.unwrap();
    live.finish_read(inspection::owner().spec());
    live
}

/// What `reader` sees while a session of `waiter` waits for the lock that `take` gets for one of the administrator's.
async fn live_while_somebody_waits(
    waiter: &ConnectionSpec,
    take: &str,
    reader: &ConnectionSpec,
) -> (LiveState, [i32; 2]) {
    let (admin, _) = connect(&administrator(), "looks").await;
    let (holder, holder_pid) = connect(&administrator(), "orders-api").await;
    let (waiter, waiter_pid) = connect(waiter, "invoices").await;
    holder.batch_execute(&format!("BEGIN;{take}")).await.unwrap();
    let sql = format!("BEGIN;{take};ROLLBACK");
    let waiting = tokio::spawn(async move { waiter.batch_execute(&sql).await });
    wait_until_blocked(&admin, waiter_pid, holder_pid).await;
    let live = live_of(reader).await;
    holder.batch_execute("ROLLBACK").await.unwrap();
    waiting.await.unwrap().unwrap();
    (live, [holder_pid, waiter_pid])
}

fn chain_of(live: &LiveState, head: i32) -> &BlockingChain {
    let chains = &live.blocking.as_ref().expect("somebody waits").chains;
    chains.iter().find(|chain| chain.head == head.to_string()).unwrap_or_else(|| panic!("{chains:#?}"))
}

fn taking_part(chain: &BlockingChain, role: DerivedParticipantRole) -> &DerivedParticipant {
    let entries = &chain.case.as_ref().expect("an answer").participants.entries;
    entries.iter().find(|one| one.is(role)).unwrap_or_else(|| panic!("{entries:#?}"))
}

fn names(entry: &DerivedParticipant) -> [Option<&str>; 2] {
    let client = entry.client.as_ref().unwrap();
    [&client.application, &client.user].map(|name| name.as_deref())
}

#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn live_names_who_has_a_lock_and_says_that_it_may_not_see_what_that_session_does() {
    // The server shows a login its own sessions, so this one is seen to wait.
    let take = "SELECT pg_catalog.pg_advisory_xact_lock(4711)";
    let (live, [holder, _]) = live_while_somebody_waits(&limited(), take, &limited()).await;
    let chain = chain_of(&live, holder);
    assert_eq!((chain.head_kind, chain.waiters), (HeadKind::Unknown, 1));
    let (headline, advice) = (chain.headline.as_str(), chain.advice.as_str());
    assert!(headline.contains("application orders-api and login postgres"), "{headline}");
    assert!(!headline.contains("running") && !headline.contains("idle"), "{headline}");
    assert!(advice.contains("what it does"), "{advice}");
    // Nobody read whether it waits itself.
    let head = taking_part(chain, DerivedParticipantRole::LastKnownBlocker);
    assert_eq!(names(head), [Some("orders-api"), Some("postgres")]);
    let did = head.sightings.iter().map(|seen| (seen.state, seen.native_state.as_deref())).collect::<Vec<_>>();
    assert_eq!(did, [(None, None)], "{head:#?}");
}

/// Both are somebody else's, and the server hides from `pg_stat_activity` that one of them waits.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn live_shows_a_wait_between_two_sessions_that_this_login_may_not_see() {
    let (admin, _) = connect(&administrator(), "prepares").await;
    admin.batch_execute("CREATE TABLE IF NOT EXISTS public.live_unseen(id int)").await.unwrap();
    let take = "LOCK TABLE public.live_unseen IN ACCESS EXCLUSIVE MODE";
    let (live, [holder, waiter]) = live_while_somebody_waits(&administrator(), take, &limited()).await;
    let chain = chain_of(&live, holder);
    assert!(chain.headline.contains("application orders-api and login postgres"), "{}", chain.headline);
    let [behind] = chain.tree.children.as_slice() else { panic!("{:#?}", chain.tree) };
    assert_eq!(behind.key, waiter.to_string());
    let lock = behind.lock.as_ref().expect("the lock that it waits for");
    assert_eq!(
        (lock.object.as_deref(), lock.mode.as_deref()),
        (Some("public.live_unseen"), Some("AccessExclusiveLock"))
    );
    assert!(chain.longest_wait_ms.is_some());
    assert_eq!(names(taking_part(chain, DerivedParticipantRole::Affected)), [Some("invoices"), Some("postgres")]);
    assert!(live.finished.unseen_sessions.is_some() && live.blocking_incomplete());
}

/// What Culprit says to a login about a moment, in the app, in the CLI and to agents.
struct Told {
    live: LiveState,
    waits: WaitSample,
    now: Tile,
    connections: Tile,
    report: Report,
}

async fn told_to(reader: &ConnectionSpec) -> Told {
    let binding = PostgresBinding::new(reader).unwrap();
    let (roster, owner) = (inspection::roster(), inspection::owner());
    let options = SnapshotOptions { plans: 0, ..Default::default() };
    let scan = binding.acquire("fixture", &options).await.unwrap().compose(owner, &roster).unwrap();
    let report = analysis::analyze_admitted(scan, &[], &roster, owner).unwrap();
    let connections = analysis::dashboard_in(&ResolvedReport::resolve(&report, &roster).unwrap());
    let connections = connections.tile(TileKey::Connections).unwrap().clone();
    let live = live_of(reader).await;
    let now = analysis::dashboard::now(owner.spec(), &live);
    Told { waits: binding.wait_sample(1).await.unwrap(), live, now, connections, report }
}

impl Told {
    fn assessed(&self, check: &str) -> (CheckStatus, &str) {
        let one = self.report.assessments.iter().find(|one| one.check.as_str() == check).unwrap();
        (one.status, one.reason.as_ref().map_or("", |reason| reason.text()))
    }

    /// Agents read only this.
    fn is_incomplete_for_agents(&self) -> serde_json::Value {
        serde_json::to_value(&self.live).unwrap()["blocking_incomplete"].clone()
    }
}

/// The server shows this login the sessions of others without what they do, and each of these answers was an all-clear:
/// nobody waits, nothing runs, the database is idle, no connection is in use. The sentence has the statement that an
/// administrator copies, so this test runs it as it is printed.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn a_login_gets_no_all_clear_until_somebody_ran_the_statement_that_live_shows() {
    const READER: &str = "Live \"reader\" 7";
    let (admin, _) = connect(&administrator(), "prepares").await;
    let (quoted, password) = (READER.replace('"', "\"\""), env("CULPRIT_SMOKE_LIMITED_PASSWORD").replace('\'', "''"));
    admin.batch_execute(&format!("CREATE ROLE \"{quoted}\" LOGIN PASSWORD '{password}'")).await.unwrap();
    let (busy, busy_pid) = connect(&administrator(), "reports").await;
    let running = tokio::spawn(async move { busy.batch_execute("SELECT pg_catalog.pg_sleep(300)").await });

    let reader = login(READER, "CULPRIT_SMOKE_LIMITED_PASSWORD");
    let before = told_to(&reader).await;
    let said = before.live.finished.unseen_sessions.as_ref().map(|note| note.as_str().to_owned()).unwrap_or_default();
    let grant = said.find("GRANT ").map(|at| said[at..].to_owned()).unwrap_or_default();
    let granted = admin.batch_execute(&grant).await;
    let after = told_to(&reader).await;
    admin.query_one("SELECT pg_catalog.pg_terminate_backend($1)", &[&busy_pid]).await.unwrap();
    assert!(running.await.unwrap().is_err(), "it ran all the time");
    admin.batch_execute(&format!("DROP ROLE \"{quoted}\"")).await.unwrap();
    assert!(granted.is_ok() && !grant.is_empty(), "{said}: {granted:?}");

    assert!(before.live.all_notes().any(|note| note.as_str() == said));
    assert_eq!((before.is_incomplete_for_agents(), after.is_incomplete_for_agents()), (true.into(), false.into()));
    assert!(after.live.finished.unseen_sessions.is_none(), "{:#?}", after.live.notes);

    let quiet = t!("view.dashboard.now.quiet");
    assert!(before.now.takeaway != quiet && after.now.takeaway != quiet, "{:#?}", before.now);
    assert!(before.now.detail.as_ref().is_some_and(|detail| detail.ends_with(&said)), "{:#?}", before.now);
    assert!(after.now.detail.as_ref().is_some_and(|detail| !detail.contains("GRANT")), "{:#?}", after.now);

    let idle = t!("provider.postgres.sample.idle");
    let notes = |told: &Told| told.waits.notes.iter().map(|note| note.as_str().to_owned()).collect::<Vec<_>>();
    assert_eq!((before.waits.active_sessions, notes(&before)), (None, vec![said]));
    assert!(after.waits.active_sessions.is_some_and(|busy| busy >= 1.0), "{:#?}", after.waits);
    assert!(notes(&after).iter().all(|note| *note != idle && !note.contains("GRANT")), "{:#?}", after.waits);

    let share = |told: &Told| {
        let signals = &told.report.snapshot.pressure.as_ref().unwrap().signals;
        signals.iter().find(|signal| signal.key == signal_id::CONNECTIONS).map(|signal| signal.value)
    };
    assert!(share(&before).is_none() && share(&after).is_some_and(|share| share > 0.0), "{:?}", share(&after));
    let why = before.connections.detail.as_deref().unwrap_or_default();
    assert!(why.contains("pg_read_all_stats") && after.connections.detail.is_none(), "{:#?}", before.connections);
    for check in ["worker-pressure", "unencrypted-connections"] {
        let (status, reason) = before.assessed(check);
        assert!(
            status != CheckStatus::Findings && reason.contains("pg_read_all_stats"),
            "{check}: {status:?} {reason}"
        );
        let (_, reason) = after.assessed(check);
        assert!(!reason.contains("pg_read_all_stats"), "{check}: {reason}");
    }
    assert_eq!(after.assessed("unencrypted-connections").0, CheckStatus::Findings);
}
