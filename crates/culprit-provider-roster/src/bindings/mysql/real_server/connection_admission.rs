//! Reproduce refused TCP logins after the reserved administrator slot is occupied on an owned server.
use super::*;
use crate::replay::named_by;
use culprit_model::parse_utc_instant;
use culprit_mysql_knowledge::{
    connection_clients::{ApplicationNames, ConnectionClients, ConnectionsInUse},
    operational_history::OperationalChange,
    own_histories::MysqlChange,
    reads::Flavor,
};
use futures_util::FutureExt;
use std::panic::{AssertUnwindSafe, resume_unwind};
use support::{Conn, NativeError, Opts, OptsBuilder, Queryable};

const FIXTURE_MAX_CONNECTIONS: u32 = 10;
const REFUSALS: &str = "SHOW GLOBAL STATUS LIKE 'Connection_errors_max_connections'";

/// Who has the connections while the others are refused. Two or three more belong to Culprit and to this test.
const MORE_THAN_HALF: &[(&str, usize)] = &[("nightly", 6)];
const EVEN: &[(&str, usize)] = &[("nightly", 4), ("web", 4)];

#[tokio::test]
#[ignore = "requires the nonce-owned standalone MySQL or MariaDB fixture"]
async fn operational_interval_explains_logins_refused_at_the_server_connection_limit() {
    let fixture = OwnedServer::open();
    let mut admin = fixture.control().await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let shows_names: bool = admin.query_first("SELECT @@GLOBAL.performance_schema").await.unwrap().unwrap();
    for (clients, stands_out) in [(MORE_THAN_HALF, "Application nightly"), (EVEN, "Setting max_connections")] {
        forget_the_most(&mut admin).await;
        until_the_counters_have_an_age(&mut admin).await;
        let mut captures = OwnedCaptures::new().unwrap();
        // Two sessions of Culprit are all that still fits later. On a server without TLS its first login makes one more, which
        // the server counts until it has noticed that nobody is there. So both reads have one provider, as in the collector.
        let reader = fixture.reader();
        let before = reader.capture(&mut captures, "connection-refusals", operational()).await;
        let (_, initial): (String, u64) = admin.query_first(REFUSALS).await.unwrap().unwrap();
        let (connected, refused, final_count, after) = with_a_limit(&mut admin, async |admin| {
            let connected = connect(admin.opts(), clients).await;
            let refused = provoke_refusals(admin.opts()).await;
            let final_count = after_the_last_is_counted(admin, initial + u64::from(NEW_ERRORS)).await;
            // The answer comes while the limit still holds, so there has to be room for whoever asks.
            until_open(admin, 1 + clients.iter().map(|(_, connections)| connections).sum::<usize>()).await;
            let after = reader.capture(&mut captures, "connection-refusals", operational()).await;
            (connected, refused, final_count, after)
        })
        .await;
        for connection in connected {
            connection.disconnect().await.unwrap();
        }
        assert_eq!(refused.unwrap(), [1040; NEW_ERRORS as usize]);
        assert_eq!(final_count.checked_sub(initial), Some(NEW_ERRORS.into()));

        let earlier = original_evidence(&before);
        let latest = after_the_read(&earlier, original_evidence(&after));
        let at = &after.manifest.description.as_ref().unwrap().observation.snapshot().unwrap().observed_until;
        let update = latest.observe(None, &[], at).unwrap();
        let interval = update
            .revisions
            .iter()
            .find_map(|revision| match revision.episode.signal.counter_interval()? {
                CounterIncidentInterval::Mysql(MysqlChange::Operational(OperationalChange::ConnectionRefusals(
                    interval,
                ))) => Some(interval),
                _ => None,
            })
            .expect("the recorded refusals must produce an incident");
        assert_eq!(interval.increase(), Some(NEW_ERRORS.into()));
        assert_eq!(interval.before.reference.capture, before.manifest.capture);
        assert_eq!(interval.seconds_since_flush.reference.capture, after.manifest.capture);
        assert_eq!(before.manifest.source_queries, after.manifest.source_queries);

        let ConnectionClients::Seen { in_use, gap: None } = &interval.clients else {
            panic!("{version}: {:?}", interval.clients)
        };
        assert_eq!(in_use.allowed.get(), u64::from(FIXTURE_MAX_CONNECTIONS), "{version}");
        assert_eq!(in_use.reference.capture, after.manifest.capture);
        // Without the applications, all of them have the same login.
        let login = admin.opts().user().unwrap().to_owned();
        let expected = if shows_names { stands_out.to_owned() } else { format!("Login {login}") };
        assert_eq!(named_by(interval, &interval.after.reference), [expected], "{version}: {in_use:?}");
        assert_eq!(in_use.applications == ApplicationNames::Shown, shows_names, "{version}");
        assert_eq!(in_use.largest.login.as_ref().map(ToString::to_string), Some(login), "{version}");
        tells_when_the_most_were_open(in_use, &version, &before);
    }
    admin.disconnect().await.unwrap();
}

/// MariaDB says it since 11.0, and MySQL since 5.7.
fn tells_when_the_most_were_open(in_use: &ConnectionsInUse, version: &str, before: &Captured) {
    let flavor = Flavor::of_version(version);
    let says_it = flavor == Flavor::Mysql || flavor.version_at_least(version, [11, 0, 0]);
    assert_eq!(in_use.most.is_some(), says_it, "{version}: {:?}", in_use.most);
    let Some(most) = &in_use.most else { return };
    println!("{version}: {} were open at {}, and {} at {}", most.open, most.at, in_use.open, in_use.at);
    let second = |at: &str| parse_utc_instant(at).unwrap().timestamp();
    let from = &before.manifest.description.as_ref().unwrap().observation.snapshot().unwrap().observed_from;
    assert!(most.open >= in_use.open && second(&most.at) <= second(&in_use.at), "{version}: {in_use:?}");
    assert!(second(&most.at) >= second(from), "{version}: it's from before the first read: {in_use:?}");
}

/// Tests before this one can have had hundreds of sessions. Newer releases of MariaDB want to hear that it's for everybody.
async fn forget_the_most(admin: &mut Conn) {
    if admin.query_drop("FLUSH GLOBAL STATUS").await.is_err() {
        admin.query_drop("FLUSH STATUS").await.unwrap();
    }
}

/// The server says in whole seconds how long it has counted. A read that comes just after its start can't tell whether the
/// counters began before it, so it's right to compare nothing.
async fn until_the_counters_have_an_age(admin: &mut Conn) {
    const SECONDS: u64 = 3;
    let age = "SHOW GLOBAL STATUS LIKE 'Uptime_since_flush_status'";
    while admin.query_first::<(String, u64), _>(age).await.unwrap().unwrap().1 < SECONDS {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// MariaDB counts a refusal when it closes the connection, and that's after its answer. So whoever has the answer can come
/// too early for the count. Says what the server counted, also if that isn't what was expected.
async fn after_the_last_is_counted(admin: &mut Conn, expected: u64) -> u64 {
    let mut counted = 0;
    for _ in 0..50 {
        (_, counted) = admin.query_first::<(String, u64), _>(REFUSALS).await.unwrap().unwrap();
        if counted >= expected {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    counted
}

/// The server ends a session a little after its client has left.
async fn until_open(admin: &mut Conn, expected: usize) {
    let mut open = 0;
    for _ in 0..100 {
        let connected = "SHOW GLOBAL STATUS LIKE 'Threads_connected'";
        (_, open) = admin.query_first::<(String, usize), _>(connected).await.unwrap().unwrap();
        if open == expected {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("{open} and not {expected} sessions are open after ten seconds");
}

/// Afterwards the server lets in as many as before, also if `work` fails: the tests after this one need their connections.
async fn with_a_limit<T>(admin: &mut Conn, work: impl AsyncFnOnce(&mut Conn) -> T) -> T {
    let before: u32 = admin.query_first("SELECT @@GLOBAL.max_connections").await.unwrap().unwrap();
    admin.query_drop(format!("SET GLOBAL max_connections={FIXTURE_MAX_CONNECTIONS}")).await.unwrap();
    let done = AssertUnwindSafe(work(admin)).catch_unwind().await;
    admin.query_drop(format!("SET GLOBAL max_connections={before}")).await.unwrap();
    done.unwrap_or_else(|failure| resume_unwind(failure))
}

/// The driver of these tests announces the name of the application only once the connection is encrypted, and the server
/// listens to what was announced before. So these connect without encryption. Other drivers announce it in time.
async fn connect(options: &Opts, clients: &[(&str, usize)]) -> Vec<Conn> {
    let mut connected = Vec::new();
    for (application, connections) in clients {
        let plain = OptsBuilder::from_opts(options.clone()).ssl_opts(None);
        let named = plain.connect_attribute("program_name", *application);
        for _ in 0..*connections {
            connected.push(Conn::new(named.clone()).await.unwrap());
        }
    }
    connected
}

async fn provoke_refusals(options: &Opts) -> std::result::Result<Vec<u16>, NativeError> {
    let mut connections = Vec::new();
    let mut codes = Vec::new();
    // The original administration connection occupies one slot. The server may reserve one more for an admin.
    for _ in 0..FIXTURE_MAX_CONNECTIONS + NEW_ERRORS {
        match Conn::new(options.clone()).await {
            Ok(connection) => connections.push(connection),
            Err(NativeError::Server(error)) => {
                codes.push(error.code);
                if codes.len() == NEW_ERRORS as usize {
                    break;
                }
            }
            Err(error) => return Err(error),
        }
    }
    for connection in connections {
        connection.disconnect().await?;
    }
    Ok(codes)
}
