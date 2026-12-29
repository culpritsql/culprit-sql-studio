//! Reproduce refused TCP logins after the reserved administrator slot is occupied on an owned server.
use super::*;
use culprit_mysql_knowledge::operational_history::OperationalChange;
use culprit_mysql_knowledge::own_histories::MysqlChange;
use support::{Conn, NativeError, Opts, Queryable};

const FIXTURE_MAX_CONNECTIONS: u32 = 10;
const REFUSALS: &str = "SHOW GLOBAL STATUS LIKE 'Connection_errors_max_connections'";

#[tokio::test]
#[ignore = "requires the nonce-owned standalone MySQL or MariaDB fixture"]
async fn operational_interval_explains_logins_refused_at_the_server_connection_limit() {
    let fixture = OwnedServer::open();
    let mut admin = fixture.control().await;
    until_the_counters_have_an_age(&mut admin).await;

    let mut captures = OwnedCaptures::new().unwrap();
    let before = fixture.capture(&mut captures, "connection-refusals").await;
    let (_, initial): (String, u64) = admin.query_first(REFUSALS).await.unwrap().unwrap();
    let previous_limit: u32 = admin.query_first("SELECT @@GLOBAL.max_connections").await.unwrap().unwrap();
    admin.query_drop(format!("SET GLOBAL max_connections={FIXTURE_MAX_CONNECTIONS}")).await.unwrap();
    let refused = provoke_refusals(admin.opts()).await;
    admin.query_drop(format!("SET GLOBAL max_connections={previous_limit}")).await.unwrap();
    assert_eq!(refused.unwrap(), [1040; NEW_ERRORS as usize]);
    let final_count = after_the_last_is_counted(&mut admin, initial + u64::from(NEW_ERRORS)).await;
    assert_eq!(final_count.checked_sub(initial), Some(NEW_ERRORS.into()));
    let after = fixture.capture(&mut captures, "connection-refusals").await;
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
    admin.disconnect().await.unwrap();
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
