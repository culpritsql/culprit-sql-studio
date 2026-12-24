//! The last guard before a KILL, on a real server: every condition refuses by itself and leaves the session alone.
//! Each target is a session that this test opened. The one system session is a target that KILL refuses as well.
use super::*;
use crate::{
    conn::{MsClient, SessionKind},
    read::Parameter,
    test_support::{batch, config, connect, session_id},
};
use culprit_protocol::{CollectionBudget, SourceShutdown};

/// The values the guard compares, all of them right for one session.
#[derive(Clone)]
struct Guard {
    id: u64,
    login: String,
    database: String,
    writable: i64,
}

impl Guard {
    /// Whether the server says that it sent the signal.
    async fn signals(&self, reader: &mut ReadSession) -> bool {
        let parameters = vec![
            Parameter::Integer(self.id as i64),
            Parameter::Text(self.login.clone()),
            Parameter::Text(self.database.clone()),
            Parameter::Integer(self.writable),
        ];
        let rows = reader.query(&guarded_kill(self.id), parameters, 1).await.map_err(ReadError::into_error).unwrap();
        crate::read::boolean(&rows[0], "signalled").unwrap()
    }
}

/// The session's login time as the product reads it, and only when the session passes the check for a finished login.
async fn login(reader: &mut ReadSession, id: u64) -> String {
    let sql = format!(
        "SELECT /* culprit fixture */ CONVERT(varchar(40),CAST(s.login_time AS datetime2),126) AS login \
         FROM sys.dm_exec_sessions s WHERE s.session_id=@P1 AND {ESTABLISHED_SESSION_SQL}"
    );
    let rows = reader.query(&sql, vec![Parameter::Integer(id as i64)], 2).await.map_err(ReadError::into_error).unwrap();
    assert_eq!(rows.len(), 1, "session {id} has finished its login");
    rows[0].string("login")
}

/// Whether the server still lists this login of the session; its number can belong to another one by now.
async fn is_listed(client: &mut MsClient, session: &Guard) -> bool {
    let sql = format!(
        "SELECT /* culprit fixture */ COUNT(*) AS sessions FROM sys.dm_exec_sessions s \
         WHERE s.session_id={} AND CONVERT(varchar(40),CAST(s.login_time AS datetime2),126)='{}'",
        session.id, session.login
    );
    crate::conn::query_one(client, &sql).await.unwrap().f64("sessions") != Some(0.0)
}

async fn number(client: &mut MsClient) -> u64 {
    session_id(client).await.parse().unwrap()
}

/// One session answers and still has its transaction open.
async fn assert_untouched(client: &mut MsClient, case: &str) {
    let row = crate::conn::query_one(client, "SELECT /* culprit fixture */ @@TRANCOUNT AS transactions").await;
    assert_eq!(row.unwrap().f64("transactions"), Some(1.0), "{case}");
}

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn one_wrong_value_keeps_the_session_and_the_right_ones_end_it() {
    let port = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap().parse::<u16>().unwrap();
    let password = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap();
    let database = format!("culprit_guard_{}_{}", std::process::id(), chrono::Utc::now().timestamp_millis());
    let open = |database: &str, application: &str| {
        let config = config(port, database, &password, application);
        async move { connect(&config, SessionKind::User).await.unwrap() }
    };
    let mut admin = open("master", "guard-admin").await;
    batch(&mut admin, &format!("CREATE DATABASE [{database}]")).await;
    batch(
        &mut admin,
        &format!(
            "USE [{database}];CREATE TABLE dbo.fixture(id int PRIMARY KEY,n int);INSERT dbo.fixture VALUES(1,0),(2,0)"
        ),
    )
    .await;
    let mut victim = open(&database, "guard-victim").await;
    batch(&mut victim, "BEGIN TRAN;UPDATE dbo.fixture SET n=1 WHERE id=1").await;
    let mut other_culprit = open(&database, "Culprit").await;
    batch(&mut other_culprit, "BEGIN TRAN;UPDATE dbo.fixture SET n=1 WHERE id=2").await;

    // This reader isn't called Culprit, so only the check for the own session protects it.
    let pool = std::sync::Arc::new(Pool::new(config(port, &database, &password, "guard-reader"), None));
    let mut reader = ReadSession::new(pool, CollectionBudget::default());
    let own = "SELECT /* culprit fixture */ CONVERT(varchar(16),@@SPID) AS id";
    let own = reader.query(own, vec![], 1).await.map_err(ReadError::into_error).unwrap()[0].string("id");
    let system = format!(
        "SELECT TOP (1) /* culprit fixture */ CONVERT(varchar(16),s.session_id) AS id FROM sys.dm_exec_sessions s \
         WHERE s.is_user_process=0 AND s.session_id<=50 AND {ESTABLISHED_SESSION_SQL} ORDER BY s.session_id"
    );
    let system = crate::conn::query_one(&mut admin, &system).await.unwrap().string("id");

    let id = number(&mut victim).await;
    let right = Guard { id, login: login(&mut reader, id).await, database: database.clone(), writable: 1 };
    let mut another_tick = right.login.clone();
    let last = another_tick.pop().and_then(|digit| digit.to_digit(10)).unwrap();
    another_tick.push(char::from_digit((last + 1) % 10, 10).unwrap());

    let mut cases = vec![
        ("another login time", Guard { login: another_tick, ..right.clone() }),
        ("another database", Guard { database: "master".into(), ..right.clone() }),
        ("a database that can't be written", Guard { writable: 0, ..right.clone() }),
    ];
    let others = [
        ("the session that asks", own.parse().unwrap()),
        ("another Culprit", number(&mut other_culprit).await),
        ("a session of the server", system.parse().unwrap()),
    ];
    for (case, id) in others {
        cases.push((case, Guard { id, login: login(&mut reader, id).await, ..right.clone() }));
    }
    for (case, wrong) in &cases {
        assert!(!wrong.signals(&mut reader).await, "{case}");
        assert_untouched(&mut victim, case).await;
        assert_untouched(&mut other_culprit, case).await;
    }

    assert!(right.signals(&mut reader).await);
    let answer = match victim.simple_query("SELECT 1").await {
        Ok(stream) => stream.into_results().await.map(drop),
        Err(error) => Err(error),
    };
    assert!(answer.is_err(), "the ended session no longer answers");
    // This read waits until the server has undone the open transaction.
    let kept = crate::conn::query_one(&mut admin, "SELECT /* culprit fixture */ n FROM dbo.fixture WHERE id=1").await;
    assert_eq!(kept.unwrap().f64("n"), Some(0.0));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while is_listed(&mut admin, &right).await {
        assert!(tokio::time::Instant::now() < deadline, "the ended session is still listed");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_untouched(&mut other_culprit, "after the right session has ended").await;

    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    drop((reader, victim, other_culprit));
    batch(
        &mut admin,
        &format!(
            "USE master;ALTER DATABASE [{database}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;DROP DATABASE [{database}]"
        ),
    )
    .await;
}
