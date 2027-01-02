//! What MySQL 9.7 answers while anybody runs a statement that it can't show in its own lists of the sessions and transactions. On
//! every other server the same questions get the usual answers.
use super::*;
use crate::read::native_acceptance::{SLOW_CATALOG, verify};
use culprit_mysql_knowledge::reads::server_lists::test_support::{other_form, other_forms};
use mysql_async::{Conn, Params, Row, prelude::Queryable};

/// The beginning of an image. None of these bytes begins a letter.
const IMAGE: &[u8] = b"\xff\xd8\xff\xe0JFIF";
const REFUSED: u16 = 3854;
const SESSIONS: &str = "SELECT ID,USER,HOST,DB,COMMAND,STATE FROM information_schema.PROCESSLIST
    WHERE COMMAND<>'Daemon' AND USER<>'system user' AND ID<>CONNECTION_ID() ORDER BY ID";
const LIMITED: &str = "culprit_lists";

/// Somebody else who runs a statement with an image in it, until this test is through.
struct Image {
    id: u32,
    runs: tokio::task::JoinHandle<mysql_async::Result<()>>,
}

impl Image {
    async fn run(connector: &Arc<Connector>) -> Self {
        let mut session = connector.connect_unconfigured().await.unwrap();
        let id = session.id();
        let statement = [b"SELECT SLEEP(600), _binary'".as_slice(), IMAGE, b"'"].concat();
        let runs = tokio::spawn(async move { session.query_drop(statement).await });
        let image = Self { id, runs };
        let mut admin = connector.connect_unconfigured().await.unwrap();
        for _ in 0..200 {
            if image.is_at_work(&mut admin).await {
                admin.disconnect().await.unwrap();
                return image;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the statement with an image doesn't run");
    }

    async fn is_at_work(&self, admin: &mut Conn) -> bool {
        let sql =
            "SELECT COUNT(*) FROM performance_schema.threads WHERE PROCESSLIST_ID=? AND PROCESSLIST_COMMAND='Query'";
        !self.runs.is_finished() && admin.exec_first::<u64, _, _>(sql, (self.id,)).await.unwrap() == Some(1)
    }

    async fn end(self, admin: &mut Conn) {
        admin.query_drop(format!("KILL {}", self.id)).await.unwrap();
        let _ = self.runs.await;
    }
}

/// Whether the server refuses the list at this moment.
async fn is_refused(admin: &mut Conn) -> bool {
    match admin.query_drop("SELECT ID FROM information_schema.PROCESSLIST").await {
        Ok(()) => false,
        Err(mysql_async::Error::Server(error)) if error.code == REFUSED => true,
        Err(error) => panic!("{error}"),
    }
}

fn refuses(version: &str) -> bool {
    !version.contains("MariaDB") && culprit_model::version_at_least(version, [9, 0, 0])
}

async fn rows(admin: &mut Conn, sql: &str) -> Vec<String> {
    let rows: Vec<Row> = admin.query(sql).await.unwrap();
    rows.into_iter().map(|row| format!("{:?}", row.unwrap())).collect()
}

/// The reader swaps the lists in every statement that names one. A server takes each of them, also from a login with no more
/// rights than the guide asks for.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_server_that_can_refuse_its_lists_takes_every_statement_without_them() {
    let connector = connector_for(Some("culprit_smoke".into()));
    let mut admin = connector.connect_unconfigured().await.unwrap();
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    if !refuses(&version) {
        println!("{version} shows question marks there, or the bytes themselves");
        return admin.disconnect().await.unwrap();
    }
    for sql in [
        format!("DROP USER IF EXISTS '{LIMITED}'@'%'"),
        format!("CREATE USER '{LIMITED}'@'%' IDENTIFIED BY '{LIMITED}'"),
        format!("GRANT PROCESS, REPLICATION CLIENT ON *.* TO '{LIMITED}'@'%'"),
        format!("GRANT SELECT ON performance_schema.* TO '{LIMITED}'@'%'"),
        format!("GRANT SELECT ON sys.* TO '{LIMITED}'@'%'"),
        format!("GRANT SELECT ON culprit_smoke.* TO '{LIMITED}'@'%'"),
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let spec = ConnectionSpec {
        user: Some(LIMITED.into()),
        password: Some(LIMITED.into()),
        ..connection_spec(Some("culprit_smoke".into()))
    };
    let mut limited = Connector::new(&spec).unwrap().connect_unconfigured().await.unwrap();

    // Both lists have the same sessions, with the same login, host, database, command and state.
    let other = other_form(SESSIONS).unwrap();
    let idle = connector.connect_unconfigured().await.unwrap();
    for session in [&mut admin, &mut limited] {
        let (own, other) = (rows(session, SESSIONS).await, rows(session, &other).await);
        assert!(own.len() >= 2, "{version}: {own:?}");
        assert_eq!(own, other, "{version}");
    }

    let image = Image::run(&connector).await;
    assert!(is_refused(&mut admin).await && is_refused(&mut limited).await, "{version}");
    let forms = other_forms(&version);
    assert!(forms.len() > 10, "{}", forms.len());
    for (read, sql) in &forms {
        for (login, session) in [("root", &mut admin), ("the login of the guide", &mut limited)] {
            let prepared = session.prep(sql.as_str()).await;
            let prepared = prepared.unwrap_or_else(|error| panic!("{version}, {read}, {login}: {error}\n{sql}"));
            // With values that fit nobody, because the server only has to take the statement.
            let nobody = vec![mysql_async::Value::from(0u64); usize::from(prepared.num_params())];
            let answer = session.exec_drop(&prepared, Params::Positional(nobody)).await;
            answer.unwrap_or_else(|error| panic!("{version}, {read}, {login}: {error}\n{sql}"));
            session.close(prepared).await.unwrap();
        }
    }
    println!("{version}: {} statements without the server's own lists", forms.len());
    assert!(is_refused(&mut admin).await, "{version}: the image was there all the time");
    image.end(&mut admin).await;
    admin.query_drop(format!("DROP USER '{LIMITED}'@'%'")).await.unwrap();
    for session in [idle, limited, admin] {
        session.disconnect().await.unwrap();
    }
}

/// A reader that has its connection, and how many statements of that failed. Some settings exist only on one server.
async fn connected(connector: &Arc<Connector>) -> (ReadSession, u32) {
    let mut reader = ReadSession::new(connector.clone(), CollectionBudget::default(), Scope::Server);
    reader.read("SELECT 1 AS answer", vec![], 1).await.unwrap();
    let before = failures(&reader);
    (reader, before)
}

fn failures(reader: &ReadSession) -> u32 {
    reader.read_metrics().unwrap().templates.iter().map(|template| template.failures).sum()
}

async fn found(reader: &mut ReadSession, session: u32) -> Vec<u64> {
    let sql = "SELECT ID AS id FROM information_schema.PROCESSLIST WHERE ID=?";
    let rows = reader.read(sql, vec![Value::UInt(session.into())], 2).await.unwrap();
    rows.iter().map(|row| row.unsigned("id").unwrap().unwrap()).collect()
}

/// One reader asks the server's own list, then the other one. Once the statement has ended, the next reader has the server's own
/// again, and nobody has to restart anything for that.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_reader_goes_around_a_refusal_and_the_next_one_finds_the_servers_list_again() {
    let connector = connector();
    let mut admin = connector.connect_unconfigured().await.unwrap();
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let image = Image::run(&connector).await;
    let refuses = refuses(&version);
    assert_eq!(is_refused(&mut admin).await, refuses, "{version}");
    let (mut reader, before) = connected(&connector).await;
    for _ in 0..2 {
        assert_eq!(found(&mut reader, image.id).await, [u64::from(image.id)], "{version}");
        assert_eq!(reader.lists_are_refused(), refuses, "{version}");
    }
    assert_eq!(failures(&reader) - before, u32::from(refuses), "{version}: only the first question is refused");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);

    let ended = image.id;
    image.end(&mut admin).await;
    while is_refused(&mut admin).await {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (mut next, before) = connected(&connector).await;
    assert!(found(&mut next, ended).await.is_empty(), "{version}");
    assert!(!next.lists_are_refused(), "{version}");
    assert_eq!(failures(&next), before, "{version}");
    assert_eq!(next.close().await, SourceShutdown::Quiescent);
    admin.disconnect().await.unwrap();
}

/// Before Culprit stops a statement of its own, it looks up whether the connection still runs it. That list can be refused too.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_statement_is_stopped_while_an_image_runs_and_nobody_elses_is() {
    let connector = connector();
    let mut admin = connector.connect_unconfigured().await.unwrap();
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let image = Image::run(&connector).await;
    // The same statement as Culprit's, but from an application.
    let mut application = connector.connect_unconfigured().await.unwrap();
    let id = application.id();
    let works = tokio::spawn(async move { application.query_drop(SLOW_CATALOG).await });

    assert_eq!(is_refused(&mut admin).await, refuses(&version), "{version}");
    verify(connector.clone(), "beside-an-image").await;
    assert_eq!(is_refused(&mut admin).await, refuses(&version), "{version}: it still runs");
    assert!(image.is_at_work(&mut admin).await && !works.is_finished(), "{version}");
    image.end(&mut admin).await;
    admin.query_drop(format!("KILL {id}")).await.unwrap();
    let _ = works.await;
    admin.disconnect().await.unwrap();
}

/// A scan asks for the sessions and transactions in many places. Beside an image, it has the same answers as without one.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_scan_beside_an_image_lacks_no_source_that_it_has_without_one() {
    use culprit_model::SourceState::{Collected, Empty};
    let connector = connector_for(Some("culprit_smoke".into()));
    let mut admin = connector.connect_unconfigured().await.unwrap();
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let spec = connection_spec(Some("culprit_smoke".into()));
    let without = catalog_scan(&spec).await;
    let image = Image::run(&connector).await;
    let beside = catalog_scan(&spec).await;
    assert_eq!(is_refused(&mut admin).await, refuses(&version), "{version}: the image was there all the time");
    image.end(&mut admin).await;

    assert!(without.sources.len() > 20, "{version}: {}", without.sources.len());
    for source in &without.sources {
        let now = beside.sources.iter().find(|now| now.source == source.source);
        let now = now.unwrap_or_else(|| panic!("{version}: nothing about {:?}", source.source));
        // A list can have got its first row between the two scans, or lost its last.
        let alike =
            now.state == source.state || [now.state, source.state].iter().all(|s| matches!(s, Collected | Empty));
        assert!(alike, "{version}, {:?}: {:?} and then {:?}, {:?}", source.source, source.state, now.state, now.reason);
    }
    let all = serde_json::to_string(&beside.sources).unwrap() + &serde_json::to_string(&beside.notes).unwrap();
    assert!(!all.contains("3854") && !all.contains("JFIF"), "{version}: {all}");
    admin.disconnect().await.unwrap();
}
