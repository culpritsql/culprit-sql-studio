//! What a server says about its own changes since a point in time. The clocks of these servers aren't in UTC.
use super::*;
use crate::connect::Flavor;
use culprit_model::catalog::CatalogEventKind;

const DATABASE: &str = "culprit_recorded_changes";
/// A database with almost the same name also changes. MariaDB lists its triggers for both.
const OTHER: &str = "Culprit_Recorded_Changes";
const SETTINGS: [(&str, u64); 3] = [("max_connect_errors", 101), ("net_retry_count", 11), ("slow_launch_time", 3)];
const NOW: &str = "SELECT DATE_FORMAT(UTC_TIMESTAMP(),'%Y-%m-%dT%H:%i:%sZ')";
/// Most of these times have whole seconds.
const NEXT_SECOND: &str = "DO SLEEP(1.1)";

async fn run(admin: &mut Conn, sql: &str) {
    admin.query_drop(format!("/* culprit */ {sql}")).await.unwrap();
}

/// A table, a routine, a trigger and a setting, and then the next second.
async fn change(admin: &mut Conn, name: &str, (setting, value): (&str, u64)) {
    objects(admin, DATABASE, name).await;
    for sql in [format!("SET GLOBAL {setting}={value}"), NEXT_SECOND.into()] {
        run(admin, &sql).await;
    }
}

async fn objects(admin: &mut Conn, database: &str, name: &str) {
    for sql in [
        format!("CREATE TABLE {database}.{name}_table(id INT PRIMARY KEY)"),
        format!("CREATE PROCEDURE {database}.{name}_routine() SELECT 1"),
        format!(
            "CREATE TRIGGER {database}.{name}_trigger BEFORE INSERT ON {database}.host
             FOR EACH ROW SET NEW.id=NEW.id"
        ),
    ] {
        run(admin, &sql).await;
    }
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn changes_after_the_given_time_come_back_and_no_others_with_the_newest_first() {
    let connector = connector();
    let mut admin = connector.connect(Scope::Server).await.unwrap();
    run(&mut admin, "SET SESSION TRANSACTION READ WRITE").await;
    let mut original = Vec::new();
    for (name, _) in SETTINGS {
        let value: u64 = admin.query_first(format!("/* culprit */ SELECT @@GLOBAL.{name}")).await.unwrap().unwrap();
        original.push((name, value));
    }
    for database in [DATABASE, OTHER] {
        run(&mut admin, &format!("DROP DATABASE IF EXISTS {database}")).await;
        run(&mut admin, &format!("CREATE DATABASE {database}")).await;
        run(&mut admin, &format!("CREATE TABLE {database}.host(id INT PRIMARY KEY)")).await;
    }

    change(&mut admin, "earlier", SETTINGS[0]).await;
    let since: String = admin.query_first(format!("/* culprit */ {NOW}")).await.unwrap().unwrap();
    run(&mut admin, NEXT_SECOND).await;
    change(&mut admin, "first", SETTINGS[1]).await;
    objects(&mut admin, OTHER, "other").await;
    change(&mut admin, "second", SETTINGS[2]).await;
    let until: String = admin.query_first(format!("/* culprit */ {NOW}")).await.unwrap().unwrap();
    let provider = crate::MysqlProvider::new(&connection_spec(Some(DATABASE.into()))).unwrap();
    let changes = provider.recorded_changes(&since).await;
    let dated_by_the_server: u64 = admin
        .query_first(
            "/* culprit */ SELECT COUNT(*) FROM information_schema.TABLES
              WHERE TABLE_SCHEMA='performance_schema' AND TABLE_NAME='variables_info'",
        )
        .await
        .unwrap()
        .unwrap();
    for (name, value) in original {
        run(&mut admin, &format!("SET GLOBAL {name}={value}")).await;
    }
    for database in [DATABASE, OTHER] {
        run(&mut admin, &format!("DROP DATABASE {database}")).await;
    }
    admin.disconnect().await.unwrap();

    let mysql_8 = dates_settings(&connector);
    assert_eq!(dated_by_the_server, u64::from(mysql_8), "MariaDB and MySQL 5.7 don't say when a setting was changed");
    let own = |name: &str| format!("{DATABASE}.{name}");
    let mut expected = vec![
        (CatalogEventKind::Table, own("second_table")),
        (CatalogEventKind::Table, own("first_table")),
        (CatalogEventKind::Code, own("second_routine")),
        (CatalogEventKind::Code, own("first_routine")),
        (CatalogEventKind::Code, "second_trigger".into()),
        (CatalogEventKind::Code, "first_trigger".into()),
    ];
    if mysql_8 {
        expected.extend([SETTINGS[2], SETTINGS[1]].map(|(name, _)| (CatalogEventKind::Setting, name.into())));
    }
    let changes = changes.unwrap();
    let found = changes.iter().map(|change| (change.kind, change.subject.clone())).collect::<Vec<_>>();
    assert_eq!(found, expected);
    for change in changes {
        assert!(since < change.at && change.at <= until, "{} at {}, not in UTC", change.subject, change.at);
    }
}

fn dates_settings(connector: &Connector) -> bool {
    connector.flavor() == Flavor::Mysql && culprit_model::version_at_least(connector.version().unwrap(), [8, 0, 0])
}

type Told = (Vec<String>, Option<(String, String)>);

/// What a login is told about the settings since then: the dated ones, and those without a date with the reason.
async fn told(spec: &ConnectionSpec, since: &str) -> Told {
    let changes = crate::MysqlProvider::new(spec).unwrap().recorded_changes(since).await.unwrap();
    let dated = changes.iter().filter(|change| change.kind == CatalogEventKind::Setting);
    let gap =
        changes.iter().find(|change| change.kind == CatalogEventKind::NotCompared && change.subject == "settings");
    let gap = gap.map(|gap| (gap.title.render(), gap.detail.as_ref().unwrap().render()));
    (dated.map(|change| change.subject.clone()).collect(), gap)
}

/// These have no date, for this reason. The answer is what has one.
fn unknown((dated, gap): Told, names: &[&str], end: &str) -> Vec<String> {
    let (title, reason) = gap.unwrap();
    for name in names {
        assert!(title.contains(name) && !dated.iter().any(|dated| dated == name), "{name}: {title}");
    }
    assert!(reason.contains(end), "{reason}");
    dated
}

/// The next start takes this value over. The answer is a time before that.
pub(super) async fn set_for_the_next_start() -> String {
    let connector = connector();
    let mut admin = connector.connect(Scope::Server).await.unwrap();
    let since: String = admin.query_first(format!("/* culprit */ {NOW}")).await.unwrap().unwrap();
    run(&mut admin, NEXT_SECOND).await;
    if dates_settings(&connector) {
        run(&mut admin, "SET PERSIST_ONLY interactive_timeout=28700").await;
    }
    admin.disconnect().await.unwrap();
    since
}

/// Only for the last test of a server: it leaves no room for the statistics of new statements.
pub(super) async fn what_a_restart_and_full_statistics_hide(port: u16, before_the_start: &str) {
    // Without a database nothing is read. Every server has this one.
    let spec = ConnectionSpec { port: Some(port), ..connection_spec(Some("mysql".into())) };
    let connector = Connector::new(&spec).unwrap();
    let mut admin = connector.connect(Scope::Server).await.unwrap();
    if !dates_settings(&connector) {
        assert_eq!(told(&spec, before_the_start).await, (vec![], None), "it dates no setting");
        return admin.disconnect().await.unwrap();
    }
    let value: u64 = admin.query_first("/* culprit */ SELECT @@GLOBAL.interactive_timeout").await.unwrap().unwrap();
    assert_eq!(value, 28_700, "the start took it over");
    unknown(told(&spec, before_the_start).await, &["interactive_timeout"], "the server restarted");

    let room: u64 =
        admin.query_first("/* culprit */ SELECT @@GLOBAL.performance_schema_digests_size").await.unwrap().unwrap();
    for column in 0..room {
        run(&mut admin, &format!("SELECT 1 AS c{column}")).await;
    }
    // The time after them has whole seconds. A fast machine is through with all of them in the second in which the server
    // started, and then the statistics would begin after that time.
    run(&mut admin, NEXT_SECOND).await;
    let since: String = admin.query_first(format!("/* culprit */ {NOW}")).await.unwrap().unwrap();
    run(&mut admin, NEXT_SECOND).await;
    run(&mut admin, "SET GLOBAL net_read_timeout=34").await;
    let full = told(&spec, &since).await;
    for sql in ["SET GLOBAL net_read_timeout=DEFAULT", "RESET PERSIST interactive_timeout"] {
        run(&mut admin, sql).await;
    }
    admin.disconnect().await.unwrap();
    assert!(unknown(full, &["net_read_timeout"], "they are full").is_empty());
}

/// MySQL keeps one date for a setting, and every session moves it for its own value, Culprit's included.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_session_that_sets_its_own_value_changes_nothing_for_the_server() {
    const READER: &str = "culprit_no_statistics";
    let connector = connector();
    let mut admin = connector.connect(Scope::Server).await.unwrap();
    let mut application = connector.connect(Scope::Server).await.unwrap();
    let mysql_8 = dates_settings(&connector);
    let original: u64 = admin.query_first("/* culprit */ SELECT @@GLOBAL.net_read_timeout").await.unwrap().unwrap();
    for sql in [
        "SET SESSION TRANSACTION READ WRITE".into(),
        format!("DROP DATABASE IF EXISTS {DATABASE}_own"),
        format!("CREATE DATABASE {DATABASE}_own"),
        format!("CREATE PROCEDURE {DATABASE}_own.set_it() SET GLOBAL net_read_timeout=33"),
        format!("DROP USER IF EXISTS '{READER}'@'%'"),
        format!("CREATE USER '{READER}'@'%' IDENTIFIED BY '{READER}'"),
        format!("GRANT SELECT ON {DATABASE}_own.* TO '{READER}'@'%'"),
    ] {
        run(&mut admin, &sql).await;
    }
    if mysql_8 {
        for table in ["variables_info", "variables_by_thread", "threads"] {
            run(&mut admin, &format!("GRANT SELECT ON performance_schema.{table} TO '{READER}'@'%'")).await;
        }
    }
    let database = || connection_spec(Some(format!("{DATABASE}_own")));
    let own = database();
    let limited = ConnectionSpec { user: Some(READER.into()), password: Some(READER.into()), ..database() };
    let now = format!("/* culprit */ {NOW}");
    let since: String = admin.query_first(&now).await.unwrap().unwrap();
    run(&mut admin, NEXT_SECOND).await;
    run(&mut admin, "SET GLOBAL net_read_timeout=31").await;
    // The driver of an application does this when it connects.
    run(&mut application, "SET SESSION net_read_timeout=32, sort_buffer_size=400000, read_rnd_buffer_size=400000")
        .await;
    let recent = told(&own, &since).await;
    // The server started after this, so its statistics don't reach back.
    let all = told(&own, "2020-01-01T00:00:00Z").await;
    let refused = told(&limited, &since).await;
    run(&mut admin, NEXT_SECOND).await;
    let since: String = admin.query_first(&now).await.unwrap().unwrap();
    run(&mut admin, NEXT_SECOND).await;
    run(&mut admin, &format!("CALL {DATABASE}_own.set_it()")).await;
    let in_a_procedure = told(&own, &since).await;
    for sql in [
        format!("SET GLOBAL net_read_timeout={original}"),
        format!("DROP DATABASE {DATABASE}_own"),
        format!("DROP USER '{READER}'@'%'"),
    ] {
        run(&mut admin, &sql).await;
    }
    application.disconnect().await.unwrap();
    admin.disconnect().await.unwrap();

    if !mysql_8 {
        for answer in [recent, all, refused, in_a_procedure] {
            assert_eq!(answer, (vec![], None), "it dates no setting");
        }
        return;
    }
    assert_eq!(recent, (vec!["net_read_timeout".into()], None));
    // Culprit sets the last one in each of its own sessions. No other test may set one of these for the server, because its
    // statement would date the setting.
    let moved = ["sort_buffer_size", "read_rnd_buffer_size", "lock_wait_timeout"];
    let dated = unknown(all, &moved, "the server restarted");
    assert!(dated.iter().any(|name| name == "net_read_timeout"), "its statement is known: {dated:?}");
    assert!(unknown(refused, &["net_read_timeout"], "denied").is_empty());
    assert!(unknown(in_a_procedure, &["net_read_timeout"], "what a procedure or an EXECUTE runs").is_empty());
}
