//! What a server says about its own changes since a point in time. The clocks of these servers aren't in UTC.
use super::*;
use crate::connect::Flavor;
use culprit_model::catalog::CatalogEventKind;

const DATABASE: &str = "culprit_recorded_changes";
const SETTINGS: [(&str, u64); 3] = [("max_connect_errors", 101), ("net_retry_count", 11), ("slow_launch_time", 3)];
const NOW: &str = "SELECT DATE_FORMAT(UTC_TIMESTAMP(),'%Y-%m-%dT%H:%i:%sZ')";
/// Most of these times have whole seconds.
const NEXT_SECOND: &str = "DO SLEEP(1.1)";

async fn run(admin: &mut Conn, sql: &str) {
    admin.query_drop(format!("/* culprit */ {sql}")).await.unwrap();
}

/// A table, a routine, a trigger and a setting, and then the next second.
async fn change(admin: &mut Conn, name: &str, (setting, value): (&str, u64)) {
    for sql in [
        format!("CREATE TABLE {DATABASE}.{name}_table(id INT PRIMARY KEY)"),
        format!("CREATE PROCEDURE {DATABASE}.{name}_routine() SELECT 1"),
        format!(
            "CREATE TRIGGER {DATABASE}.{name}_trigger BEFORE INSERT ON {DATABASE}.host
             FOR EACH ROW SET NEW.id=NEW.id"
        ),
        format!("SET GLOBAL {setting}={value}"),
        NEXT_SECOND.into(),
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
    run(&mut admin, &format!("DROP DATABASE IF EXISTS {DATABASE}")).await;
    run(&mut admin, &format!("CREATE DATABASE {DATABASE}")).await;
    run(&mut admin, &format!("CREATE TABLE {DATABASE}.host(id INT PRIMARY KEY)")).await;

    change(&mut admin, "earlier", SETTINGS[0]).await;
    let since: String = admin.query_first(format!("/* culprit */ {NOW}")).await.unwrap().unwrap();
    run(&mut admin, NEXT_SECOND).await;
    change(&mut admin, "first", SETTINGS[1]).await;
    change(&mut admin, "second", SETTINGS[2]).await;
    let until: String = admin.query_first(format!("/* culprit */ {NOW}")).await.unwrap().unwrap();
    let provider = crate::MysqlProvider::new(&connection_spec(Some(DATABASE.into()))).unwrap();
    let changes = provider.recorded_changes(&since).await;
    let dates_settings: u64 = admin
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
    run(&mut admin, &format!("DROP DATABASE {DATABASE}")).await;
    admin.disconnect().await.unwrap();

    let mysql_8 =
        connector.flavor() == Flavor::Mysql && culprit_model::version_at_least(connector.version().unwrap(), [8, 0, 0]);
    assert_eq!(dates_settings, u64::from(mysql_8), "MariaDB and MySQL 5.7 don't say when a setting was changed");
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
