//! A statement a person started has finished only when PostgreSQL says so.
use crate::PostgresProvider as Provider;
use culprit_model::statement_end::LeftBehind;
use culprit_postgres_portable::ID as ENGINE;

const STOPPED_CHANGE: LeftBehind = LeftBehind::RolledBack;

#[path = "../../../../../tests/support/pgwire_interruptions.rs"]
mod wire;

mod live {
    use super::wire::live::provider;
    use culprit_model::t;
    use std::time::Duration;

    #[tokio::test]
    #[ignore = "needs a disposable PostgreSQL server with dblink"]
    async fn live_a_stopped_statement_leaves_only_what_it_did_outside_its_transaction() {
        let (observer, person) = (provider(), provider());
        let table = format!("culprit_outside_{}", std::process::id());
        observer.execute("CREATE EXTENSION IF NOT EXISTS dblink", 1).await.unwrap();
        observer.execute(&format!("CREATE TABLE {table} (written text)"), 1).await.unwrap();
        let change = format!(
            "WITH inside AS (INSERT INTO {table} VALUES ('inside') RETURNING written),
             outside AS (SELECT dblink_exec('dbname=' || current_database(), 'INSERT INTO {table} VALUES (''outside'')'))
             SELECT pg_sleep(20) FROM inside, outside"
        );
        let rows = format!("SELECT written FROM {table}");
        let outside_is_there = async {
            while observer.run(&rows, 10).await.unwrap().rows.is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let error = culprit_read::stoppable(outside_is_there, person.execute(&change, 1)).await.unwrap().unwrap_err();
        assert_eq!(error.message, t!("model.statement_end.stopped"));
        assert_eq!(error.hint, Some(t!("model.statement_end.rolled_back")));
        assert_eq!(observer.run(&rows, 10).await.unwrap().rows, [["outside"]]);
        observer.execute(&format!("DROP TABLE {table}"), 1).await.unwrap();
    }
}
