//! How many connections are Culprit's own, by the mark that each of its sessions sets for itself.
use super::*;
use crate::{connect::Scope, read::QueryRead};
use culprit_mysql_knowledge::{reads::session::OWN_SESSION, scan::pressure::OWN_SESSIONS_MARKED_SQL};
use mysql_async::prelude::Queryable;

const MARKED: &str = "SELECT COUNT(*) FROM performance_schema.user_variables_by_thread v
    JOIN performance_schema.threads t ON t.THREAD_ID=v.THREAD_ID WHERE v.VARIABLE_NAME=? AND t.PROCESSLIST_ID=?";
const NAMED: &str = "SELECT COUNT(*) FROM performance_schema.session_connect_attrs
    WHERE ATTR_NAME='program_name' AND ATTR_VALUE='culprit' AND PROCESSLIST_ID=?";

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_session_of_culprit_that_does_nothing_is_counted_with_and_without_encryption() {
    let mut admin = LockScene::connect(&fixture()).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    // MariaDB makes itself a certificate only since 11.4. MySQL 8.4 always has one and doesn't say so any more.
    let encrypts: Option<(String, String)> = admin.query_first("SHOW GLOBAL VARIABLES LIKE 'have_ssl'").await.unwrap();
    let encrypts = encrypts.is_none_or(|(_, answer)| answer == "YES");
    for mode in ["DISABLED", "REQUIRED"] {
        let options = [("ssl-mode".to_owned(), mode.to_owned())].into();
        let provider = crate::MysqlProvider::new(&ConnectionSpec { options, ..fixture_spec() }).unwrap();
        let session = || ReadSession::new(provider.connector.clone(), CollectionBudget::default(), Scope::Server);
        let mut idle = session();
        const ITSELF: &str = "SELECT CONNECTION_ID() AS id, @@SESSION.lock_wait_timeout AS gives_up_after,
            CAST(@culprit_session AS UNSIGNED) AS mark";
        let itself = idle.read(ITSELF, vec![], 1).await;
        if mode == "REQUIRED" && !encrypts {
            println!("{version} has no certificate, so only the plain connection was tried");
            assert!(itself.is_err(), "{version}");
            continue;
        }
        let itself = itself.unwrap().remove(0);
        let read = |column| itself.unsigned(column).unwrap();
        assert_eq!((read("gives_up_after"), read("mark")), (Some(2), Some(1)), "{version}, {mode}");

        let id = read("id").unwrap();
        let marked: Option<u64> = admin.exec_first(MARKED, (OWN_SESSION, id)).await.unwrap();
        assert_eq!(marked, Some(1), "{version}, {mode}");
        let mut asking = session();
        let counted = asking.read(OWN_SESSIONS_MARKED_SQL, vec![OWN_SESSION.into()], 1).await.unwrap();
        assert!(counted[0].unsigned("n").unwrap() >= Some(2), "{version}, {mode}: the idle one, and the one that asks");

        // Once this fails with encryption, the driver has the repair. Then the name is enough, and the mark can go.
        let named: Option<u64> = admin.exec_first(NAMED, (id,)).await.unwrap();
        assert_eq!(named, Some(u64::from(mode == "DISABLED")), "{version}, {mode}");
        for session in [idle, asking] {
            let mut session = session;
            assert_eq!(session.close().await, SourceShutdown::Quiescent);
        }
    }
    admin.disconnect().await.unwrap();
}
