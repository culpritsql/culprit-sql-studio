use super::super::*;
use culprit_model::error::{DatabaseCode, DatabaseFailure, FailureClass};
use culprit_protocol::{CollectionStop, SourceShutdown};
use tokio::net::TcpListener;

use crate::{
    interactive_tests::part,
    scripted_tds::{DONE, batch, login, rejection, reply},
};

const REJECTION: &str = "Client IP denied by the SQL firewall";

fn pool(listener: &TcpListener) -> Arc<Pool> {
    let mut config = Config::new();
    config.host("127.0.0.1");
    config.port(listener.local_addr().unwrap().port());
    config.authentication(AuthMethod::sql_server("fixture", "fixture"));
    config.encryption(EncryptionLevel::NotSupported);
    Arc::new(Pool::new(config, None))
}

async fn read_error(pool: &Arc<Pool>) -> Error {
    pool.observe(|reader| Box::pin(crate::read::one(reader, "SELECT 1"))).await.unwrap_err()
}

#[tokio::test]
async fn firewall_rejections_preserve_the_server_error_and_admit_the_next_read() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = pool(&listener);
    let server = tokio::spawn(async move {
        for code in [40615, 40914] {
            reply(&mut login(&listener).await, &rejection(code, REJECTION)).await;
        }
    });
    for code in [40615, 40914] {
        let error = read_error(&pool).await;
        assert_eq!(error.code, ErrorCode::ConnectionFailed);
        assert_eq!(error.diagnostic().unwrap().native_code(), Some(DatabaseCode::Number(code)));
        assert!(!error.message.contains(REJECTION));
        assert!(culprit_model::error::local_operation_error_detail(&error).unwrap().contains(REJECTION));
        assert_eq!(error.hint, Some(t!("provider.mssql.error.firewall.hint")));
        assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent);
    }
    server.await.unwrap();
}

#[test]
fn a_denied_database_context_reports_missing_access_without_disclosing_the_principal() {
    let error = server_error(916, "private principal".into());
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(error.diagnostic().unwrap().native_code(), Some(DatabaseCode::Number(916)));
    assert!(!error.message.contains("private principal"));
    assert_eq!(error.hint, Some(t!("provider.mssql.error.database.hint")));
    // The right that a read declares wouldn't open the database, so it isn't named instead.
    let error = culprit_read::name_missing_right(error, rights::STATE.named);
    assert_eq!(error.hint, Some(t!("provider.mssql.error.database.hint")));
    let access = culprit_model::error::SourceRefusal::missing_right(rights::DATABASE_ACCESS.named);
    assert_eq!(error.diagnostic().unwrap().refusal, Some(access));
}

#[test]
fn a_denied_view_names_the_right_that_the_read_declares_instead_of_a_grant_on_the_whole_server() {
    for code in [229, 230, 262, 297, 300, 371, 15247] {
        let named =
            culprit_read::name_missing_right(server_error(code, "private principal".into()), rights::STATE.named);
        let refusal = culprit_model::error::SourceRefusal::missing_right(rights::STATE.named);
        assert_eq!(named.hint, Some(refusal.message().render()), "{code}");
        assert_eq!(named.diagnostic().unwrap().refusal, Some(refusal), "{code}");
    }
}

#[tokio::test]
async fn rejected_logins_keep_their_cause_without_fencing_an_unopened_session() {
    let codes = [4060, 18452, 18456, 18470, 18486, 18487, 18488];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = pool(&listener);
    let server = tokio::spawn(async move {
        for code in codes {
            reply(&mut login(&listener).await, &rejection(code, REJECTION)).await;
        }
    });
    for code in codes {
        let error = read_error(&pool).await;
        assert_eq!(error.code, if code == 4060 { ErrorCode::NotFound } else { ErrorCode::AuthFailed });
        assert_eq!(error.diagnostic().unwrap().native_code(), Some(DatabaseCode::Number(code)));
        assert!(!error.message.contains(REJECTION));
        assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent);
    }
    server.await.unwrap();
}

/// During a failover or at a limit, SQL Server refuses the login. No statement of ours has been sent by then.
#[tokio::test]
async fn a_login_the_server_refuses_for_any_reason_admits_the_next_read() {
    let full = [40501, 10928, 10929, 10936, 49918, 49919, 49920];
    let codes = [&full[..], &[40613, 40197, 17892, 50000]].concat();
    let answers = codes.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = pool(&listener);
    let server = tokio::spawn(async move {
        for code in answers {
            reply(&mut login(&listener).await, &rejection(code, REJECTION)).await;
        }
    });
    let unavailable = Error::database(ErrorCode::ConnectionFailed, DatabaseFailure::Unavailable, None);
    for code in codes {
        let error = read_error(&pool).await;
        assert_eq!(error.diagnostic().unwrap().native_code(), Some(DatabaseCode::Number(code)));
        assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent, "{code}");
        // Only a limit makes the whole pool wait, and then no other statement of the same read may follow.
        let stop = CollectionStop::from_error(&error);
        assert_eq!(stop == CollectionStop::Pressure, full.contains(&code), "{code}");
        assert_eq!(stop == CollectionStop::DatabaseUnavailable, code == 40613, "{code}: the others of its pool go on");
        if full.contains(&code) {
            assert!(culprit_mssql_knowledge::session::stops_remaining_reads(&error), "{code}");
            assert_eq!(error.summary_message(), unavailable.summary_message());
        }
    }
    server.await.unwrap();
}

#[tokio::test]
async fn settings_the_server_refuses_admit_the_next_read() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = pool(&listener);
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let mut client = login(&listener).await;
            reply(&mut client, &DONE).await;
            assert!(batch(&mut client).await.contains("SET LOCK_TIMEOUT"));
            reply(&mut client, &rejection(40615, REJECTION)).await;
        }
    });
    for _ in 0..2 {
        let error = read_error(&pool).await;
        assert_eq!(error.diagnostic().unwrap().native_code(), Some(DatabaseCode::Number(40615)));
        assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent);
    }
    server.await.unwrap();
}

/// What the server sends before the connection closes.
#[derive(Clone, Copy, Debug)]
enum Lost {
    Nothing,
    /// An error, but not the end of the answer.
    PartOfTheAnswer,
}

async fn send_and_close(client: &mut tokio::net::TcpStream, lost: Lost) {
    if let Lost::PartOfTheAnswer = lost {
        let answer = rejection(40613, REJECTION);
        part(client, &answer[..answer.len() - DONE.len()]).await;
    }
}

/// No statement of ours has been sent by then, whatever the server would have said.
#[tokio::test]
async fn a_login_without_a_complete_answer_admits_the_next_read() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = pool(&listener);
    let server = tokio::spawn(async move {
        for lost in [Lost::Nothing, Lost::PartOfTheAnswer] {
            send_and_close(&mut login(&listener).await, lost).await;
        }
    });
    for lost in [Lost::Nothing, Lost::PartOfTheAnswer] {
        let error = read_error(&pool).await;
        assert_ne!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed, "{lost:?}");
        assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent, "{lost:?}");
    }
    server.await.unwrap();
}

#[tokio::test]
async fn settings_without_a_complete_answer_close_the_pool() {
    for lost in [Lost::Nothing, Lost::PartOfTheAnswer] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pool = pool(&listener);
        let server = tokio::spawn(async move {
            let mut client = login(&listener).await;
            reply(&mut client, &DONE).await;
            batch(&mut client).await;
            send_and_close(&mut client, lost).await;
        });
        assert_eq!(CollectionStop::from_error(&read_error(&pool).await), CollectionStop::CancellationUnconfirmed);
        assert_eq!(pool.source_shutdown(), SourceShutdown::Unconfirmed, "{lost:?}");
        server.await.unwrap();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShowplanPhase {
    Enable,
    Statement,
    Disable,
}

async fn showplan_with_denial_at(denied_phase: ShowplanPhase) -> Result<Option<Vec<String>>> {
    use ShowplanPhase::*;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connection = pool(&listener);
    let peer = tokio::spawn(async move {
        let mut socket = login(&listener).await;
        reply(&mut socket, &DONE).await;
        assert!(batch(&mut socket).await.contains("SET LOCK_TIMEOUT"));
        reply(&mut socket, &DONE).await;
        for (phase, sql) in
            [(Enable, "SET SHOWPLAN_XML ON"), (Statement, "SELECT 1"), (Disable, "SET SHOWPLAN_XML OFF")]
        {
            assert!(batch(&mut socket).await.contains(sql));
            if phase == denied_phase {
                reply(&mut socket, &rejection(262, sql)).await;
                if phase == Enable {
                    break;
                }
            } else {
                reply(&mut socket, &DONE).await;
            }
        }
    });
    let mut client = connection.connect(SessionKind::User).await.unwrap();
    let verdict = crate::statement::statement_types(&mut client, "SELECT 1", &Default::default()).await;
    peer.await.unwrap();
    verdict.map_err(crate::failure::Failure::into_error)
}

fn assert_permission_denied(error: Error) {
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(error.diagnostic().unwrap().native_code(), Some(DatabaseCode::Number(262)));
}

#[tokio::test]
async fn showplan_enable_denial_makes_the_statement_verdict_unavailable() {
    assert!(showplan_with_denial_at(ShowplanPhase::Enable).await.unwrap().is_none());
}

#[tokio::test]
async fn showplan_statement_denial_is_returned_after_reset() {
    assert_permission_denied(showplan_with_denial_at(ShowplanPhase::Statement).await.unwrap_err());
}

#[tokio::test]
async fn showplan_disable_denial_is_returned() {
    assert_permission_denied(showplan_with_denial_at(ShowplanPhase::Disable).await.unwrap_err());
}

#[tokio::test]
async fn parameter_advice_depends_on_the_native_code_and_only_applies_to_the_statement() {
    for (code, text, business_code, message, hint) in [
        (
            1050,
            "localized sentence",
            ErrorCode::InvalidInput,
            "This text starts with a parameter list ((@P1 int)…), which SQL Server only accepts from an application",
            Some(
                "Delete the leading parameter list and replace each parameter with a sample value of its type. Queries \
                Culprit captured open from Queries with the plan SQL Server actually used.",
            ),
        ),
        (
            137,
            "localized sentence",
            ErrorCode::InvalidInput,
            "This statement uses parameters, which SQL Server needs a value for",
            Some(
                "Replace each parameter with a sample value of its type (a quoted string for text, a number for an id) \
                and try again. Queries Culprit captured open from Queries with the plan SQL Server actually used.",
            ),
        ),
        (
            245,
            "only allowed for parameterized queries",
            ErrorCode::QueryFailed,
            "Database operation failed: Other failure (code 245)",
            None,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connection = pool(&listener);
        let peer = tokio::spawn(async move {
            let mut socket = login(&listener).await;
            reply(&mut socket, &DONE).await;
            assert!(batch(&mut socket).await.contains("SET LOCK_TIMEOUT"));
            reply(&mut socket, &DONE).await;
            assert!(batch(&mut socket).await.contains("SELECT"));
            reply(&mut socket, &rejection(code, text)).await;
        });
        let mut client = connection.connect(SessionKind::User).await.unwrap();
        let failure = crate::statement::run(&mut client, "SELECT 1", 1, &Default::default()).await.unwrap_err();
        let error = failure.into_error();
        assert_eq!(error.code, business_code);
        assert_eq!(error.message, message);
        assert_eq!(error.hint.as_deref(), hint);
        assert!(error.diagnostic().is_some_and(|d| d.class
            == Some(FailureClass::Database { kind: DatabaseFailure::Other, code: Some(DatabaseCode::Number(code)) })));
        peer.await.unwrap();
        let shared = server_error(code, text.into());
        assert_eq!(shared.code, ErrorCode::QueryFailed);
    }
}
