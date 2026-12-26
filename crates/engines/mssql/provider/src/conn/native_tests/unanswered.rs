//! A server that accepts the connection and then says nothing.
use super::super::*;
use crate::{
    failure::Answer,
    interactive::until_settled,
    read::ReadSession,
    scripted_tds::{DONE, batch, login, reply},
};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::{io::AsyncReadExt, net::TcpListener};

const LIMIT: Duration = Duration::from_millis(300);

fn pool(listener: &TcpListener) -> Arc<Pool> {
    let mut config = Config::new();
    config.host("127.0.0.1");
    config.port(listener.local_addr().unwrap().port());
    config.authentication(AuthMethod::sql_server("fixture", "fixture"));
    config.encryption(EncryptionLevel::NotSupported);
    Arc::new(Pool::new(config, None))
}

/// The error of a read of a collector or of a statement that a person started.
async fn stopped(pool: &Arc<Pool>, person: bool) -> Error {
    if person {
        return until_settled(pool, LIMIT, |_, _| Box::pin(std::future::pending::<Answer<()>>())).await.unwrap_err();
    }
    let budget = CollectionBudget { total_timeout_ms: LIMIT.as_millis() as u32, ..Default::default() };
    let mut reader = ReadSession::new(pool.clone(), budget);
    let result = reader.query("SELECT 1", vec![], 1).await.map(|_| ()).map_err(crate::read::ReadError::into_error);
    reader.finish(result).await.unwrap_err()
}

#[tokio::test]
async fn a_server_that_never_answers_a_login_holds_nothing_and_gets_its_socket_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (pool, address) = (pool(&listener), listener.local_addr().unwrap());
    let closed = Arc::new(AtomicU32::new(0));
    let seen = closed.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut sent = Vec::new();
                let _ = socket.read_to_end(&mut sent).await;
                assert!(!sent.is_empty(), "the login has begun");
                seen.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    for (attempt, person) in [false, true, false].into_iter().enumerate() {
        let error = stopped(&pool, person).await;
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::NoConnection, "{error:?}");
        assert_eq!(error.code, ErrorCode::ConnectionFailed);
        let says = format!("{address} answered, but didn't finish the sign-in within ");
        assert!(error.message.starts_with(&says), "{}", error.message);
        assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent, "the next one may try");
        let all_closed = async {
            while closed.load(Ordering::SeqCst) <= attempt as u32 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), all_closed).await.expect("the server can end what still waits");
    }
}

#[tokio::test]
async fn a_person_who_leaves_during_the_login_leaves_nothing_behind() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = pool(&listener);
    for asks in [false, true] {
        let read = until_settled(&pool, 100 * LIMIT, |_, _| Box::pin(std::future::pending::<Answer<()>>()));
        if asks {
            let read = async {
                let _unanswered = culprit_read::Unanswered::begin();
                read.await
            };
            let stopped = culprit_read::stoppable(tokio::time::sleep(LIMIT), read);
            let answer = tokio::time::timeout(Duration::from_secs(5), stopped).await.unwrap();
            let error = answer.expect("the read says itself how it ended").unwrap_err();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
        } else {
            assert!(tokio::time::timeout(LIMIT, read).await.is_err());
        }
        assert_eq!(pool.source_shutdown(), SourceShutdown::Quiescent, "the next one may try");
        let (mut socket, _) = listener.accept().await.unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut Vec::new())).await;
        closed.expect("the server can end what still waits").unwrap();
    }
}

#[tokio::test]
async fn settings_that_were_sent_and_never_answered_may_still_run() {
    for person in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pool = pool(&listener);
        let (done, finished) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut client = login(&listener).await;
            reply(&mut client, &DONE).await;
            assert!(batch(&mut client).await.contains("SET LOCK_TIMEOUT"));
            let _ = finished.await;
        });
        let error = stopped(&pool, person).await;
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed, "{error:?}");
        assert_eq!(pool.source_shutdown(), SourceShutdown::Unconfirmed);
        assert!(pool.start_work().is_err(), "nothing follows it");
        let _ = done.send(());
        server.await.unwrap();
    }
}
