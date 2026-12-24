use crate::read::{ReadError, ReadSession};
use culprit_mssql_knowledge::resources::session_read::NativeReadSettlement;
use culprit_mssql_knowledge::session_work::fixture::{body, completed, measured};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use std::sync::Arc;

#[tokio::test]
async fn cancelling_close_preserves_the_native_join_barrier_and_unconfirmed_outcome() {
    let mut config = tiberius::Config::new();
    config.host("127.0.0.1");
    config.port(17383);
    let mut session = ReadSession::new(Arc::new(crate::conn::Pool::new(config, None)), CollectionBudget::default());
    session.connection_generation = 1;
    session.native_work = completed();
    let (entered, mut entered_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel();
    session.active = Some(tokio::spawn(async move {
        let _ = entered.send(());
        let _ = release_rx.await;
        (None, Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed)))
    }));
    {
        let closing = session.close();
        tokio::pin!(closing);
        tokio::select! {biased;result=&mut closing=>panic!("close cannot finish before its native owner: {result:?}"),_=&mut entered_rx=>{}}
    }
    assert_eq!(body(&session.native_work).settlement, NativeReadSettlement::Pending);
    assert_eq!(measured(&session.native_work), None);
    assert!(session.active.is_some());
    let _ = release.send(());
    assert_eq!(session.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(body(&session.native_work).settlement, NativeReadSettlement::Unconfirmed);
    assert_eq!(measured(&session.native_work), None);
    assert!(session.source_metrics().unwrap().has_unconfirmed_work());
}
