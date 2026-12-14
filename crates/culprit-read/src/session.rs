//! Confirmed shutdown controls the result of a provisional native read.
use culprit_model::{Error, error_detail::CollectionStop};
use culprit_protocol::{SettledSession, SourceShutdown};

struct FakeSession {
    shutdown: SourceShutdown,
    closed: bool,
}

#[async_trait::async_trait]
impl SettledSession for FakeSession {
    async fn settle_session(&mut self) -> SourceShutdown {
        self.closed = true;
        self.shutdown
    }
}

#[tokio::test]
async fn unconfirmed_shutdown_overrides_provisional_success_and_error_alike() {
    let ok = FakeSession { shutdown: SourceShutdown::Quiescent, closed: false }.finish(Ok(42)).await.unwrap();
    assert_eq!(ok, 42);

    let err = FakeSession { shutdown: SourceShutdown::Unconfirmed, closed: false }.finish(Ok(42)).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&err), CollectionStop::CancellationUnconfirmed);

    let err = FakeSession { shutdown: SourceShutdown::Unconfirmed, closed: false }
        .finish::<i32>(Err(Error::invalid("query error")))
        .await
        .unwrap_err();
    assert_eq!(CollectionStop::from_error(&err), CollectionStop::CancellationUnconfirmed);
}
