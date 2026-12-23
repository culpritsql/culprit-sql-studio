use super::*;
use culprit_model::{ErrorDetail, Result};
use culprit_protocol::NativeReadContext;

/// Refuses every connection but the one it saw first, as an admitted profile does.
struct Pinned;
impl ReadBinding for Pinned {
    fn ensure_active(&self) -> Result<()> {
        Ok(())
    }
    fn check_connection(&self, generation: Option<u64>) -> Result<()> {
        if generation == Some(1) { Ok(()) } else { Err(CollectionStop::SourceChanged.error()) }
    }
    fn bind_native(&self, _: &NativeReadContext, _: Option<u64>) -> Result<()> {
        Ok(())
    }
    fn verify_final(&self, _: &NativeReadContext, _: Option<u64>) -> Result<()> {
        Ok(())
    }
}

/// The driver and this double share the rule, so a test can't keep a connection that production would lose.
#[tokio::test]
async fn only_a_refusal_by_the_server_keeps_the_connection() {
    let answered = |code, number| refusal(code, number);
    let lock_timeout = answered(ErrorCode::Timeout, 1222).into_error();
    for (failure, kept) in [
        (answered(ErrorCode::PermissionDenied, 300), true),
        (answered(ErrorCode::QueryFailed, 208), true),
        (answered(ErrorCode::Timeout, 1222), true),
        (ReadError::Source(CollectionStop::CancellationUnconfirmed.error().with_diagnostic_from(&lock_timeout)), false),
        (answered(ErrorCode::ConnectionFailed, 40613), false),
        (ReadError::Source(Error::new(ErrorCode::ConnectionFailed, "connection lost")), false),
        (ReadError::Source(Error::new(ErrorCode::Internal, "unreadable reply")), false),
        (ReadError::Stopped(CollectionStop::TimedOut), false),
        (ReadError::Stopped(CollectionStop::Cancelled), false),
        (ReadError::Stopped(CollectionStop::RowLimit), false),
        (ReadError::Stopped(CollectionStop::CancellationUnconfirmed), false),
    ] {
        let case = format!("{failure:?}");
        let mut io = FakeRead::new(vec![Err(failure), Ok(vec![])]).with_generation(1).with_binding(Pinned);
        io.query("SELECT 1", vec![], 1).await.unwrap_err();
        assert_eq!(io.connection_generation(), kept.then_some(1), "{case}");
        let next = io.query("SELECT 2", vec![], 1).await;
        assert_eq!(next.is_ok(), kept, "{case}");
        assert_eq!(io.queries(), 1 + u32::from(kept), "a bound read never continues on another connection: {case}");
    }
}

#[tokio::test]
async fn a_read_without_a_profile_connects_again() {
    let lost = ReadError::Stopped(CollectionStop::TimedOut);
    let mut io = FakeRead::new(vec![Err(lost), Ok(vec![])]).with_generation(1);
    let stopped = io.query("SELECT 1", vec![], 1).await.unwrap_err().into_error();
    assert_eq!(stopped.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut)));
    assert_eq!(io.connection_generation(), None);
    io.query("SELECT 2", vec![], 1).await.unwrap();
    assert_eq!(io.connection_generation(), Some(2));
}
