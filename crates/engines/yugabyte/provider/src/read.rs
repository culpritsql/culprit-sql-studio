//! App projections use the same owned PostgreSQL-wire reader as background observations.
use culprit_pgwire_host::ReadSession;
use culprit_pgwire_host::{ApplicationReadScope, Connector, INTERACTIVE};
use std::time::Duration;

pub(crate) fn application(connector: Connector, window: Duration) -> ReadSession {
    ReadSession::new(connector, culprit_read::application_budget(window))
}

/// A read that is stopped costs the scan only its own answer. Knowledge checks that the same node goes on.
pub(crate) fn scan(connector: Connector) -> ReadSession {
    application(connector, Duration::ZERO).continuing_after_a_stop()
}

pub(crate) fn interactive_observe(connector: Connector, timeout: Duration) -> ReadSession {
    let scope = ApplicationReadScope::until(tokio::time::Instant::now() + timeout);
    ReadSession::application(connector, INTERACTIVE, scope)
}

/// Bounds a single borrowed sub-read inside an already-owned [`ReadSession`] whose caller still settles `.finish()`.
pub async fn substep_deadline<T>(
    budget: Duration,
    work: impl std::future::Future<Output = culprit_model::Result<T>>,
) -> culprit_model::Result<T> {
    tokio::time::timeout(budget, work).await.unwrap_or_else(|_| Err(culprit_model::limits::timeout_error()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::ErrorCode;
    use culprit_protocol::CollectionStop;

    #[tokio::test]
    async fn observation_deadlines_drop_pending_work_and_preserve_native_errors() {
        let (sender, mut receiver) = tokio::sync::oneshot::channel::<()>();
        let stalled = async move {
            let _sender = sender;
            std::future::pending::<culprit_model::Result<()>>().await
        };
        let error = substep_deadline(Duration::ZERO, stalled).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::Timeout);
        assert!(matches!(receiver.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Closed)));

        let refused = async { Err::<(), _>(CollectionStop::InvalidPage.error()) };
        let error = substep_deadline(culprit_model::limits::OBSERVE_TIMEOUT, refused).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    }
}
