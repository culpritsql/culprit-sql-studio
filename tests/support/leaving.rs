//! How a person leaves a statement that a real server runs. Each provider with such a server uses it in its live tests.
use culprit_model::Result;
use culprit_protocol::CollectionStop;
use std::{fmt::Debug, future::Future, sync::Arc};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Leaves {
    /// Nobody waits for the server's answer, for example because the whole app closes.
    AtOnce,
    /// Whoever cancels in the app stays until the server has answered.
    WithTheAnswer,
}

/// A statement on a real server, and its caller's way to leave it.
pub(crate) struct Leaving<T> {
    leaves: Leaves,
    pub running: tokio::task::JoinHandle<Option<Result<T>>>,
    stop: Arc<tokio::sync::Notify>,
}

impl<T: Debug + Send + 'static> Leaving<T> {
    pub(crate) fn start(leaves: Leaves, statement: impl Future<Output = Result<T>> + Send + 'static) -> Self {
        let stop = Arc::new(tokio::sync::Notify::new());
        let asked = stop.clone();
        let running = tokio::spawn(async move { culprit_read::stoppable(asked.notified(), statement).await });
        Self { leaves, running, stop }
    }

    /// Whether the server has confirmed that the statement has ended.
    pub(crate) async fn leave(self, statement: &str) -> bool {
        if self.leaves == Leaves::AtOnce {
            self.running.abort();
            assert!(self.running.await.unwrap_err().is_cancelled());
            return false;
        }
        self.stop.notify_one();
        let error = self.running.await.unwrap().expect("the server answers for it").unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled, "{statement}: {error:?}");
        assert!(!culprit_read::shutdown_unknown(&error), "{statement}: {error:?}");
        true
    }
}
