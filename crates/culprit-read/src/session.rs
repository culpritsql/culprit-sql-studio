//! Shared streaming-cursor and shutdown-confirmation primitives for owned native read sessions.
use crate::ReadBatch;
use culprit_core::{
    Result,
    telemetry::{CollectionStop, SourceShutdown},
};
use tokio::sync::{mpsc, oneshot};

/// Convert an unconfirmed native shutdown into a canonical `CancellationUnconfirmed` stop error,
/// taking precedence over any provisional `Ok` or `Err` result from the session.
pub fn confirm_shutdown<T>(shutdown: SourceShutdown, result: Result<T>) -> Result<T> {
    if shutdown == SourceShutdown::Unconfirmed { Err(CollectionStop::CancellationUnconfirmed.error()) } else { result }
}

/// An owned native read session whose terminal close must prove protocol quiescence before provisional rows are used.
#[async_trait::async_trait]
pub trait SettledSession: Send {
    async fn settle_session(&mut self) -> SourceShutdown;

    async fn finish<T: Send>(mut self, result: Result<T>) -> Result<T>
    where
        Self: Sized,
    {
        confirm_shutdown(self.settle_session().await, result)
    }
}

/// Next transition of an owned [`StreamingCursor`].
pub enum CursorStep<T> {
    Batch(ReadBatch<T>),
    Complete(ReadBatch<T>),
    ClosedPrematurely,
}

/// Owns the cancellation sender and batch receiver of an active streaming query across provider `ReadSession`s.
pub struct StreamingCursor<T> {
    generation: Option<u64>,
    _owner: oneshot::Sender<()>,
    receiver: mpsc::Receiver<ReadBatch<T>>,
}

impl<T> StreamingCursor<T> {
    pub fn new(owner: oneshot::Sender<()>, receiver: mpsc::Receiver<ReadBatch<T>>, generation: Option<u64>) -> Self {
        Self { generation, _owner: owner, receiver }
    }

    pub fn generation(&self) -> Option<u64> {
        self.generation
    }

    pub async fn recv(&mut self) -> CursorStep<T> {
        match self.receiver.recv().await {
            Some(batch) if !batch.complete => CursorStep::Batch(batch),
            Some(batch) => CursorStep::Complete(batch),
            None => CursorStep::ClosedPrematurely,
        }
    }
}

/// Advance a session's `Option<StreamingCursor<T>>` by one batch while keeping `_owner` alive across `$finish_active`.
#[macro_export]
macro_rules! next_stream_batch {
    ($slot:expr, $finish_active:expr, $invalid_page:expr) => {{
        let step = $slot.as_mut().ok_or_else(|| $invalid_page)?.recv().await;
        match step {
            $crate::CursorStep::Batch(batch) => Ok(batch),
            $crate::CursorStep::Complete(batch) => {
                let finished = $finish_active;
                $slot.take();
                finished?;
                Ok(batch)
            }
            $crate::CursorStep::ClosedPrematurely => {
                let finished = $finish_active;
                $slot.take();
                finished?;
                Err($invalid_page)
            }
        }
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let err =
            FakeSession { shutdown: SourceShutdown::Unconfirmed, closed: false }.finish(Ok(42)).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&err), CollectionStop::CancellationUnconfirmed);

        let err = FakeSession { shutdown: SourceShutdown::Unconfirmed, closed: false }
            .finish::<i32>(Err(culprit_core::Error::invalid("query error")))
            .await
            .unwrap_err();
        assert_eq!(CollectionStop::from_error(&err), CollectionStop::CancellationUnconfirmed);
    }

    #[tokio::test]
    async fn streaming_cursor_settles_worker_on_final_batch_and_premature_close() {
        let (owner, _rx) = oneshot::channel();
        let (tx, rx) = mpsc::channel(2);
        tx.send(ReadBatch { rows: vec![1], complete: false }).await.unwrap();
        tx.send(ReadBatch { rows: vec![2], complete: true }).await.unwrap();
        drop(tx);

        let mut slot = Some(StreamingCursor::new(owner, rx, Some(7)));
        assert_eq!(slot.as_ref().unwrap().generation(), Some(7));

        let first: std::result::Result<ReadBatch<i32>, CollectionStop> = async {
            next_stream_batch!(slot, async { Ok::<(), CollectionStop>(()) }.await, CollectionStop::InvalidPage)
        }
        .await;
        assert_eq!(first.unwrap().rows, vec![1]);
        assert!(slot.is_some());

        let mut settled = false;
        let second: std::result::Result<ReadBatch<i32>, CollectionStop> = async {
            next_stream_batch!(
                slot,
                async {
                    settled = true;
                    Ok::<(), CollectionStop>(())
                }
                .await,
                CollectionStop::InvalidPage
            )
        }
        .await;
        assert_eq!(second.unwrap().rows, vec![2]);
        assert!(settled);
        assert!(slot.is_none());
    }
}
