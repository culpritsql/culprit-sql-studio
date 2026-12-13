//! Bounded processing of sealed diagnostic inputs. The host owns selection and atomic commit.
use culprit_model::{Result, error_detail::CollectionStop, locate_error};
use culprit_read::cancellation::CollectionCancellation;

/// Minimum native observation gap before focused diagnostic continuation work is admitted again.
pub const FOCUSED_COOLDOWN_SECONDS: u32 = 60;

/// One queue owned by the host. A successful turn has committed its input and result together.
pub trait DiagnosticQueue: Send {
    const MAX_INPUTS: u32;
    type Input: Send;

    fn next(&mut self) -> impl std::future::Future<Output = Result<Option<Self::Input>>> + Send;

    /// False leaves the current input pending because a prerequisite or cancellation prevented the commit.
    fn process(&mut self, input: Self::Input) -> impl std::future::Future<Output = Result<bool>> + Send;
}

/// Process a bounded queue prefix inside the host's existing turn. Cancellation stops between atomic commits.
pub async fn analyze_pending_in<Q: DiagnosticQueue>(
    queue: &mut Q,
    cancellation: &CollectionCancellation,
    limit: u32,
) -> Result<u32> {
    if limit == 0 || limit > Q::MAX_INPUTS {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut processed = 0;
    while processed < limit && !cancellation.is_cancelled() {
        let Some(input) = queue.next().await? else {
            break;
        };
        if cancellation.is_cancelled() || !queue.process(input).await? {
            break;
        }
        processed += 1;
    }
    Ok(processed)
}

/// Drain sealed inputs inside an existing host turn. Each batch is bounded and yields; no source is opened.
pub async fn drain_pending_in<Q: DiagnosticQueue>(queue: &mut Q, cancellation: &CollectionCancellation) -> Result<()> {
    while !cancellation.is_cancelled() {
        if analyze_pending_in(queue, cancellation, Q::MAX_INPUTS).await? < Q::MAX_INPUTS {
            break;
        }
        tokio::task::yield_now().await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Queue {
        remaining: u32,
        selected: u32,
        committed: u32,
        waiting: bool,
        cancel_on_selection: Option<CollectionCancellation>,
    }

    impl DiagnosticQueue for Queue {
        const MAX_INPUTS: u32 = 2;
        type Input = u32;

        async fn next(&mut self) -> Result<Option<Self::Input>> {
            self.selected += 1;
            if let Some(cancel) = self.cancel_on_selection.take() {
                cancel.cancel();
            }
            Ok((self.remaining > 0).then_some(self.committed))
        }

        async fn process(&mut self, input: Self::Input) -> Result<bool> {
            assert_eq!(input, self.committed);
            if self.waiting {
                return Ok(false);
            }
            self.remaining -= 1;
            self.committed += 1;
            Ok(true)
        }
    }

    #[tokio::test]
    async fn cancellation_during_selection_leaves_the_same_diagnostic_input_pending() {
        let cancelled = CollectionCancellation::default();
        let mut queue = Queue { remaining: 2, cancel_on_selection: Some(cancelled.clone()), ..Default::default() };
        assert_eq!(analyze_pending_in(&mut queue, &cancelled, 2).await.unwrap(), 0);
        assert_eq!((queue.selected, queue.committed), (1, 0));
        drain_pending_in(&mut queue, &cancelled).await.unwrap();
        assert_eq!(queue.selected, 1);
        drain_pending_in(&mut queue, &CollectionCancellation::default()).await.unwrap();
        assert_eq!((queue.remaining, queue.committed), (0, 2));
    }

    #[tokio::test]
    async fn a_bounded_turn_stops_at_missing_evidence_and_resumes_without_skipping_inputs() {
        let cancellation = CollectionCancellation::default();
        let mut queue = Queue { remaining: 5, ..Default::default() };
        for limit in [0, Queue::MAX_INPUTS + 1] {
            assert!(analyze_pending_in(&mut queue, &cancellation, limit).await.is_err());
        }
        assert_eq!(queue.selected, 0);
        assert_eq!(analyze_pending_in(&mut queue, &cancellation, 1).await.unwrap(), 1);
        queue.waiting = true;
        drain_pending_in(&mut queue, &cancellation).await.unwrap();
        assert_eq!((queue.selected, queue.committed), (2, 1));
        queue.waiting = false;
        drain_pending_in(&mut queue, &cancellation).await.unwrap();
        assert_eq!((queue.remaining, queue.committed), (0, 5));
    }
}
