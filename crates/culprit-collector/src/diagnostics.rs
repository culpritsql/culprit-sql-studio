//! Bounded processing of sealed diagnostic inputs. The host owns selection and atomic commit.
use culprit_model::{Error, Result, error_detail::CollectionStop, locate_error};
use tokio_util::sync::CancellationToken;

/// Minimum native observation gap before focused diagnostic continuation work is admitted again.
pub const FOCUSED_COOLDOWN_SECONDS: u32 = 60;

/// Fresh reads of one input whose history keeps moving. It then stays pending until the host's next turn.
const STALE_RELOADS: u32 = 3;

/// What one turn did with its input.
pub enum DiagnosticTurn {
    /// The input and its result were saved together.
    Committed,
    /// A prerequisite or cancellation prevented the commit. The input stays pending.
    Waiting,
    /// The saved history moved on while the input was analyzed, so nothing was saved. The error names what moved.
    Stale(Error),
    /// Something this input needs isn't there for now: an archive that answers, or room for its earlier incidents.
    Blocked(Error),
    /// It failed for a reason nobody planned for. The queue passes over it, and over what builds on it, until its rest is
    /// over.
    Resting,
}

/// One queue owned by the host.
pub trait DiagnosticQueue: Send {
    const MAX_INPUTS: u32;
    type Input: Send;

    fn next(&mut self) -> impl std::future::Future<Output = Result<Option<Self::Input>>> + Send;

    /// An error stops the host. Everything a later turn can settle is an outcome instead.
    fn process(&mut self, input: Self::Input) -> impl std::future::Future<Output = Result<DiagnosticTurn>> + Send;

    /// The last input can't be settled in this turn. The error is that of its last try. Until `turn_ended`, `next` passes
    /// over every input that builds on the result of this one, also after the host's reads went on in between.
    /// Otherwise the next one would wait for the same input again, and never reach the others.
    fn set_aside(&mut self, error: Error);

    /// Everything that was set aside is pending again. A call that settles several inputs is a turn of its own and ends
    /// it when it returns, unless it was cancelled. Only `analyze_next_in` leaves the turn open for the next call, until
    /// nothing is left that it could try.
    fn turn_ended(&mut self);
}

/// Settles the next input. False when this turn has none left, and only then it ends. The host's reads wait meanwhile, so
/// a host that has some takes one input at a time.
pub async fn analyze_next_in<Q: DiagnosticQueue>(queue: &mut Q, cancellation: &CancellationToken) -> Result<bool> {
    Ok(!matches!(step(queue, cancellation).await?, Step::Over))
}

enum Step {
    Committed,
    SetAside,
    /// A cancelled turn is over too, but it learned nothing new about what an earlier one set aside.
    Over,
}

async fn step<Q: DiagnosticQueue>(queue: &mut Q, cancellation: &CancellationToken) -> Result<Step> {
    let mut stale = 0;
    while !cancellation.is_cancelled() {
        let Some(input) = queue.next().await? else { break };
        if cancellation.is_cancelled() {
            break;
        }
        match queue.process(input).await.inspect_err(|_| queue.turn_ended())? {
            DiagnosticTurn::Committed => return Ok(Step::Committed),
            // Selecting again reads the same input with its current history.
            DiagnosticTurn::Stale(_) if stale < STALE_RELOADS => stale += 1,
            DiagnosticTurn::Stale(error) | DiagnosticTurn::Blocked(error) => {
                queue.set_aside(error);
                return Ok(Step::SetAside);
            }
            DiagnosticTurn::Resting => return Ok(Step::SetAside),
            DiagnosticTurn::Waiting => break,
        }
    }
    if !cancellation.is_cancelled() {
        queue.turn_ended();
    }
    Ok(Step::Over)
}

/// Settles up to so many inputs in one turn and returns how many of them were committed. One that is set aside uses up its
/// place, so the work stays bounded. The next turn tries it again.
pub async fn analyze_pending_in<Q: DiagnosticQueue>(
    queue: &mut Q,
    cancellation: &CancellationToken,
    limit: u32,
) -> Result<u32> {
    let (committed, is_over) = settle_up_to(queue, cancellation, limit).await?;
    if !is_over && !cancellation.is_cancelled() {
        queue.turn_ended();
    }
    Ok(committed)
}

/// How many were committed, and whether the turn is over.
async fn settle_up_to<Q: DiagnosticQueue>(
    queue: &mut Q,
    cancellation: &CancellationToken,
    limit: u32,
) -> Result<(u32, bool)> {
    if limit == 0 || limit > Q::MAX_INPUTS {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut committed = 0;
    for _ in 0..limit {
        match step(queue, cancellation).await? {
            Step::Committed => committed += 1,
            Step::SetAside => {}
            Step::Over => return Ok((committed, true)),
        }
    }
    Ok((committed, false))
}

/// Drain sealed inputs inside an existing host turn. Each batch is bounded and yields; no source is opened.
pub async fn drain_pending_in<Q: DiagnosticQueue>(queue: &mut Q, cancellation: &CancellationToken) -> Result<()> {
    while !settle_up_to(queue, cancellation, Q::MAX_INPUTS).await?.1 {
        tokio::task::yield_now().await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{ErrorDetail, error_detail::DeliveryProblem};
    use std::time::Duration;
    use tokio::time::Instant;

    #[derive(Default)]
    struct Queue {
        remaining: u32,
        selected: u32,
        committed: u32,
        waiting: bool,
        stale: u32,
        cancel_on_selection: Option<CancellationToken>,
        aside: Option<ErrorDetail>,
        turns: Vec<Option<ErrorDetail>>,
    }

    impl DiagnosticQueue for Queue {
        const MAX_INPUTS: u32 = 2;
        type Input = u32;

        async fn next(&mut self) -> Result<Option<Self::Input>> {
            self.selected += 1;
            if let Some(cancel) = self.cancel_on_selection.take() {
                cancel.cancel();
            }
            Ok((self.remaining > 0 && self.aside.is_none()).then_some(self.committed))
        }

        async fn process(&mut self, input: Self::Input) -> Result<DiagnosticTurn> {
            assert_eq!(input, self.committed);
            if self.waiting {
                return Ok(DiagnosticTurn::Waiting);
            }
            if self.stale > 0 {
                self.stale -= 1;
                return Ok(DiagnosticTurn::Stale(DeliveryProblem::Conflict.error()));
            }
            self.remaining -= 1;
            self.committed += 1;
            Ok(DiagnosticTurn::Committed)
        }

        fn set_aside(&mut self, moved: Error) {
            self.aside = moved.detail;
        }

        fn turn_ended(&mut self) {
            self.turns.push(self.aside.take());
        }
    }

    #[tokio::test]
    async fn cancellation_during_selection_leaves_the_same_diagnostic_input_pending() {
        let cancelled = CancellationToken::new();
        let mut queue = Queue { remaining: 2, cancel_on_selection: Some(cancelled.clone()), ..Default::default() };
        assert_eq!(analyze_pending_in(&mut queue, &cancelled, 2).await.unwrap(), 0);
        assert_eq!((queue.selected, queue.committed), (1, 0));
        drain_pending_in(&mut queue, &cancelled).await.unwrap();
        assert_eq!(queue.selected, 1);
        drain_pending_in(&mut queue, &CancellationToken::new()).await.unwrap();
        assert_eq!((queue.remaining, queue.committed), (0, 2));
    }

    #[tokio::test]
    async fn a_bounded_turn_stops_at_missing_evidence_and_resumes_without_skipping_inputs() {
        let cancellation = CancellationToken::new();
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

    #[tokio::test]
    async fn an_input_whose_history_moved_is_read_again_and_then_left_pending_without_an_error() {
        let cancellation = CancellationToken::new();
        let mut queue = Queue { remaining: 2, stale: STALE_RELOADS, ..Default::default() };
        assert_eq!(analyze_pending_in(&mut queue, &cancellation, 1).await.unwrap(), 1);
        assert_eq!((queue.selected, queue.committed), (STALE_RELOADS + 1, 1));

        queue.selected = 0;
        queue.stale = u32::MAX;
        assert_eq!(analyze_pending_in(&mut queue, &cancellation, 1).await.unwrap(), 0);
        assert_eq!((queue.selected, queue.remaining), (STALE_RELOADS + 1, 1), "a moving history has a bounded cost");
        queue.stale = 0;
        drain_pending_in(&mut queue, &cancellation).await.unwrap();
        assert_eq!(queue.remaining, 0);
    }

    /// Several databases in one queue, by name and position. An input builds on the one before it in its database.
    #[derive(Default)]
    struct Databases {
        pending: Vec<(char, u32)>,
        moving: Vec<char>,
        archived: Vec<char>,
        /// How long the archive takes for each input.
        takes: Duration,
        selected: char,
        aside: Vec<char>,
        tries: u32,
        done: Vec<(char, u32)>,
    }

    impl DiagnosticQueue for Databases {
        const MAX_INPUTS: u32 = 4;
        type Input = (char, u32);

        async fn next(&mut self) -> Result<Option<Self::Input>> {
            Ok(self.pending.iter().find(|(database, _)| !self.aside.contains(database)).copied())
        }

        async fn process(&mut self, input: Self::Input) -> Result<DiagnosticTurn> {
            self.tries += 1;
            self.selected = input.0;
            tokio::time::sleep(self.takes).await;
            if self.archived.contains(&input.0) {
                return Ok(DiagnosticTurn::Blocked(DeliveryProblem::Transport.error()));
            }
            if self.moving.contains(&input.0) {
                return Ok(DiagnosticTurn::Stale(DeliveryProblem::Conflict.error()));
            }
            self.pending.retain(|pending| *pending != input);
            self.done.push(input);
            Ok(DiagnosticTurn::Committed)
        }

        fn set_aside(&mut self, _: Error) {
            self.aside.push(self.selected);
        }

        fn turn_ended(&mut self) {
            self.aside.clear();
        }
    }

    #[tokio::test]
    async fn a_moving_history_holds_back_only_its_own_database() {
        let cancellation = CancellationToken::new();
        let pending = vec![('a', 1), ('b', 1), ('a', 2), ('b', 2), ('c', 1), ('b', 3)];
        let mut queue = Databases { pending, moving: vec!['a'], ..Default::default() };
        assert_eq!(analyze_pending_in(&mut queue, &cancellation, 3).await.unwrap(), 2);
        assert_eq!(queue.done, [('b', 1), ('b', 2)]);
        assert_eq!(queue.tries, STALE_RELOADS + 1 + 2);
        // The next turn starts with the oldest input again and still reaches the others.
        drain_pending_in(&mut queue, &cancellation).await.unwrap();
        assert_eq!(queue.done[2..], [('c', 1), ('b', 3)]);
        assert_eq!(queue.pending, [('a', 1), ('a', 2)]);
        queue.moving.clear();
        drain_pending_in(&mut queue, &cancellation).await.unwrap();
        assert_eq!(queue.done[4..], [('a', 1), ('a', 2)], "one database keeps its order");
    }

    /// Asking again at once would only wait for the same archive.
    #[tokio::test]
    async fn an_unreachable_archive_holds_back_only_the_databases_that_need_it_and_is_asked_once_a_turn() {
        let cancellation = CancellationToken::new();
        let pending = vec![('a', 1), ('b', 1), ('a', 2), ('b', 2)];
        let mut queue = Databases { pending, archived: vec!['a'], ..Default::default() };
        assert_eq!(analyze_pending_in(&mut queue, &cancellation, 4).await.unwrap(), 2);
        assert_eq!((queue.done.as_slice(), queue.tries), ([('b', 1), ('b', 2)].as_slice(), 3));
        queue.archived.clear();
        drain_pending_in(&mut queue, &cancellation).await.unwrap();
        assert_eq!(queue.done[2..], [('a', 1), ('a', 2)]);
    }

    #[tokio::test(start_paused = true)]
    async fn inputs_that_wait_in_vain_are_tried_once_a_turn_and_the_next_piece_goes_on_behind_them() {
        let cancellation = CancellationToken::new();
        let pending = ('a'..='e').map(|database| (database, 1)).collect::<Vec<_>>();
        let takes = Duration::from_secs(30);
        let mut queue = Databases { pending, archived: vec!['a', 'b', 'd'], takes, ..Default::default() };
        for done in [0, 0, 1, 1, 2] {
            let started = Instant::now();
            assert!(analyze_next_in(&mut queue, &cancellation).await.unwrap());
            assert_eq!((started.elapsed(), queue.done.len()), (takes, done), "one try, and the host's reads are next");
        }
        assert_eq!(queue.done, [('c', 1), ('e', 1)]);
        assert!(!analyze_next_in(&mut queue, &cancellation).await.unwrap());
        assert_eq!(queue.tries, 5);
        // Nothing is left behind those that wait, so they have their turn again.
        queue.archived.clear();
        for _ in 0..3 {
            assert!(analyze_next_in(&mut queue, &cancellation).await.unwrap());
        }
        assert_eq!(queue.done[2..], [('a', 1), ('b', 1), ('d', 1)]);
    }

    #[tokio::test]
    async fn a_turn_tries_no_more_inputs_when_every_history_moves() {
        let pending = ('a'..='h').map(|database| (database, 1)).collect::<Vec<_>>();
        let mut queue = Databases { moving: ('a'..='h').collect(), pending, ..Default::default() };
        assert_eq!(analyze_pending_in(&mut queue, &CancellationToken::new(), 3).await.unwrap(), 0);
        assert_eq!(queue.tries, 3 * (STALE_RELOADS + 1));
        assert_eq!(queue.pending.len(), 8);
    }

    #[tokio::test]
    async fn every_turn_says_what_keeps_moving_until_one_gets_past_it() {
        let cancellation = CancellationToken::new();
        let mut queue = Queue { remaining: 3, stale: u32::MAX, ..Default::default() };
        for _ in 0..3 {
            assert_eq!(analyze_pending_in(&mut queue, &cancellation, 2).await.unwrap(), 0);
        }
        assert_eq!(queue.remaining, 3, "the inputs behind it wait as well");
        assert_eq!(queue.turns, vec![Some(ErrorDetail::Delivery(DeliveryProblem::Conflict)); 3]);
        // A cancelled turn learned nothing new, so the reason stays.
        let cancelled = CancellationToken::new();
        queue.cancel_on_selection = Some(cancelled.clone());
        analyze_pending_in(&mut queue, &cancelled, 2).await.unwrap();
        assert_eq!(queue.turns.len(), 3);
        // Missing evidence isn't moving history.
        queue.waiting = true;
        analyze_pending_in(&mut queue, &cancellation, 2).await.unwrap();
        assert_eq!(queue.turns.split_off(3), [None]);
        (queue.waiting, queue.stale) = (false, 0);
        assert_eq!(analyze_pending_in(&mut queue, &cancellation, 2).await.unwrap(), 2);
        assert_eq!(queue.turns.split_off(3), [None]);
    }
}
