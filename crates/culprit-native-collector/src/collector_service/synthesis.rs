//! The host installs its pure analyzer once and keeps local analysis alive independently of source access.

use super::*;
use crate::collector::{
    outbox::{CompletedCaptureBudget, OutboxDelivery},
    synthesis::{AutomaticSynthesis, SynthesisTurn},
};
use culprit_collector::{ending::Ended, failing::Stage};
use culprit_model::limits::OperationGuard;
use culprit_model::{
    error::Result,
    error_detail::{CollectionStop, OutboxProblem},
};
use std::time::Duration;
use tokio::time::Instant;

// These are cumulative local file/CPU allowances. They never authorize or widen a database read.
pub const ANALYSIS_BUDGET: CompletedCaptureBudget =
    CompletedCaptureBudget { max_rows: 100_000, max_bytes: 64 * 1024 * 1024, timeout: Duration::from_secs(30) };
const IDLE_INTERVAL: Duration = Duration::from_secs(1);
/// Whoever found nothing to analyze looks again after this time, whether somebody has written or not.
const LOOK_AGAIN: Duration = Duration::from_secs(5);

/// What a turn leaves.
#[derive(Clone, Copy, PartialEq)]
enum Left {
    /// More waits, so that the next turn follows at once.
    More,
    /// Nothing, until somebody writes to the queue.
    Nothing,
    /// Something that can't go on yet, or nobody knows.
    Waiting,
}

pub fn configured<H: SourceHost>(runtime: &CollectorRuntime<H>, host: &H) -> Result<AutomaticSynthesis> {
    runtime.automatic_synthesis(host, ANALYSIS_BUDGET)
}

pub async fn install(
    outbox: &mut Outbox,
    automatic: &AutomaticSynthesis,
    cancellation: &CancellationToken,
) -> Result<()> {
    let guard = OperationGuard::until_dropped();
    let registration = outbox.register_automatic_synthesis(automatic, guard.handle(), ());
    match settle(cancellation, guard, registration).await {
        Err(error) if cancelled(&error, cancellation) => Ok(()),
        result => result,
    }
}

pub(super) async fn run(
    delivery: OutboxDelivery,
    automatic: &AutomaticSynthesis,
    cancellation: &CancellationToken,
    health: &CollectorHealth,
    reporter: &dyn ServiceReporter,
) -> Result<(), Ended> {
    let records = delivery.records().clone();
    while !cancellation.is_cancelled() {
        let (written, started) = (delivery.written(), Instant::now());
        let rests = records.waits(Stage::Synthesis, Stage::Synthesis.word());
        let done = if rests {
            report_backlog(&delivery, cancellation, health, reporter).await.map(|()| None)
        } else {
            turn(&delivery, automatic, cancellation, health, reporter).await.map(Some)
        };
        let mut left = Left::Waiting;
        // Only a turn shows that the analyses work again.
        if !matches!(done, Ok(None)) {
            left = records.turn(Stage::Synthesis, true, done).await?.flatten().unwrap_or(Left::Waiting);
        }
        if left == Left::More {
            tokio::task::yield_now().await;
            continue;
        }
        pause(cancellation).await;
        while left == Left::Nothing && delivery.written() == written && started.elapsed() < LOOK_AGAIN {
            if cancellation.is_cancelled() {
                break;
            }
            pause(cancellation).await;
        }
    }
    Ok(())
}

async fn turn(
    delivery: &OutboxDelivery,
    automatic: &AutomaticSynthesis,
    cancellation: &CancellationToken,
    health: &CollectorHealth,
    reporter: &dyn ServiceReporter,
) -> Result<Left> {
    let guard = OperationGuard::until_dropped();
    let work = delivery.synthesize_pending(automatic, guard.handle(), ());
    let turn = match settle(cancellation, guard, work).await {
        Err(error) if cancelled(&error, cancellation) => return Ok(Left::Waiting),
        Err(error) => deferral(error)?,
        Ok(turn) => turn,
    };
    if turn.ended().is_some() {
        delivery.free_room();
    }
    health.synthesis(&turn)?;
    reporter.synthesis(&turn)?;
    report_backlog(delivery, cancellation, health, reporter).await?;
    Ok(match turn {
        SynthesisTurn::Committed { queue_retired: true, .. } | SynthesisTurn::NothingNew { .. } => Left::More,
        // Those that rest come again without a write.
        SynthesisTurn::Idle if delivery.records().resting(Stage::Synthesis).is_empty() => Left::Nothing,
        _ => Left::Waiting,
    })
}

/// What waits, also while the analyses themselves rest. Otherwise it would look as if nobody worked on them any more.
async fn report_backlog(
    delivery: &OutboxDelivery,
    cancellation: &CancellationToken,
    health: &CollectorHealth,
    reporter: &dyn ServiceReporter,
) -> Result<()> {
    if cancellation.is_cancelled() {
        return Ok(());
    }
    let guard = OperationGuard::until_dropped();
    let backlog = delivery.synthesis_backlog(guard.handle(), ());
    match settle(cancellation, guard, backlog).await {
        Err(error) if cancelled(&error, cancellation) => Ok(()),
        Err(error) => {
            let deferred = deferral(error)?;
            health.synthesis(&deferred)?;
            reporter.synthesis(&deferred)
        }
        Ok(backlog) => health.synthesis_backlog(&backlog),
    }
}

fn deferral(error: culprit_model::error::Error) -> Result<SynthesisTurn> {
    if OutboxProblem::refused_for_room(&error) {
        return Ok(SynthesisTurn::Deferred {
            reason: crate::collector::synthesis::SynthesisDeferral::QueueBackpressure,
        });
    }
    if matches!(
        CollectionStop::from_error(&error),
        CollectionStop::TimedOut | CollectionStop::ByteLimit | CollectionStop::RowLimit
    ) {
        return Ok(SynthesisTurn::Deferred { reason: crate::collector::synthesis::SynthesisDeferral::LocalBudget });
    }
    Err(error)
}
async fn pause(cancellation: &CancellationToken) {
    tokio::select! {
        biased;
        _ = cancellation.cancelled()=>{},
        _ = tokio::time::sleep(IDLE_INTERVAL)=>{},
    }
}

/// Cancellation signals the existing operation owner and then awaits it. A known commit remains a result.
async fn settle<T>(
    cancellation: &CancellationToken,
    guard: OperationGuard,
    work: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    if cancellation.is_cancelled() {
        return Err(CollectionStop::Cancelled.error());
    }
    tokio::pin!(work);
    tokio::select! {
        biased;
        result = &mut work => result,
        _ = cancellation.cancelled() => {
            drop(guard);
            work.await
        },
    }
}

fn cancelled(error: &culprit_model::error::Error, cancellation: &CancellationToken) -> bool {
    cancellation.is_cancelled() && CollectionStop::from_error(error) == CollectionStop::Cancelled
}

#[cfg(test)]
mod tests;
