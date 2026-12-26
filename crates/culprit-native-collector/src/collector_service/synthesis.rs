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

// These are cumulative local file/CPU allowances. They never authorize or widen a database read.
pub const ANALYSIS_BUDGET: CompletedCaptureBudget =
    CompletedCaptureBudget { max_rows: 100_000, max_bytes: 64 * 1024 * 1024, timeout: Duration::from_secs(30) };
const IDLE_INTERVAL: Duration = Duration::from_secs(1);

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
        let rests = records.waits(Stage::Synthesis, Stage::Synthesis.word());
        let done = if rests {
            report_backlog(&delivery, cancellation, health, reporter).await.map(|()| None)
        } else {
            turn(&delivery, automatic, cancellation, health, reporter).await.map(Some)
        };
        // Only a turn shows that the analyses work again.
        if !matches!(done, Ok(None)) {
            let more_waits = records.turn(Stage::Synthesis, true, done).await?.flatten();
            if more_waits.unwrap_or_default() {
                tokio::task::yield_now().await;
                continue;
            }
        }
        pause(cancellation).await;
    }
    Ok(())
}

/// Whether more waits, so that the next turn follows at once.
async fn turn(
    delivery: &OutboxDelivery,
    automatic: &AutomaticSynthesis,
    cancellation: &CancellationToken,
    health: &CollectorHealth,
    reporter: &dyn ServiceReporter,
) -> Result<bool> {
    let guard = OperationGuard::until_dropped();
    let work = delivery.synthesize_pending(automatic, guard.handle(), ());
    let turn = match settle(cancellation, guard, work).await {
        Err(error) if cancelled(&error, cancellation) => return Ok(false),
        Err(error) => deferral(error)?,
        Ok(turn) => turn,
    };
    if matches!(turn, SynthesisTurn::Committed { .. } | SynthesisTurn::Failed { .. }) {
        delivery.free_room();
    }
    health.synthesis(&turn)?;
    reporter.synthesis(&turn)?;
    report_backlog(delivery, cancellation, health, reporter).await?;
    Ok(matches!(turn, SynthesisTurn::Committed { queue_retired: true, .. }))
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
