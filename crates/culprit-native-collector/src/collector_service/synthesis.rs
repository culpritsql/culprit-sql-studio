//! The host installs its pure analyzer once and keeps local analysis alive independently of source access.

use super::*;
use crate::collector::{
    outbox::{CompletedCaptureBudget, OutboxDelivery},
    synthesis::{AutomaticSynthesis, SynthesisTurn},
};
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
    let guard = OperationGuard::new(ANALYSIS_BUDGET.timeout)?;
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
) -> Result<()> {
    while !cancellation.is_cancelled() {
        let guard = OperationGuard::new(ANALYSIS_BUDGET.timeout)?;
        let work = delivery.synthesize_pending(automatic, guard.handle(), ());
        let turn = match settle(cancellation, guard, work).await {
            Err(error) if cancelled(&error, cancellation) => return Ok(()),
            Err(error) => deferral(error)?,
            Ok(turn) => turn,
        };
        if matches!(turn, SynthesisTurn::Committed { .. } | SynthesisTurn::Failed { .. }) {
            delivery.free_room();
        }
        health.synthesis(&turn)?;
        reporter.synthesis(&turn)?;
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let guard = OperationGuard::new(ANALYSIS_BUDGET.timeout)?;
        let backlog = delivery.synthesis_backlog(guard.handle(), ());
        let backlog = match settle(cancellation, guard, backlog).await {
            Err(error) if cancelled(&error, cancellation) => return Ok(()),
            Err(error) => {
                let deferred = deferral(error)?;
                health.synthesis(&deferred)?;
                reporter.synthesis(&deferred)?;
                pause(cancellation).await;
                continue;
            }
            Ok(backlog) => backlog,
        };
        health.synthesis_backlog(&backlog)?;
        if matches!(turn, SynthesisTurn::Committed { queue_retired: true, .. }) {
            tokio::task::yield_now().await;
        } else {
            pause(cancellation).await;
        }
    }
    Ok(())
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
