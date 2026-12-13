//! Settle interactive and background Extended Event reads on the originating SQL Server connection.
use crate::{
    conn::Pool,
    read::{FrozenReader, NativeRead, ReadSession},
    sources,
};
#[cfg(test)]
use crate::{
    database_identity,
    read::{Parameter, ReadError},
};
use culprit_model::{Coverage, Result};
#[cfg(test)]
use culprit_model::{Error, ErrorCode};
use culprit_mssql_knowledge::native_failures::extended_events::{ExtendedEventsFrame, MssqlExtendedEventsSnapshot};
pub(crate) use culprit_mssql_knowledge::native_failures::reads::*;
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub fn collection_budget(caller: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(caller, bounded_budget(caller))
}

pub type ExtendedEventsCapture =
    Box<dyn NativeFrozenCapture<Frame = ExtendedEventsFrame, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    subject: &CollectionSubject,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<ExtendedEventsCapture> {
    let budget = collection_budget(budget);
    let capture = Capture::new(subject, budget.max_snapshot_rows, host, port)?;
    let io = ReadSession::collection(pool, budget)?;
    Ok(Box::new(FrozenReader::bind(io, capture)))
}

pub(crate) async fn collect(pool: Arc<Pool>, host: &str, port: u16) -> (Option<MssqlExtendedEventsSnapshot>, Coverage) {
    let budget = bounded_budget(&CollectionBudget::default());
    let mut io = ReadSession::new(pool, budget);
    collect_from(&mut io, host, port).await
}

pub(crate) async fn collect_from<R: NativeRead>(
    io: &mut R,
    host: &str,
    port: u16,
) -> (Option<MssqlExtendedEventsSnapshot>, Coverage) {
    let mut coverage = Coverage::default();
    let outcome = collect_staged(io, host, port).await;
    let outcome = if io.close().await == SourceShutdown::Unconfirmed {
        Err(CollectionStop::CancellationUnconfirmed.error())
    } else {
        outcome
    };
    match outcome {
        Ok((snapshot, complete_scope)) => {
            if complete_scope {
                coverage.completed(&sources::NATIVE_FAILURES, snapshot.observations.len());
            } else {
                coverage.partial(
                    &sources::NATIVE_FAILURES,
                    culprit_model::message!("provider.mssql.native_failures.partial"),
                );
            }
            (Some(snapshot), coverage)
        }
        Err(error) => {
            coverage.source_failed(&sources::NATIVE_FAILURES, &error);
            if let Some(hint) = error.hint_source() {
                coverage.note(sources::NATIVE_FAILURES.name, hint);
            }
            (None, coverage)
        }
    }
}

#[cfg(test)]
mod tests;
