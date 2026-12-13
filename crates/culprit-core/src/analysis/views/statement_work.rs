//! The admitted owner interprets native retries. All other statement measurements are portable.
use crate::{StatementWorkReport, telemetry::StatementCounterSnapshot};
use culprit_model::{Error, Result, engine_access::EngineAccess, locate_error, t};
use culprit_protocol::StatementCounterRead;

pub fn explain_in(
    snapshot: &StatementCounterSnapshot,
    read_complete: bool,
    engine: EngineAccess,
) -> Result<StatementWorkReport> {
    let read =
        snapshot.read(read_complete).map_err(|_| locate_error!(Error::invalid(t!("view.statement_work.invalid"))))?;
    explain_read(&read, engine)
}

pub(crate) fn explain_read(read: &StatementCounterRead<'_>, engine: EngineAccess) -> Result<StatementWorkReport> {
    if let Some(context) = read.context() {
        engine.require_owner(context.target.engine())?;
    }
    culprit_checks::views::statement_work::explain(read, |sample| {
        let counts = crate::native_spec(engine.resolved()).statement_retries(&read.coverage().source, sample)?;
        let metrics = culprit_yugabyte_knowledge::retries::outcome_metrics(&counts);
        Some((counts, metrics))
    })
}

#[cfg(test)]
mod tests;
