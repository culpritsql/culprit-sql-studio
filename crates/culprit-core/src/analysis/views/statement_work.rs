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

pub(crate) fn explain_recorded(
    input: crate::evidence::OperationalRows<'_>,
    engine: EngineAccess,
) -> Result<StatementWorkReport> {
    let read = crate::telemetry::SourceObservation::statement_counter_read(
        input.source,
        input.observations.iter().copied().map(Some),
        input.read_complete,
    )?;
    explain_read(&read, engine)
}

fn explain_read(read: &StatementCounterRead<'_>, engine: EngineAccess) -> Result<StatementWorkReport> {
    if let Some(context) = read.context() {
        engine.require_owner(context.target.engine())?;
    }
    let statements = crate::native_spec(engine.resolved()).statements();
    culprit_checks::views::statement_work::explain(read, |point| statements.retries(point))
}

#[cfg(test)]
mod tests;
