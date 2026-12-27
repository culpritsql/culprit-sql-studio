//! A saved history in the rows of its own engine, checked and explained while its file is still held.
use crate::{LocalCapturedAnalysis, LocalOwnHistory, local_captures::require_owner};
use culprit_core::{EngineReportKind, retained_synthesis::operational_reports::explain_history};
use culprit_model::{EngineId, Result, Roster, engine_access::EngineAccess};
use culprit_native_collector::collector::outbox::CompletedResourceSamples;

pub(super) fn explain(
    kind: EngineReportKind,
    captured: CompletedResourceSamples,
    roster: &Roster,
    route_engine: Option<&EngineId>,
) -> Result<LocalCapturedAnalysis> {
    let connection = captured.connection().to_owned();
    let collected_from = captured.collected_from().to_owned();
    let collected_until = captured.collected_until().to_owned();
    let bytes_read = captured.bytes_read();
    let read = Box::new(captured.into_history_read()?);
    let engine = read.description.target.engine();
    require_owner(&engine, roster, route_engine)?;
    roster.admit_value(&read)?;
    let report = Box::new(explain_history(kind, &read, EngineAccess::admitted(roster.require(&engine)?))?);
    let history = LocalOwnHistory { connection, read, report, collected_from, collected_until, bytes_read };
    Ok(LocalCapturedAnalysis::History(Box::new(history)))
}
