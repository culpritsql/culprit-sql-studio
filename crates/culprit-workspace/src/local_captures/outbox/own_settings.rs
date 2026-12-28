//! A saved settings capture explained by the engine that declares its saved report.
use crate::{LocalCapturedAnalysis, LocalOwnSettings, local_captures::require_owner};
use culprit_core::{EngineReportKind, retained_synthesis::operational_reports::explain_captured_settings};
use culprit_model::{Engine, Result, Roster, engine_access::EngineAccess};
use culprit_native_collector::collector::outbox::CompletedSnapshot;

pub(super) fn explain(
    kind: EngineReportKind,
    capture: CompletedSnapshot,
    owner: Engine,
    roster: &Roster,
) -> Result<LocalCapturedAnalysis> {
    let connection = capture.connection().to_owned();
    let collected_from = capture.collected_from().to_owned();
    let collected_until = capture.collected_until().to_owned();
    let bytes_read = capture.bytes_read();
    let read = Box::new(capture.into_pool_settings_read()?);
    let engine = read.description.target.engine();
    require_owner(&engine, roster, Some(&owner.id()))?;
    roster.admit_value(&read)?;
    let report = Box::new(explain_captured_settings(kind, &read, EngineAccess::admitted(owner))?);
    let settings = LocalOwnSettings { connection, read, report, collected_from, collected_until, bytes_read };
    Ok(LocalCapturedAnalysis::Settings(Box::new(settings)))
}
