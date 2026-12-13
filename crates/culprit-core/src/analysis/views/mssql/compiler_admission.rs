//! Bind compiler-admission snapshot observations to the owner's pure interpreter.
use super::source_coverage;
use crate::telemetry::CompilerAdmissionSnapshot;
use culprit_model::coverage::SourceOutcome;
use culprit_model::{Result, locate_error};
use culprit_mssql::request_work::compiler::focus::CompilerEvidence;
use culprit_mssql::request_work::compiler::report::{self as owner, CompilerAdmissionRow};
use culprit_mssql_portable::reports::admission::CompilerAdmissionReport;

pub fn explain(
    snapshot: &CompilerAdmissionSnapshot,
    source: Option<&SourceOutcome>,
) -> Result<CompilerAdmissionReport> {
    if !snapshot.is_valid()
        || !source_coverage::consistent_source(source, snapshot.observations.iter().map(|row| row.source.as_str()))
    {
        return Err(locate_error!(owner::invalid()));
    }
    let mut rows = Vec::with_capacity(snapshot.observations.len());
    for row in &snapshot.observations {
        match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::CompilerWaiter(waiter),
            )) => rows.push(CompilerAdmissionRow::Waiter { key: &row.key, activity: &waiter.request.key }),
            crate::ObservationBody::CounterSet(_) => {
                let facts = row.compiler_gateway_facts()?;
                rows.push(CompilerAdmissionRow::Gateway { key: &row.key, facts });
            }
            _ => return Err(locate_error!(owner::invalid())),
        }
    }
    let qualified_owner = snapshot.context.as_ref().is_some_and(|context| context.has_qualified_local_owner());
    owner::explain_rows(&rows, qualified_owner, source)
}

#[cfg(test)]
mod tests;
