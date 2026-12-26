//! Authenticate the historical runtime receipt and the selected compilation capture before
//! binding their retained native query candidates.
use super::{MssqlPrerequisite, TelemetryRecord};
use crate::telemetry::CollectionDescription;
use crate::telemetry::source_read::{IncidentJournal, VerifiedRead, invalid};
use culprit_model::error::Result;
use culprit_mssql::query_store::compilation::baseline::CompilationCounterPoint;
use culprit_mssql::source_read::query_compilation::{QueryCompilationAnswer, QueryCompilationSelection};
use culprit_protocol::{DiagnosticEvidenceRef, own_followups::FreshRead};

impl CollectionDescription {
    /// The original Query Store target and partition authorize a database incarnation together.
    pub fn query_store_namespace(&self) -> Option<String> {
        culprit_mssql::query_store::identity::query_store_database_namespace(&self.target, &self.partition)
    }
}

/// Keep every selected query-number candidate, including changed incarnations.
pub(super) fn query_compilation(
    fresh: FreshRead<'_, IncidentJournal>,
    proof: &MssqlPrerequisite,
) -> Result<QueryCompilationAnswer> {
    let FreshRead { source, original, read } = fresh;
    let TelemetryRecord::QueryRuntime(runtime) = original else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let history = source.query_history().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let [failed, answer] = [source, read.rows.source()].map(|source| (&source.target, &source.partition));
    let query = proof.query_in(&history.query_ids, failed, answer);
    let query = query.ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let selection = QueryCompilationSelection::from_candidates(
        query,
        &read.receipts.result,
        read.rows.declared(),
        compilation_candidates(&read),
    )?;
    QueryCompilationAnswer::from_runtime(read.receipts, &source.source, &history.interval, runtime, selection)
}

pub(super) fn compilation_candidates<'a>(
    read: &VerifiedRead<'a>,
) -> impl Iterator<Item = Result<(&'a DiagnosticEvidenceRef, CompilationCounterPoint)>> {
    read.rows.verified().map(|row| {
        let row = row?;
        let TelemetryRecord::Operational(point) = row.record else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        Ok((row.reference, CompilationCounterPoint::from_row(point)?))
    })
}

#[cfg(test)]
mod tests;
