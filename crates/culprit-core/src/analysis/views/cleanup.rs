//! The report on what the rows of one capture say about cleanup.

use crate::{
    Observation,
    facts::{EngineFact, ask},
};
use culprit_check_kit::own_cleanup::{CleanupParts, CleanupSample, OwnCleanup, invalid_cleanup};
use culprit_checks::views::cleanup as shared;
use culprit_model::{Result, SourceOutcome, cleanup_report::CleanupReport, locate_error};
use culprit_protocol::own_rows::Lends;

/// `sources` are the caller's exact selection for this report, including those that failed without a row. The rows are all
/// of one engine, and it explains them.
pub fn explain(rows: &[&Observation], sources: &[SourceOutcome]) -> Result<CleanupReport> {
    fn of<Own>(_: &Own, rows: &[&Observation], sources: &[SourceOutcome]) -> Result<CleanupReport>
    where
        Own: OwnCleanup + Clone,
        EngineFact: Lends<Own>,
    {
        let rows = rows.iter().map(|row| CleanupSample::<Own>::kept(*row)).collect::<Option<Vec<_>>>();
        shared::explain(&rows.ok_or_else(|| locate_error!(invalid_cleanup()))?, sources)
    }
    let Some(first) = rows.first() else { return shared::explain_parts(CleanupParts::default(), sources) };
    let refused = || locate_error!(invalid_cleanup());
    ask!(cleanup, first.body.engine_fact().ok_or_else(refused)?, |own| of(own, rows, sources), Err(refused()))
}

#[cfg(test)]
mod tests;
