//! SQL Server's part of the report on cleanup: its open transactions, and the store of old row versions.

use crate::{facts::MssqlFact, operations::reads::cleanup::CleanupFamily};
use culprit_check_kit::own_cleanup::{CleanupFinding, CleanupParts, CleanupRow, OwnCleanup, invalid_cleanup};
use culprit_model::{Result, SourceOutcome, locate_error};

impl<Request, Source, Row> OwnCleanup for MssqlFact<Request, Source, Row> {
    fn cleanup_finding(&self, source: &str) -> Option<CleanupFinding> {
        let (family, finding) = match self {
            Self::MssqlCleanupHorizon(horizon) if horizon.is_empty() => {
                (CleanupFamily::Horizon, CleanupFinding::NothingHeld)
            }
            Self::MssqlCleanupHorizon(_) => (CleanupFamily::Horizon, CleanupFinding::Holder),
            Self::MssqlPersistentVersionStore(_) => (CleanupFamily::Persistent, CleanupFinding::Holder),
            _ => return None,
        };
        family.accepts_source(source).then_some(finding)
    }

    /// The size of the store is never an incident. An old transaction that holds it back can be one.
    fn explains_an_incident(&self) -> bool {
        matches!(self, Self::MssqlCleanupHorizon(_))
    }

    fn explain_cleanup(rows: Vec<CleanupRow<'_, Self>>, _: &[SourceOutcome]) -> Result<CleanupParts> {
        let points = rows
            .into_iter()
            .map(|CleanupRow { reference, own }| match own {
                Self::MssqlCleanupHorizon(horizon) => Ok(horizon.cleanup_explanation(reference)),
                Self::MssqlPersistentVersionStore(store) => Ok(store.cleanup_explanation(reference)),
                _ => Err(locate_error!(invalid_cleanup())),
            })
            .collect::<Result<_>>()?;
        Ok(CleanupParts { points, ..CleanupParts::default() })
    }
}

#[cfg(test)]
mod tests;
