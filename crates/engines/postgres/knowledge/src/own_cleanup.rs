//! PostgreSQL's part of the report on cleanup: the sessions, slots and prepared transactions that hold old rows.

use crate::{cleanup_view::retention_details, facts::PostgresFact};
use culprit_check_kit::own_cleanup::{CleanupFinding, CleanupParts, CleanupRow, OwnCleanup, invalid_cleanup};
use culprit_model::{Result, SourceOutcome, locate_error};

impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnCleanup
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
{
    fn cleanup_finding(&self, _: &str) -> Option<CleanupFinding> {
        matches!(self, Self::Retention(_) | Self::RetentionCoverage(_)).then_some(CleanupFinding::Holder)
    }

    /// An incident about PostgreSQL's cleanup brings the holder that it rests on, and explains itself.
    fn explains_an_incident(&self) -> bool {
        false
    }

    /// How far cleanup can go is known only from all holders together, and from which sources they came.
    fn explain_cleanup(rows: Vec<CleanupRow<'_, Self>>, sources: &[SourceOutcome]) -> Result<CleanupParts> {
        let (mut holders, mut coverage) = (Vec::new(), None);
        for row in rows {
            match row.own {
                Self::Retention(holder) => holders.push(&**holder),
                Self::RetentionCoverage(read) if coverage.is_none() => coverage = Some(read),
                _ => return Err(locate_error!(invalid_cleanup())),
            }
        }
        let retained = retention_details(None, holders, coverage, sources)?;
        Ok(CleanupParts { retained, ..CleanupParts::default() })
    }
}

#[cfg(test)]
mod tests;
