//! PostgreSQL's part of the report on cleanup: the sessions, slots and prepared transactions that hold old rows.

use crate::{
    cleanup_view::{explain_population, report_sources, retention_details},
    facts::{
        PostgresFact,
        rows::FactIn,
        scan::{OwnScan, retention},
    },
    retention::{RetentionSnapshot, cleanup::cleanup_row, diagnosis_holders},
    synthesis::cleanup::verify_retained_holders,
};
use culprit_check_kit::{
    maintenance::{RetainedCleanup, RetentionSlotProof},
    own_cleanup::{
        CleanupFinding, CleanupParts, CleanupRow, CleanupSample, FoundCleanup, OwnCleanup, ReadsCleanup,
        ScannedCleanup, invalid_cleanup,
    },
};
use culprit_model::{Result, SourceOutcome, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{captured_snapshot::HeaderSource, own_scan::RowOf, source_observation::CollectionSource};
use std::{borrow::Cow, collections::BTreeSet};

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
                Self::RetentionCoverage(read) if coverage.is_none() => coverage = Some(&**read),
                _ => return Err(locate_error!(invalid_cleanup())),
            }
        }
        let retained = retention_details(None, holders, coverage, sources)?;
        Ok(CleanupParts { retained, ..CleanupParts::default() })
    }
}

impl<Scan: OwnScan> ReadsCleanup<Scan> for FactIn<RowOf<Scan>>
where
    Self: Clone,
{
    fn scanned<'a>(scan: &'a Scan, database: &str, sources: &[SourceOutcome]) -> Option<ScannedCleanup<'a, Self>>
    where
        Self: 'a,
    {
        let population = retention(scan)?;
        let sources = report_sources(population, sources);
        if population.usable_for_cleanup(database, &sources) {
            let found = FoundCleanup::Whole(explain_population(population, &sources));
            return Some(ScannedCleanup { sources, found });
        }
        // Holders that still hold up are shown one by one. Without the others, none of them is the oldest.
        let mut refused = BTreeSet::new();
        let holders = population.recover_holders(database, &mut refused).into_iter();
        let rows = holders
            .map(|(key, holder)| CleanupSample {
                source: holder.source.as_str().into(),
                key: key.into(),
                own: Cow::Owned(PostgresFact::Retention(Box::new(holder.clone()))),
                is_valid: true,
            })
            .collect();
        Some(ScannedCleanup { sources, found: FoundCleanup::Rows { reads: Vec::new(), refused, rows } })
    }

    fn holders(scan: &Scan) -> Vec<RetainedCleanup> {
        retention(scan).map(diagnosis_holders).unwrap_or_default()
    }

    fn lone_slots(scan: &Scan) -> Vec<RetentionSlotProof> {
        retention(scan).map(RetentionSnapshot::unique_slot_proofs).unwrap_or_default()
    }

    /// Only the read of cleanup itself. It ran in one database and names every place where it looked.
    fn check_saved<'a>(source: &Scan::Source, rows: impl Iterator<Item = &'a RowOf<Scan>>) -> Result<()>
    where
        RowOf<Scan>: 'a,
        Scan::Source: 'a,
    {
        let (target, partition) = source.target_partition();
        let read = source.operational_header().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        verify_retained_holders(target, partition, read, rows.map(cleanup_row))
    }

    /// Such a capture was read for this report alone.
    fn reports(_: &str) -> bool {
        true
    }

    fn supports_holder(_row: &RowOf<Scan>, _holder: &culprit_model::OpenTransaction) -> bool {
        false
    }
}

#[cfg(test)]
pub(crate) mod tests;
