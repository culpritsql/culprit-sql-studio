//! SQL Server's part of the report on cleanup: its open transactions, and the store of old row versions.

use crate::{
    facts::{
        MssqlFact,
        scan::{OwnScan, cleanups},
        snapshot::FactIn,
    },
    operations::reads::cleanup::{CleanupFamily, RetainedCleanup},
};
use culprit_check_kit::{
    maintenance,
    own_cleanup::{
        CleanupFinding, CleanupParts, CleanupRow, CleanupSample, FoundCleanup, OwnCleanup, ReadsCleanup,
        ScannedCleanup, invalid_cleanup,
    },
};
use culprit_model::{Result, SourceOutcome, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    DatasetFields, SourcePartition, captured_snapshot::HeaderSource, own_rows::StoredRow, own_scan::RowOf,
    source_observation::CollectionSource,
};
use std::collections::BTreeSet;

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

impl<Scan: OwnScan> ReadsCleanup<Scan> for FactIn<RowOf<Scan>>
where
    Self: Clone,
{
    /// Each source has a read of its own, so a damaged one costs only its own rows.
    fn scanned<'a>(scan: &'a Scan, _: &str, sources: &[SourceOutcome]) -> Option<ScannedCleanup<'a, Self>>
    where
        Self: 'a,
    {
        let (mut reads, mut refused, mut rows) = (Vec::new(), BTreeSet::new(), Vec::new());
        for read in cleanups(scan) {
            reads.push(read.source.as_str());
            if read.is_valid() {
                rows.extend(&read.observations);
            } else {
                refused.insert(read.source.clone());
            }
        }
        if reads.is_empty() {
            return None;
        }
        let reported = |read: &&SourceOutcome| {
            reads.contains(&read.source.as_str()) || <Self as ReadsCleanup<Scan>>::reports(&read.source)
        };
        let sources = sources.iter().filter(reported).cloned().collect();
        rows.retain(|row| !refused.contains(row.sample().source.as_str()));
        // Every row of a valid read holds a fact about cleanup.
        let rows = rows.into_iter().filter_map(CleanupSample::kept).collect();
        Some(ScannedCleanup { sources, found: FoundCleanup::Rows { reads, refused, rows } })
    }

    /// The oldest transaction, which every scan measures, already says it all.
    fn holders(_: &Scan) -> Vec<maintenance::RetainedCleanup> {
        Vec::new()
    }

    /// SQL Server has no replication slots.
    fn lone_slots(_: &Scan) -> Vec<maintenance::RetentionSlotProof> {
        Vec::new()
    }

    /// The read of cleanup itself has to say which instance answered. A read of all operational rows can hold others,
    /// too, and says so row by row.
    fn check_saved<'a>(source: &Scan::Source, rows: impl Iterator<Item = &'a RowOf<Scan>>) -> Result<()>
    where
        RowOf<Scan>: 'a,
        Scan::Source: 'a,
    {
        let is_cleanup = source.operational_header().is_some_and(|read| matches!(read.dataset, DatasetFields::Cleanup));
        if is_cleanup && *source.target_partition().1 == SourcePartition::Target {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "mssql.cleanup.partition"));
        }
        RetainedCleanup::from_rows(source, rows).map(|_| ())
    }

    fn reports(source: &str) -> bool {
        CleanupFamily::declared(source).is_some_and(CleanupFamily::explains_cleanup)
    }

    fn supports_holder(row: &RowOf<Scan>, holder: &culprit_model::OpenTransaction) -> bool {
        crate::operations::reads::cleanup::CleanupPoint::of(row).is_some_and(|point| point.supports(holder))
    }
}

#[cfg(test)]
mod tests;
