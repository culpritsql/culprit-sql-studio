//! A missing holder cannot identify the original cleanup reader or prove an empty horizon.
use crate::retention::{cleanup::CleanupRow, declares_cleanup_row};
use culprit_model::{ObservationBounds, Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{CollectionTarget, SourcePartition, StateSnapshotDescription};
use std::collections::BTreeSet;

/// Built-in views are known even when a read failed. An embedded view needs
/// its recorded inventory or a retained observation carrying its identity.
pub fn verify_retained_holders<'a, D>(
    target: &CollectionTarget,
    partition: &SourcePartition,
    snapshot: &StateSnapshotDescription<D>,
    rows: impl Iterator<Item = Option<CleanupRow<'a>>>,
) -> Result<()> {
    let invalid = || locate_error!(DeliveryProblem::Integrity.error());
    let database = target.database().filter(|db| db.engine == crate::ID).ok_or_else(invalid)?;
    if *partition != SourcePartition::Target {
        return Err(invalid());
    }
    let bounds = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until).ok_or_else(invalid)?;
    let mut embedded = BTreeSet::new();
    for row in rows {
        match row.ok_or_else(invalid)? {
            CleanupRow::Holder { holder, .. } => {
                if !holder.captured_in(&database.database, &bounds) {
                    return Err(invalid());
                }
                embedded.insert(holder.source.as_str());
            }
            CleanupRow::Coverage { coverage, .. } => {
                embedded.extend(coverage.native_sources.iter().map(String::as_str))
            }
        }
    }
    if snapshot
        .sources
        .iter()
        .any(|entry| !declares_cleanup_row(&entry.source) && !embedded.contains(entry.source.as_str()))
    {
        return Err(invalid());
    }
    Ok(())
}
