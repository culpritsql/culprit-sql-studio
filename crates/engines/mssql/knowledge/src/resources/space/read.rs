//! A SQL Server storage read binds original measurements to their declared populations.
//! The caller admits each typed observation envelope before lending its native point.
use super::{OperationalSpace, StoragePopulation};
use crate::{pressure_checks::allocation::CAPACITY_SOURCES, resources::files::MssqlDatabaseFile};
use culprit_model::{ObservationBounds, SourceState, StateSourceCoverage};
use culprit_protocol::{CollectionTarget, NativeReadContext, ObservationReadContext};
use std::collections::{BTreeMap, BTreeSet};

const MAX_STORAGE_RETAINED_ROWS: usize = 30_000;

pub fn recognizes(source: &str) -> bool {
    CAPACITY_SOURCES.contains(&source)
}

#[derive(Clone, Copy)]
pub enum StorageRow<'a> {
    DatabaseFile(&'a MssqlDatabaseFile),
    OperationalSpace(&'a OperationalSpace),
}

pub struct StorageObservationRow<'a> {
    pub source: &'a str,
    pub key: &'a str,
    pub row: StorageRow<'a>,
}

impl<'a> StorageRow<'a> {
    pub fn observed_at(self) -> &'a str {
        match self {
            Self::DatabaseFile(file) => &file.observed_at,
            Self::OperationalSpace(space) => &space.observed_at,
        }
    }

    /// The acquisition-time page has no closing clock. The instance log cannot be
    /// accepted from it until a native read establishes the original shared owner.
    pub fn fits_owner(self, target: &CollectionTarget, native: Option<&NativeReadContext>) -> bool {
        match self {
            Self::DatabaseFile(file) => file.fits_target(target),
            Self::OperationalSpace(space) => {
                space.database.as_deref().is_none_or(|name| target.database().is_some_and(|db| db.database == name))
                    && (space.population != StoragePopulation::SharedTempdbTransactionLog
                        || space.has_shared_tempdb_log_owner(native))
            }
        }
    }
}

pub fn is_valid<'a>(
    target: &CollectionTarget,
    context: &ObservationReadContext,
    sources: &[StateSourceCoverage],
    observations: impl ExactSizeIterator<Item = Option<StorageObservationRow<'a>>>,
    read_complete: bool,
) -> bool {
    if !target.is_valid()
        || !context.is_valid()
        || sources.is_empty()
        || sources.len() > CAPACITY_SOURCES.len()
        || observations.len() > MAX_STORAGE_RETAINED_ROWS
        || context.native().is_some_and(|native| native.target != *target)
    {
        return false;
    }
    let mut counts = BTreeMap::new();
    for source in sources {
        if !recognizes(&source.source) || !source.is_valid() || counts.insert(source.source.as_str(), 0u32).is_some() {
            return false;
        }
    }
    // A collector clock cannot bound a native observation. Only a native clock can.
    let native = context.native();
    let bounds = match native {
        None => None,
        Some(read) => {
            let Some(bounds) = ObservationBounds::new(&read.observed_from, &read.observed_until) else {
                return false;
            };
            Some(bounds)
        }
    };
    let mut keys = BTreeSet::new();
    for observation in observations {
        let Some(point) = observation else { return false };
        let Some(count) = counts.get_mut(point.source) else { return false };
        if !keys.insert((point.source, point.key))
            || !point.row.fits_owner(target, native)
            || bounds.as_ref().is_some_and(|window| !window.contains(point.row.observed_at()))
        {
            return false;
        }
        *count += 1;
    }
    sources.iter().all(|source| {
        let count = counts[source.source.as_str()];
        count <= source.records
            && (!read_complete || count == source.records)
            && (count == 0 || matches!(source.state, SourceState::Collected | SourceState::Partial))
    })
}
