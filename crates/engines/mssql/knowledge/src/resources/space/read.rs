//! A SQL Server storage read binds original measurements to their declared populations.
//! The caller admits each typed observation envelope before lending its native point.
use super::{MssqlOperationalSpace, StoragePopulation};
use crate::{
    facts::{
        MssqlFact,
        snapshot::{FactRow, SnapshotSample},
    },
    pressure_checks::allocation::CAPACITY_SOURCES,
    resources::files::MssqlDatabaseFile,
};
use culprit_model::{ObservationBounds, SourceState, StateSourceCoverage};
use culprit_model::{
    Result,
    resources::{SpaceUsage, StoragePointRef},
};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, ObservationReadContext};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

const MAX_STORAGE_RETAINED_ROWS: usize = 30_000;

pub trait StorageEvidence: SnapshotSample {
    fn storage_row(&self) -> Option<StorageObservationRow<'_>>;
}

impl<Row: FactRow> StorageEvidence for Row {
    fn storage_row(&self) -> Option<StorageObservationRow<'_>> {
        let row = match self.native_fact()? {
            MssqlFact::MssqlOperationalSpace(space) => StorageRow::OperationalSpace(space),
            MssqlFact::MssqlDatabaseFile(file) => StorageRow::DatabaseFile(file),
            _ => return None,
        };
        let sample = self.sample_identity();
        Some(StorageObservationRow { source: sample.source.as_str(), key: sample.key, row })
    }
}

pub struct StorageCapture<'a> {
    pub target: &'a CollectionTarget,
    pub context: NativeReadContext,
    pub sources: &'a [StateSourceCoverage],
}

pub trait StorageSource {
    /// An acquisition page can prove a lower clock bound, but never a complete read.
    fn opening_storage_window(&self) -> Option<(&CollectionTarget, &str)>;
    fn storage_capture(&self) -> Result<StorageCapture<'_>>;
}

impl<T: culprit_protocol::own_rows::OperationalWindowSource + ?Sized> StorageSource for T {
    fn opening_storage_window(&self) -> Option<(&CollectionTarget, &str)> {
        self.opening_operational_window()
    }

    fn storage_capture(&self) -> Result<StorageCapture<'_>> {
        let capture = self.operational_capture()?;
        Ok(StorageCapture { target: capture.target, context: capture.context, sources: capture.sources })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct StorageRead {
    pub target: CollectionTarget,
    pub context: ObservationReadContext,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<StorageSample>,
    pub read_complete: bool,
}

/// One allocation or file row, with the source and key it was read under.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct StorageSample {
    pub source: String,
    pub key: String,
    pub body: StoragePoint,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum StoragePoint {
    DatabaseFile(Box<MssqlDatabaseFile>),
    OperationalSpace(MssqlOperationalSpace),
}

impl StorageSample {
    /// Take the native row out of its shared envelope. Any other row, or an invalid one, is refused.
    pub fn from_evidence(row: &impl StorageEvidence) -> Option<Self> {
        let StorageObservationRow { source, key, row: point } = row.storage_row().filter(|_| row.is_valid())?;
        let body = match point {
            StorageRow::DatabaseFile(file) => StoragePoint::DatabaseFile(Box::new(file.clone())),
            StorageRow::OperationalSpace(space) => StoragePoint::OperationalSpace(space.clone()),
        };
        Some(Self { source: source.into(), key: key.into(), body })
    }

    pub fn storage_row(&self) -> StorageObservationRow<'_> {
        let row = match &self.body {
            StoragePoint::DatabaseFile(file) => StorageRow::DatabaseFile(file),
            StoragePoint::OperationalSpace(space) => StorageRow::OperationalSpace(space),
        };
        StorageObservationRow { source: &self.source, key: &self.key, row }
    }

    pub fn is_valid(&self) -> bool {
        culprit_model::ids::valid_evidence_key(&self.source)
            && culprit_model::ids::valid_evidence_key(&self.key)
            && match &self.body {
                StoragePoint::DatabaseFile(file) => {
                    self.source == crate::pressure_checks::allocation::FILE_CAPACITY_SOURCE
                        && file.is_valid()
                        && file.key().is_ok_and(|key| key == self.key)
                }
                StoragePoint::OperationalSpace(space) => space.is_valid() && space.matches_sample_source(&self.source),
            }
    }
}

impl StorageRead {
    /// Retain the native storage population without copying unrelated operational rows.
    pub fn from_source<'a, Row: StorageEvidence + 'a>(
        source: &impl StorageSource,
        observations: impl IntoIterator<Item = &'a Row>,
        read_complete: bool,
    ) -> Result<Self> {
        let storage = observations
            .into_iter()
            .filter(|row| recognizes(row.sample_identity().source))
            .map(|row| {
                StorageSample::from_evidence(row)
                    .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
            })
            .collect::<Result<_>>()?;
        Self::selected(source, storage, read_complete)
    }

    fn selected(source: &impl StorageSource, observations: Vec<StorageSample>, read_complete: bool) -> Result<Self> {
        let capture = source.storage_capture()?;
        let sources = capture.sources.iter().filter(|source| recognizes(&source.source)).cloned().collect();
        let read = Self {
            target: capture.target.clone(),
            context: ObservationReadContext::Native { context: Box::new(capture.context) },
            sources,
            observations,
            read_complete,
        };
        read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn recognizes(source: &str) -> bool {
        recognizes(source)
    }

    pub fn is_valid(&self) -> bool {
        let points = self.observations.iter().map(|row| row.is_valid().then(|| row.storage_row()));
        is_valid(&self.target, &self.context, &self.sources, points, self.read_complete)
    }

    pub fn source_outcomes(&self) -> Result<Vec<culprit_model::SourceOutcome>> {
        super::report::source_outcomes(
            &self.sources,
            self.observations.iter().map(|row| row.source.as_str()),
            self.read_complete,
        )
    }

    /// Native file rows count towards the census and never become a second allocation.
    pub fn projected_spaces(&self) -> impl Iterator<Item = SpaceUsage> {
        let database = self.target.database();
        self.observations.iter().filter_map(move |row| {
            let StoragePoint::OperationalSpace(native) = &row.body else { return None };
            native.project(&row.source, &row.key, &database?.database)
        })
    }

    pub fn space(&self, reference: &StoragePointRef) -> Option<&MssqlOperationalSpace> {
        if !self.is_valid() {
            return None;
        }
        let point = self.observations.iter().find(|row| reference.identifies(&row.source, &row.key))?;
        let StoragePoint::OperationalSpace(space) = &point.body else { return None };
        Some(space)
    }
}

pub fn recognizes(source: &str) -> bool {
    CAPACITY_SOURCES.contains(&source)
}

#[derive(Clone, Copy)]
pub enum StorageRow<'a> {
    DatabaseFile(&'a MssqlDatabaseFile),
    OperationalSpace(&'a MssqlOperationalSpace),
}

pub struct StorageObservationRow<'a> {
    pub source: &'a str,
    pub key: &'a str,
    pub row: StorageRow<'a>,
}

impl MssqlOperationalSpace {
    pub fn fits_source(&self, source: &impl StorageSource) -> bool {
        StorageRow::OperationalSpace(self).fits_source(source)
    }
}

impl<'a> StorageRow<'a> {
    pub(crate) fn fits_source(self, source: &impl StorageSource) -> bool {
        if let Some((target, observed_from)) = source.opening_storage_window() {
            return self.fits_owner(target, None)
                && ObservationBounds::new(observed_from, self.observed_at()).is_some();
        }
        let Ok(read) = source.storage_capture() else { return false };
        let Some(bounds) = ObservationBounds::new(&read.context.observed_from, &read.context.observed_until) else {
            return false;
        };
        self.fits_window(read.target, Some(&read.context), Some(&bounds))
    }

    fn fits_window(
        self,
        target: &CollectionTarget,
        native: Option<&NativeReadContext>,
        bounds: Option<&ObservationBounds>,
    ) -> bool {
        self.fits_owner(target, native) && bounds.is_none_or(|window| window.contains(self.observed_at()))
    }

    pub fn observed_at(self) -> &'a str {
        match self {
            Self::DatabaseFile(file) => &file.observed_at,
            Self::OperationalSpace(space) => &space.observed_at,
        }
    }

    /// The acquisition-time page has no closing clock. The instance log cannot be
    /// accepted from it until a native read establishes the original shared owner.
    fn fits_owner(self, target: &CollectionTarget, native: Option<&NativeReadContext>) -> bool {
        match self {
            Self::DatabaseFile(file) => file.fits_target(target),
            Self::OperationalSpace(space) => {
                target.engine() == crate::ID
                    && space
                        .database
                        .as_deref()
                        .is_none_or(|name| target.database().is_some_and(|db| db.database == name))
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
    if target.engine() != crate::ID
        || !target.is_valid()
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
        if !keys.insert((point.source, point.key)) || !point.row.fits_window(target, native, bounds.as_ref()) {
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
