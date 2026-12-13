//! Per-entry cache reads keep their original native or captured owner, never a query-hash aggregate.
use super::CachedStatementRuntime;
use crate::facts::snapshot::SnapshotSample;
use culprit_model::{
    CaptureIdentity, Error, Result, SourceContinuity, ids::valid_evidence_key as valid_key, plan::digest, valid_digest,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{
    CollectionStop, CollectionTarget, DatasetFields, DiagnosticEvidenceRef, SourcePartition, StateSnapshotDescription,
    canonical_time,
    captured_snapshot::{CapturedSnapshotOrigin, CapturedSnapshotRead, CapturedSource, population},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The snapshot keeps its tagged dataset for hashing. Only the engine projection
/// may select a cache dataset, including shared retained definitions.
pub struct StatementSnapshot<'a, D> {
    pub snapshot: &'a StateSnapshotDescription<D>,
    pub target: &'a CollectionTarget,
    pub partition: &'a SourcePartition,
    pub source: &'a str,
    pub continuity: &'a SourceContinuity,
    pub plain: bool,
}

pub trait StatementSource: CapturedSource {
    type Dataset: Serialize;
    fn statement_snapshot(&self) -> Option<StatementSnapshot<'_, Self::Dataset>>;
    fn cache_dataset(dataset: &Self::Dataset) -> Option<DatasetFields<MssqlDataset>>;
    fn partition_is_consistent(&self) -> bool;
}

pub trait RuntimeSample: SnapshotSample {
    fn cached_runtime(&self) -> Option<&CachedStatementRuntime>;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model,id=culprit_model::EngineId)]
pub enum CachedRuntimeReadOrigin {
    /// Opaque identity issued by the native read owner; not an epoch or an authenticated archive receipt.
    NativeRead { read_id: String },
    /// The source digest pins the original descriptor, including its independent read clocks and coverage.
    /// Compact row positions pin canonical exported bytes without repeating capture/source/native-key tuples.
    Captured(CapturedSnapshotOrigin),
}

impl CachedRuntimeReadOrigin {
    fn read_id(&self) -> Result<String> {
        match self {
            Self::NativeRead { read_id } if valid_digest(read_id) => Ok(read_id.clone()),
            Self::Captured(origin) if origin.capture.is_valid() => cached_statement_read_id(&origin.capture.capture),
            _ => Err(culprit_model::locate_error!(invalid())),
        }
    }
}

/// One completed per-entry source read. The caller owns source admission and shutdown; this type creates neither.
/// Native detail variants establish counter semantics. The database label or query hash never does.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model,id=culprit_model::EngineId)]
pub struct CachedRuntimeRead<Source, Row> {
    pub origin: CachedRuntimeReadOrigin,
    pub description: Source,
    pub observations: Vec<Row>,
    /// Whether this carrier reconstructed every selected original row; native scope remains in the descriptor.
    pub read_complete: bool,
}

impl<Source, Row> CachedRuntimeRead<Source, Row> {
    /// Preserve the original receipt and declared completeness. As for native reads,
    /// call is_valid or captured_references before trusting the body.
    pub fn from_capture(read: CapturedSnapshotRead<Source, Row>) -> Self {
        Self {
            origin: CachedRuntimeReadOrigin::Captured(read.origin),
            description: read.description,
            observations: read.observations,
            read_complete: read.read_complete,
        }
    }

    pub fn is_captured(&self) -> bool {
        matches!(self.origin, CachedRuntimeReadOrigin::Captured(_))
    }

    pub fn read_id(&self) -> Result<String> {
        self.origin.read_id()
    }
}

impl<Source: StatementSource, Row: RuntimeSample + Clone> CachedRuntimeRead<Source, Row>
where
    Source::Record: From<Row>,
{
    pub fn matches_source(description: &Source) -> bool {
        StatementInput::Runtime.snapshot(description).is_some()
    }

    pub fn is_valid(&self) -> bool {
        Self::accepts_rows(&self.description, &self.observations, self.read_complete)
            && match &self.origin {
                CachedRuntimeReadOrigin::NativeRead { read_id } => valid_digest(read_id),
                CachedRuntimeReadOrigin::Captured(origin) => {
                    origin.validate(&self.description, self.records(), self.read_complete).is_ok()
                }
            }
    }

    pub fn accepts_rows<'a>(
        description: &Source,
        observations: impl IntoIterator<Item = &'a Row>,
        read_complete: bool,
    ) -> bool
    where
        Row: 'a,
    {
        let Some(read) = StatementInput::Runtime.snapshot(description) else { return false };
        if !read.is_valid() || !description.partition_is_consistent() {
            return false;
        }
        let rows = observations.into_iter().map(|row| {
            if !row.is_valid() || row.cached_runtime().is_none() {
                return Err(culprit_model::locate_error!(invalid()));
            }
            let sample = row.sample_identity();
            Ok((sample.source.as_str(), sample.key))
        });
        population::validate(&read.snapshot.sources, read_complete, rows, None).is_ok()
    }

    /// An opaque reference, independent of body completeness and archive authenticity.
    pub fn read_key(&self) -> Result<String> {
        cached_statement_read_key(&self.read_id()?, &self.description)
    }

    /// Structural matching only. The input owner authenticates the manifest separately.
    pub fn captured_references(&self) -> Result<Option<Vec<DiagnosticEvidenceRef>>> {
        if !Self::accepts_rows(&self.description, &self.observations, self.read_complete) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        match &self.origin {
            CachedRuntimeReadOrigin::NativeRead { read_id } if valid_digest(read_id) => Ok(None),
            CachedRuntimeReadOrigin::Captured(origin) => {
                origin.references(&self.description, self.records(), self.read_complete).map(Some)
            }
            _ => Err(culprit_model::locate_error!(invalid())),
        }
    }

    fn records(&self) -> impl Iterator<Item = Source::Record> + '_ {
        self.observations.iter().cloned().map(Into::into)
    }
}

impl<D> StatementSnapshot<'_, D> {
    pub(in crate::plan_cache) fn is_valid(&self) -> bool {
        valid_cache_target(self.target) && valid_key(self.source) && self.snapshot.is_valid()
    }

    /// Cache evidence accepts a plain snapshot only. It carries no database role claim.
    pub(in crate::plan_cache) fn read_context(&self) -> Result<culprit_protocol::NativeReadContext> {
        let context = self.snapshot.read_context(self.target, self.partition, None);
        (self.plain && context.is_valid()).then_some(context).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }

    pub(in crate::plan_cache) fn canonical_interval(&self) -> Result<(String, String)> {
        Ok((canonical_time(&self.snapshot.observed_from)?, canonical_time(&self.snapshot.observed_until)?))
    }
}

pub(in crate::plan_cache) fn valid_cache_target(target: &CollectionTarget) -> bool {
    target.database().is_some_and(|db| db.engine == crate::ID) && target.is_valid()
}

/// An independently retained statement is either runtime evidence or definition evidence.
/// A focused lookup cannot stand in for one of these snapshots.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StatementInput {
    Runtime,
    Definitions,
}

impl StatementInput {
    fn classify<S: StatementSource>(read: &StatementSnapshot<'_, S::Dataset>) -> Option<Self> {
        match S::cache_dataset(&read.snapshot.dataset)? {
            DatasetFields::Native(MssqlDataset::CachedRuntime) => Some(Self::Runtime),
            DatasetFields::Native(MssqlDataset::CachedDefinitions) | DatasetFields::RetainedPlans => {
                Some(Self::Definitions)
            }
            _ => None,
        }
    }

    pub fn snapshot<S: StatementSource>(self, source: &S) -> Option<StatementSnapshot<'_, S::Dataset>> {
        let read = source.statement_snapshot()?;
        (read.plain && Self::classify::<S>(&read)? == self).then_some(read)
    }
}

/// Runtime and separately acquired definitions use the original tagged dataset and interval.
pub fn cached_statement_read_key<S: StatementSource>(read_id: &str, description: &S) -> Result<String> {
    let read = description.statement_snapshot().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let snapshot = read.snapshot;
    if !valid_digest(read_id)
        || StatementInput::classify::<S>(&read).is_none()
        || !read.is_valid()
        || !description.partition_is_consistent()
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let (from, until) = read.canonical_interval()?;
    serde_json::to_vec(&(
        "native-cached-statement-read-v1",
        read_id,
        read.target,
        read.partition,
        read.source,
        read.continuity,
        &snapshot.dataset,
        from,
        until,
        &snapshot.sources,
    ))
    .map(|bytes| digest(&bytes))
    .map_err(|_| culprit_model::locate_error!(invalid()))
}

/// The completed source owner supplies its actual identity. Hashing it neither authenticates a capture nor
/// establishes native continuity. Unknown members remain isolated to this independently owned read.
pub fn cached_statement_read_id(capture: &CaptureIdentity) -> Result<String> {
    if !valid_cache_capture(capture) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    serde_json::to_vec(&("cached-statement-read-owner-v1", capture))
        .map(|bytes| digest(&bytes))
        .map_err(|_| culprit_model::locate_error!(invalid()))
}

/// Live cache reads can have an opaque caller ID without an archive revision.
pub(in crate::plan_cache) fn valid_cache_capture(capture: &CaptureIdentity) -> bool {
    valid_key(&capture.observation_id)
        && capture.revision.as_ref().is_none_or(|revision| {
            [&revision.outbox_id, &revision.owner_epoch, &revision.sequence].into_iter().all(|field| valid_key(field))
        })
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
