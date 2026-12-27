//! Per-entry cache reads keep their original native or captured owner, never a query-hash aggregate.
use super::CachedStatementRuntime;
use crate::{
    facts::{
        MssqlFact,
        snapshot::{FactIn, OwnRow, OwnSource, SnapshotSample},
    },
    plan_cache::definitions::scope::OriginalDefinitions,
    plan_capture::cache::{CacheRead, CacheSource},
};
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, Error, Result, ServerInfo, SourceContinuity, StateSourceCoverage,
    ids::valid_evidence_key as valid_key,
    plan::{DefinitionPayload, digest},
    valid_digest,
};
use culprit_protocol::source_observation::CollectionSource;
use culprit_protocol::{
    CollectionStop, CollectionTarget, DatasetFields, DiagnosticEvidenceRef, ObservedSample, SourcePartition,
    StateSnapshotDescription, canonical_time,
    captured_snapshot::{CapturedSnapshotOrigin, CapturedSnapshotRead, CapturedSource, HeaderSource, population},
    own_cached_statements::{OwnCachedStatements, OwnDefinition, StatementRow},
    own_rows::{HostSource, Lends},
    redact::ShareRead,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

/// The snapshot keeps its tagged dataset for hashing. Only the engine projection
/// may select a cache dataset, including shared retained definitions.
pub struct StatementSnapshot<'a, D> {
    pub selection: CacheRead,
    pub snapshot: &'a StateSnapshotDescription<D>,
    pub target: &'a CollectionTarget,
    pub partition: &'a SourcePartition,
    pub source: &'a str,
    pub continuity: &'a SourceContinuity,
    pub plain: bool,
}

/// Borrow a cache statement from the closed record union. The definition
/// carries its source proof so an unrelated catalog object cannot supply text.
pub enum StatementRecord<'a, Sample> {
    Runtime(&'a Sample),
    Definition { source: &'a str, key: &'a str, statement: crate::plan_capture::StoredStatement<'a> },
}

/// The host's capture, as the reads of the cache take it.
pub trait StatementSource: CapturedSource + CacheSource + ShareRead {
    type Dataset: Serialize;
    type Runtime: RuntimeSample;
    fn original_statement<'a>(&self, record: &'a Self::Record) -> Result<Option<StatementRecord<'a, Self::Runtime>>>;
    fn statement_snapshot(&self) -> Option<StatementSnapshot<'_, Self::Dataset>>;
}

impl<Source> StatementSource for Source
where
    Source: OwnSource + OriginalDefinitions + ShareRead + 'static,
    <Source as HeaderSource>::NativeDataset: Serialize,
    <Source as CapturedSource>::Record:
        StatementRow<Row = <Source as HostSource>::Row, Fact: Lends<FactIn<<Source as HostSource>::Row>>>,
{
    type Dataset = DatasetFields<<Source as HeaderSource>::NativeDataset>;
    type Runtime = <Source as HostSource>::Row;

    fn original_statement<'a>(&self, record: &'a Self::Record) -> Result<Option<StatementRecord<'a, Self::Runtime>>> {
        if let Some(row) = record.measured() {
            return Ok(Some(StatementRecord::Runtime(row)));
        }
        let Some(OwnDefinition { source, key, fact }) = record.own_definition() else { return Ok(None) };
        let Some(own) = fact.lend() else { return Ok(None) };
        let statement = own.cached_statement(self)?;
        Ok(statement.map(|statement| StatementRecord::Definition { source, key, statement }))
    }

    fn statement_snapshot(&self) -> Option<StatementSnapshot<'_, Self::Dataset>> {
        let (target, partition) = self.target_partition();
        Some(StatementSnapshot {
            selection: self.cache_read()?,
            snapshot: self.operational_header()?,
            target,
            partition,
            source: self.source_name(),
            continuity: self.continuity(),
            plain: self.is_plain(),
        })
    }
}

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    pub(crate) fn cache_measurement(&self) -> Option<CacheRead> {
        match self {
            Self::MssqlCachedRuntime(_) => Some(CacheRead::Runtime),
            Self::MssqlStatementGrants(_) => Some(CacheRead::StatementGrants),
            _ => None,
        }
    }
}

impl CacheRead {
    /// Runtime observations can name a different physical source from the logical reader.
    /// Statement grants are an instance-local read with a fixed, single native source.
    pub(in crate::plan_cache) fn accepts_point_source(self, source: &impl CollectionSource, original: &str) -> bool {
        let (target, partition) = source.target_partition();
        valid_cache_target(target)
            && match self {
                Self::Runtime => true,
                Self::StatementGrants => {
                    source.source_name() == self.name()
                        && original == self.source()
                        && matches!(partition, SourcePartition::InstanceLocal { .. })
                }
                Self::Definitions | Self::StatementDefinitions | Self::RetainedPlans => false,
            }
    }

    /// Check in both directions. A cache dataset cannot carry unrelated measurements,
    /// and a cache point cannot move to another stream with the same physical label.
    pub(crate) fn require_row<Request, Source, Row>(
        source: &impl CacheSource,
        own: Option<&MssqlFact<Request, Source, Row>>,
        sample: ObservedSample<'_>,
    ) -> Result<()> {
        let fits = match own.and_then(MssqlFact::cache_measurement) {
            Some(measured) => measured.accepts_sample(source, sample),
            None => source.cache_read().is_none(),
        };
        if fits {
            Ok(())
        } else {
            Err(culprit_model::locate_error!(invalid(), "telemetry.export.cached_sample_matches"))
        }
    }

    fn accepts_sample(self, source: &impl CacheSource, sample: ObservedSample<'_>) -> bool {
        source.cache_read() == Some(self)
            && source.is_plain()
            && sample.is_plain_at(culprit_model::MeasurementScope::Database)
            && self.accepts_point_source(source, sample.source.as_str())
    }
}

pub trait RuntimeSample: SnapshotSample {
    fn cached_runtime(&self) -> Option<&CachedStatementRuntime>;
}

impl<Row: OwnRow> RuntimeSample for Row {
    fn cached_runtime(&self) -> Option<&CachedStatementRuntime> {
        let MssqlFact::MssqlCachedRuntime(sample) = self.native_fact()? else { return None };
        Some(sample)
    }
}

/// A statement owns its identity, clock and source coverage. A direct native
/// read must reject the same competing envelope claims as an exported read.
pub(super) fn runtime_point<'a>(
    source: &impl CacheSource,
    row: &'a impl RuntimeSample,
) -> Option<&'a CachedStatementRuntime> {
    if !row.is_valid() || !CacheRead::Runtime.accepts_sample(source, row.sample_identity()) {
        return None;
    }
    row.cached_runtime()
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
    /// The texts of these statements by their query hash, where another read had them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[ts(optional, as = "Option<BTreeMap<String, DefinitionPayload>>")]
    pub statements: BTreeMap<String, DefinitionPayload>,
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
            statements: BTreeMap::new(),
        }
    }

    pub fn is_captured(&self) -> bool {
        matches!(self.origin, CachedRuntimeReadOrigin::Captured(_))
    }

    pub fn read_id(&self) -> Result<String> {
        self.origin.read_id()
    }
}

impl<Source: CollectionSource, Row> CachedRuntimeRead<Source, Row> {
    /// Whether nobody knows if the read is about the scanned database. `None` if it's known to be about another
    /// database, server or start of the server.
    ///
    /// A saved entry may be shown although the scan doesn't know its own identity, and the report says so.
    pub fn unknown_database(&self, server: &ServerInfo, scanned: Option<&DatabaseIdentity>) -> Option<bool> {
        let (target, _) = self.description.target_partition();
        match self.is_captured() {
            true => target.is_scanned_database(server, scanned).then_some(false),
            false => target.compare_with_scan(server, scanned).unknown_unless_refused(),
        }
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
            if runtime_point(description, row).is_none() {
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

    /// The report of spills compares this with the capture of the definitions, which doesn't say its database's role.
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
    fn classify(read: CacheRead) -> Option<Self> {
        match read {
            CacheRead::Runtime => Some(Self::Runtime),
            CacheRead::Definitions | CacheRead::RetainedPlans => Some(Self::Definitions),
            CacheRead::StatementGrants | CacheRead::StatementDefinitions => None,
        }
    }

    pub fn snapshot<S: StatementSource>(self, source: &S) -> Option<StatementSnapshot<'_, S::Dataset>> {
        let read = source.statement_snapshot()?;
        (read.plain && Self::classify(read.selection)? == self).then_some(read)
    }
}

/// Runtime and separately acquired definitions use the original tagged dataset and interval.
pub fn cached_statement_read_key<S: StatementSource>(read_id: &str, description: &S) -> Result<String> {
    let read = description.statement_snapshot().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let snapshot = read.snapshot;
    if !valid_digest(read_id)
        || StatementInput::classify(read.selection).is_none()
        || !read.is_valid()
        || !description.partition_is_consistent()
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let (from, until) = read.canonical_interval()?;
    culprit_protocol::capture_id(&(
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

#[cfg(test)]
mod tests;
