//! Durable capture envelopes. Native admission and record reconstruction belong to the capture domain.
use crate::{CollectionStop, ShownStatements, TelemetrySemantics, TelemetryStream, valid_key};
use culprit_model::{
    ActivityKey, CaptureIdentity, Error, ErrorCode, NativeIdentity, OriginalDigest, Result, TelemetryInterval,
    parse_utc_instant, valid_digest,
};
use serde::{Deserialize, Serialize};
use std::io::{self, ErrorKind, Write};
use ts_rs::TS;

pub(crate) mod canonical;
pub use canonical::{DiagnosticOriginalRow, DiagnosticOriginals};
mod look;
pub use look::Look;
pub(super) mod original_receipts;
mod response;
mod saved_manifest;
mod withheld;
pub use response::{RequiredRows, ResponseRows};
pub use saved_manifest::SavedInvestigation;

pub const EXPORT_FORMAT_VERSION: u32 = 101;
pub const REPRESENTATION_VERSION: u32 = 8;

/// Writes a value as it stands in the file that describes a capture. The limit of that file counts every byte, so it is one
/// line without indentation. Whoever counts the room of a part takes the same function.
pub fn write_in_manifest(file: impl Write, value: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer(file, value).map_err(|_| ErrorKind::InvalidData.into())
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", content = "reason", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum CollectionStatus {
    Complete,
    Incomplete(CollectionStop),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct CollectedFile {
    pub batch_id: String,
    pub stream: TelemetryStream,
    pub semantics: TelemetrySemantics,
    pub file: String,
    pub status: CollectionStatus,
    pub error_code: Option<ErrorCode>,
    pub rows: u32,
    pub bytes: u32,
    pub pages: u32,
    pub sha256: Option<OriginalDigest>,
}

#[derive(TS, Clone, Debug)]
pub struct CollectionManifest<Request, Investigation, Description, ReadMetrics> {
    pub format_version: u32,
    pub capture: CaptureIdentity,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub request: Request,
    /// Admitted owner provenance, written before credentials or native source description are requested.
    #[ts(optional)]
    pub investigation: Option<Investigation>,
    pub description: Option<Description>,
    /// Complete means the declared native streams finished. Reads are reconcilable observations, not an atomic
    /// snapshot; unavailable definition payloads and unverified continuity still limit analytical use.
    pub status: CollectionStatus,
    pub source_queries: u32,
    pub read_metrics: Option<ReadMetrics>,
    /// Where a read that ended early was. None in a complete capture.
    #[ts(optional)]
    pub stopped_read: Option<culprit_model::error::StoppedRead>,
    pub directory_synced: bool,
    pub files: Vec<CollectedFile>,
    pub references: ReferenceCoverage,
}

/// The concrete capture domain verifies investigation ownership and source qualification.
pub trait ManifestInvestigation<Request, Description> {
    type Intent;

    fn intent(&self, request: &Request) -> Result<&Self::Intent>;
    fn validate_source(source: &Description, request: &Request) -> Result<()>;
}

impl<Request, Investigation, Description, ReadMetrics>
    CollectionManifest<Request, Investigation, Description, ReadMetrics>
where
    Investigation: ManifestInvestigation<Request, Description>,
{
    pub fn investigation_intent(&self) -> Result<Option<&Investigation::Intent>> {
        self.investigation
            .as_ref()
            .map(|lineage| {
                let intent = lineage.intent(&self.request)?;
                if let Some(source) = &self.description {
                    Investigation::validate_source(source, &self.request)?;
                }
                Ok(intent)
            })
            .transpose()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ReferenceCoverage {
    pub queries: DefinitionCoverage,
    pub plans: DefinitionCoverage,
    pub unavailable_payloads: u32,
    /// The source was rechecked, its roster is exact, and every supplied definition ID closes exactly.
    /// Explicitly unresolved native references do not prevent physical retention or transport.
    pub integrity_complete: bool,
    /// All required native query and plan references are resolved. This is independent of file membership.
    pub complete: bool,
    pub activity: Option<ActivityReferenceCoverage>,
}
impl ReferenceCoverage {
    pub fn is_valid(&self) -> bool {
        self.queries.is_valid()
            && self.plans.is_valid()
            && self.complete == (self.integrity_complete && self.queries.complete() && self.plans.complete())
            && (!self.integrity_complete || self.activity.as_ref().is_none_or(|activity| activity.complete))
    }
}

/// Counts definition references; an unresolved query with no native identity is counted per native measurement.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct DefinitionCoverage {
    pub required: u32,
    pub resolved: u32,
    pub unresolved: u32,
}
impl DefinitionCoverage {
    pub fn is_valid(&self) -> bool {
        self.resolved.checked_add(self.unresolved) == Some(self.required)
    }
    pub fn complete(&self) -> bool {
        self.required == self.resolved && self.unresolved == 0
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ActivityReferenceCoverage {
    pub observations: u32,
    pub complete: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum TelemetryRange {
    NativeInterval {
        interval: TelemetryInterval,
    },
    /// Half-open bounds on native sample/event timestamps, not an invented native interval ID.
    TimeWindow {
        from: String,
        until: String,
    },
    /// Latest confirmed current observation. Capture revisions, not clocks, choose its head.
    Current,
    /// Exact controller/focus work identity. It does not imply a native time interval or source continuity.
    Focused {
        key: String,
    },
}
impl TelemetryRange {
    pub fn canonical(&self) -> Result<Self> {
        Ok(match self {
            Self::NativeInterval { interval } => Self::NativeInterval {
                interval: TelemetryInterval {
                    native_id: interval.native_id.clone(),
                    from: canonical_time(&interval.from)?,
                    until: canonical_time(&interval.until)?,
                },
            },
            Self::TimeWindow { from, until } => {
                Self::TimeWindow { from: canonical_time(from)?, until: canonical_time(until)? }
            }
            Self::Current => Self::Current,
            Self::Focused { key } => {
                if !valid_digest(key) {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
                Self::Focused { key: key.clone() }
            }
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct CapturedRange {
    pub scope_id: String,
    pub range: TelemetryRange,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ExportedRecord<Row> {
    pub format_version: u32,
    pub representation_version: u32,
    pub capture: CaptureIdentity,
    pub batch_id: String,
    /// Absent when the source could not resolve the native definition. Such rows cannot enter trusted totals.
    pub record_id: Option<OriginalDigest>,
    pub record: Row,
}

impl<Row: serde::de::DeserializeOwned> ExportedRecord<Row> {
    /// Reject a different record version before invoking the native row decoder.
    pub fn decode_current(bytes: &[u8]) -> Result<Self> {
        use culprit_model::{error_detail::DeliveryProblem, locate_error};

        #[derive(Deserialize)]
        struct Header {
            format_version: u32,
            representation_version: u32,
        }
        let header: Header = serde_json::from_slice(bytes)
            .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.export.header_json"))?;
        if header.format_version != EXPORT_FORMAT_VERSION || header.representation_version != REPRESENTATION_VERSION {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error(), "evidence.export.versions"));
        }
        serde_json::from_slice(bytes)
            .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.export.row_json"))
    }
}

impl<Row: Serialize> ExportedRecord<Row> {
    /// Digest of the canonical exported record, excluding its NDJSON line terminator.
    pub fn payload_sha256(&self) -> Result<String> {
        capture_digest(self)
    }
}

/// The native row owner authenticates and normalizes rows before they enter the durable envelope.
pub trait CaptureExport: Sized {
    type Source;

    /// Verify the original producer and reconstruct the native row without issuing a new admission handle.
    fn export(source: &Self::Source, capture: &CaptureIdentity, record: Self) -> Result<ExportedRecord<Self>>;
    fn export_in(
        source: &Self::Source,
        capture: &CaptureIdentity,
        record: Self,
        owner: culprit_model::Engine,
    ) -> Result<ExportedRecord<Self>>;
}

/// The capture owner governs the header independently of whether a row was ever
/// exported or reopened. A scoped row applies the same rule to the entire payload.
pub fn require_capture_owner(
    value: &impl culprit_model::EngineOwners<culprit_model::EngineId>,
    expected: &culprit_model::EngineId,
) -> Result<()> {
    culprit_model::OwnerVisitor::walk(value, &mut |owner| owner == expected).map_err(|_| {
        culprit_model::locate_error!(CollectionStop::InvalidPage.error(), "telemetry.export.owner_matches_capture")
    })
}

/// Native validation of a payload after the durable envelope and receipt have been matched.
pub trait RetainedRecord:
    CaptureExport<Source: culprit_model::EngineOwners<culprit_model::EngineId>>
    + culprit_model::EngineOwners<culprit_model::EngineId>
    + Clone
    + PartialEq
    + Serialize
{
    fn receipt_scope_id(source: &Self::Source) -> Result<String>;
    fn declared_population(source: &Self::Source) -> Option<crate::captured_snapshot::CapturedStreamRows>;
    fn source_owner(source: &Self::Source) -> culprit_model::EngineId;
    fn stream(&self) -> TelemetryStream;
    fn native_identity(&self) -> NativeRecordIdentity;
    fn is_valid(&self) -> bool;
    fn measurement_references_resolved(&self) -> Option<bool>;
    fn validate_retained(&self, source: &Self::Source) -> Result<()>;
}

impl<Row: CaptureExport> ExportedRecord<Row> {
    pub fn new(source: &Row::Source, capture: &CaptureIdentity, record: Row) -> Result<Self> {
        Row::export(source, capture, record)
    }
    pub fn new_in(
        source: &Row::Source,
        capture: &CaptureIdentity,
        record: Row,
        owner: culprit_model::Engine,
    ) -> Result<Self> {
        Row::export_in(source, capture, record, owner)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum NativeRecordIdentity {
    Runtime(NativeIdentity),
    Waits {
        key: NativeIdentity,
        category: String,
    },
    QueryDefinition(String),
    PlanDefinition(String),
    ResourceSample {
        at: String,
        replica_id: Option<String>,
    },
    Activity(ActivityKey),
    DiagnosticCheckpoint(String),
    Deadlock {
        position: String,
        ordinal: u32,
    },
    Operational {
        source: String,
        key: String,
    },
    WaitCounter {
        source: String,
        wait_type: String,
    },
    Replication {
        source: String,
        key: String,
    },
    Setting {
        source: String,
        namespace: String,
        name: String,
    },
    Tuning {
        source: String,
        key: String,
    },
    ObjectDefinition {
        source: String,
        key: String,
    },
    /// Collector control identity is the original allocated attempt, never a native execution or health sample.
    CollectorConnection {
        attempt: String,
    },
    /// Derived identities never claim to be native DMV row identities.
    DerivedIncident {
        analysis_id: String,
        key: String,
    },
    DerivedFinding {
        analysis_id: String,
        key: String,
    },
    DerivedChange {
        analysis_id: String,
        key: String,
    },
}

impl NativeRecordIdentity {
    pub fn is_operational_from(&self, expected: &str) -> bool {
        matches!(self, Self::Operational { source, .. } if source == expected)
    }

    /// Whether such a row can have the text of a statement that its server only counts. The server lists these texts by
    /// themselves, and the ones that a session has shown come with the counters.
    pub fn defines_counted_statements(&self) -> bool {
        match self {
            Self::ObjectDefinition { .. } => true,
            Self::Operational { key, .. } => key == ShownStatements::KEY,
            _ => false,
        }
    }

    pub fn stream(&self) -> TelemetryStream {
        match self {
            Self::Runtime(_) => TelemetryStream::QueryRuntime,
            Self::Waits { .. } => TelemetryStream::QueryWaits,
            Self::QueryDefinition(_) => TelemetryStream::QueryDefinitions,
            Self::PlanDefinition(_) => TelemetryStream::PlanDefinitions,
            Self::ResourceSample { .. } => TelemetryStream::ResourceSamples,
            Self::Activity(_) => TelemetryStream::ActivityObservations,
            Self::DiagnosticCheckpoint(_) => TelemetryStream::DiagnosticCheckpoints,
            Self::Deadlock { .. } => TelemetryStream::DeadlockEvents,
            Self::Operational { .. } => TelemetryStream::OperationalSamples,
            Self::WaitCounter { .. } => TelemetryStream::WaitCounterSamples,
            Self::Replication { .. } => TelemetryStream::ReplicationSamples,
            Self::Setting { .. } => TelemetryStream::SettingObservations,
            Self::Tuning { .. } => TelemetryStream::TuningObservations,
            Self::ObjectDefinition { .. } => TelemetryStream::ObjectDefinitions,
            Self::DerivedIncident { .. } => TelemetryStream::DerivedIncidents,
            Self::DerivedFinding { .. } => TelemetryStream::DerivedFindings,
            Self::DerivedChange { .. } => TelemetryStream::DerivedChanges,
            Self::CollectorConnection { .. } => TelemetryStream::CollectorConnections,
        }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::DerivedIncident { analysis_id, key }
            | Self::DerivedFinding { analysis_id, key }
            | Self::DerivedChange { analysis_id, key } => valid_digest(analysis_id) && valid_key(key),
            Self::CollectorConnection { attempt } => valid_key(attempt),
            Self::Runtime(key) => key.is_valid(),
            Self::Waits { key, category } => key.is_valid() && valid_key(category),
            Self::Activity(key) => key.is_valid(),
            Self::QueryDefinition(key) | Self::PlanDefinition(key) | Self::DiagnosticCheckpoint(key) => {
                valid_digest(key)
            }
            Self::ResourceSample { at, replica_id } => {
                valid_utc_instant(at) && replica_id.as_deref().is_none_or(valid_key)
            }
            Self::Deadlock { position, .. } => valid_key(position),
            Self::Operational { source, key }
            | Self::Replication { source, key }
            | Self::Tuning { source, key }
            | Self::ObjectDefinition { source, key } => valid_key(source) && valid_key(key),
            Self::WaitCounter { source, wait_type } => valid_key(source) && valid_key(wait_type),
            Self::Setting { source, namespace, name } => valid_key(source) && valid_key(namespace) && valid_key(name),
        }
    }
}

pub fn batch_id(observation_id: &str, stream: TelemetryStream) -> Result<String> {
    capture_digest(&("capture-batch-v1", observation_id, stream))
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct DiagnosticCaptureRef {
    pub capture: CaptureIdentity,
    /// Original local CollectionManifest digest, attested by the recovery manifest when archived.
    pub manifest_sha256: OriginalDigest,
    pub source_scope_id: String,
}

impl DiagnosticCaptureRef {
    pub fn is_valid(&self) -> bool {
        self.manifest_sha256.is_valid() && self.has_its_names()
    }
    /// What names the capture, without its digest.
    fn has_its_names(&self) -> bool {
        self.capture.is_valid() && valid_digest(&self.source_scope_id)
    }
    /// A name for the capture. It says nothing about what the capture holds: [`Self::proof`] does.
    pub fn key(&self) -> Result<String> {
        if !self.can_be_opened() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        capture_id(self)
    }
    /// Covers the digest of the capture too, so an exchanged one has another proof.
    pub fn proof(&self) -> Result<OriginalDigest> {
        if !self.can_be_opened() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        capture_digest(self).map(Into::into)
    }
}

/// Where the row of a reference can be found again.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq, Hash, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model)]
pub enum EvidenceOrigin {
    /// In a capture that the collector keeps in its queue and in the archive.
    #[default]
    Capture,
    /// In a saved scan. The observation has the scan's ID, and the row its number there.
    Scan,
    /// Only in what is on the screen, until somebody saves it.
    LiveView,
}

impl EvidenceOrigin {
    fn is_capture(&self) -> bool {
        *self == Self::Capture
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct DiagnosticEvidenceRef {
    /// Without it, the row is in a capture.
    #[serde(default, skip_serializing_if = "EvidenceOrigin::is_capture")]
    #[ts(as = "Option<EvidenceOrigin>", optional)]
    pub origin: EvidenceOrigin,
    pub capture: CaptureIdentity,
    /// Empty for a scan and for a live view, like the digest of the row. Their rows still have the values of a statement,
    /// and with a digest somebody could try values until one fits.
    #[serde(default, skip_serializing_if = "OriginalDigest::is_empty")]
    #[ts(as = "Option<String>", optional)]
    pub manifest_sha256: OriginalDigest,
    pub source_scope_id: String,
    pub stream: TelemetryStream,
    pub native_key: NativeRecordIdentity,
    pub batch_id: String,
    /// It tells the versions of a definition apart, and a version covers the text before its values were masked. A reader
    /// finds the row by its batch and its place there.
    pub record_id: OriginalDigest,
    #[serde(default, skip_serializing_if = "OriginalDigest::is_empty")]
    #[ts(as = "Option<String>", optional)]
    pub payload_sha256: OriginalDigest,
    pub representation_version: u32,
    pub row_ordinal: u32,
}
impl DiagnosticEvidenceRef {
    /// Compare the full identity without allocating a fresh copy for each candidate capture.
    pub fn belongs_to(&self, capture: &DiagnosticCaptureRef) -> bool {
        self.origin.is_capture()
            && self.capture == capture.capture
            && self.manifest_sha256 == capture.manifest_sha256
            && self.source_scope_id == capture.source_scope_id
    }

    /// Whether it's the reference of the row with this name.
    pub fn is_of(&self, row: &NativeRecordIdentity) -> bool {
        self.native_key == *row
    }

    /// Both rows come out of the same read, whether a capture has it, a saved scan or only a view.
    pub fn is_of_the_read_of(&self, other: &Self) -> bool {
        self.origin == other.origin
            && self.capture == other.capture
            && self.manifest_sha256 == other.manifest_sha256
            && self.source_scope_id == other.source_scope_id
    }

    /// Check the declared stream and native identity agree on the kind of original observation.
    pub fn is_for_stream(&self, stream: TelemetryStream) -> bool {
        self.stream == stream && self.native_key.stream() == stream
    }

    pub fn capture_ref(&self) -> DiagnosticCaptureRef {
        DiagnosticCaptureRef {
            capture: self.capture.clone(),
            manifest_sha256: self.manifest_sha256.clone(),
            source_scope_id: self.source_scope_id.clone(),
        }
    }
    pub fn is_valid(&self) -> bool {
        let digests = [&self.manifest_sha256, &self.payload_sha256];
        let has_its_digests = match self.origin {
            EvidenceOrigin::Capture => digests.into_iter().all(OriginalDigest::is_valid),
            EvidenceOrigin::Scan | EvidenceOrigin::LiveView => digests.into_iter().all(OriginalDigest::is_empty),
        };
        has_its_digests && self.record_id.is_valid() && self.has_its_names()
    }
    /// What names the row, without its digests.
    fn has_its_names(&self) -> bool {
        let is_from_its_origin = match self.origin {
            EvidenceOrigin::Capture => self.capture.is_valid(),
            // Only the collector numbers what it keeps, and masks a row before it makes a digest of it.
            EvidenceOrigin::Scan | EvidenceOrigin::LiveView => {
                valid_key(&self.capture.observation_id) && self.capture.revision.is_none()
            }
        };
        is_from_its_origin
            && valid_digest(&self.source_scope_id)
            && valid_digest(&self.batch_id)
            && batch_id(&self.capture.observation_id, self.stream).is_ok_and(|expected| expected == self.batch_id)
            && self.representation_version == REPRESENTATION_VERSION
            && self.native_key.stream() == self.stream
            && self.native_key.is_valid()
    }
    /// A name for the row. It says nothing about what the row holds: [`Self::proof`] does.
    pub fn key(&self) -> Result<String> {
        if !self.can_be_opened() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        capture_id(self)
    }
    /// Covers every digest in the reference, so an exchanged row has another proof.
    pub fn proof(&self) -> Result<OriginalDigest> {
        if !self.can_be_opened() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        capture_digest(self).map(Into::into)
    }
    /// How a person tells the row from the others: its batch and its number there. It covers nothing that the row holds.
    pub fn place(&self) -> String {
        format!("{}:{}", self.batch_id, self.row_ordinal)
    }
}

/// One compact JSON fingerprint for capture identities and authenticated payloads.
pub fn capture_digest(value: &(impl Serialize + ?Sized)) -> Result<String> {
    culprit_model::Digest::json(value)
        .map(culprit_model::Digest::into_string)
        .map_err(|_| culprit_model::locate_error!(invalid()))
}

/// Names what somebody is shown, by what every reader sees of it ([`culprit_model::Digest::id`]).
pub fn capture_id(value: &(impl Serialize + ?Sized)) -> Result<String> {
    culprit_model::Digest::id(value)
        .map(culprit_model::Digest::into_string)
        .map_err(|_| culprit_model::locate_error!(invalid()))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

pub use culprit_model::time::canonical_time;

fn valid_utc_instant(value: &str) -> bool {
    parse_utc_instant(value).is_ok()
}

/// Maximum number of entries in one diagnostic checkpoint or recovery head index.
pub const MAX_DIAGNOSTIC_EPISODES: usize = 4_096;

/// Native qualification of original history, before an immutable pointer is recorded.
pub trait OriginalHistoryRow: RetainedRecord {
    fn original_group_key(&self) -> Result<Option<String>>;
}
