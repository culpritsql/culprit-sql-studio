//! SQL Server's retained memory-failure buffer. The buffer neither attributes a query nor proves incident counts.
pub mod reads;
use crate::{
    ID,
    authority::native_datetime,
    dataset::IncidentFamily,
    facts::MssqlFact,
    platform::{ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE},
    recorded_troubles::{RecordedAt, RecordedCase, RecordedKind, RecordedWords, ShownByRow},
};
use culprit_check_kit::{
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{
    EngineId, ObservationBounds, OwnerVisitor, OwnerWalkResult, Result, SharedResourceIdentity, SharedResourceKind,
    derived_diagnosis::DerivedPartKind, ids::valid_evidence_key, measurement::MeasurementScope,
};
use culprit_protocol::{
    CollectionStop,
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{IncidentRecovery, Moment, OldMoment, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize, de::IgnoredAny};
use std::collections::BTreeSet;
use ts_rs::TS;

mod read;
pub use read::{
    NATIVE_OBJECT, PLATFORM_SQL, event_time, event_times_sql, history_between_sql, history_sql, qualify_read_error,
};

mod meaning;
pub use meaning::explain;

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.memory_failures.title"));

pub const NATIVE_ROWS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    ManagedInstance,
    AzureDatabase,
    Boxed,
    Unsupported,
}

impl Availability {
    pub fn from_edition(edition: i64) -> Self {
        match edition {
            ENGINE_EDITION_MANAGED_INSTANCE => Self::ManagedInstance,
            ENGINE_EDITION_AZURE_SQL_DATABASE => Self::AzureDatabase,
            crate::platform::ENGINE_EDITION_STANDARD..=crate::platform::ENGINE_EDITION_EXPRESS => Self::Boxed,
            _ => Self::Unsupported,
        }
    }
}

pub const MAX_MEMORY_FAILURE_OBSERVATIONS: usize = 4096;
pub const MAX_MEMORY_FAILURE_JSON_UTF16: usize = 4000;
const MAX_NATIVE_DESCRIPTION_UTF16: usize = 30;

/// Parsing qualification does not change or discard the original bounded native document.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub enum MemoryFailureJsonQualification {
    Parsed,
    /// Malformed input or a representation outside the bounded parser's supported depth/number range.
    Unparsed,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct MemoryFailureJsonDocument {
    #[engine_owners(ignore = "opaque native JSON is display data in the owning SQL Server record")]
    pub raw: String,
    pub qualification: MemoryFailureJsonQualification,
}

impl MemoryFailureJsonDocument {
    pub fn from_raw(raw: impl Into<String>) -> Result<Self> {
        let raw = raw.into();
        if !bounded_utf16(&raw, MAX_MEMORY_FAILURE_JSON_UTF16) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(Self { qualification: json_qualification(&raw), raw })
    }

    pub fn is_valid(&self) -> bool {
        bounded_utf16(&self.raw, MAX_MEMORY_FAILURE_JSON_UTF16) && self.qualification == json_qualification(&self.raw)
    }

    /// Keep a parsed null distinct from an absent document. The other markers
    /// retain the original parse qualification without carrying native names.
    fn withhold_contents(&mut self) {
        use culprit_model::REDACTED_PLACEHOLDER;
        self.raw = match self.qualification {
            MemoryFailureJsonQualification::Parsed if serde_json::from_str::<()>(&self.raw).is_ok() => {
                serde_json::Value::Null.to_string()
            }
            MemoryFailureJsonQualification::Parsed => {
                serde_json::Value::String(REDACTED_PLACEHOLDER.into()).to_string()
            }
            // The prefix cannot start a JSON value, independent of the marker's spelling.
            MemoryFailureJsonQualification::Unparsed => format!("!{REDACTED_PLACEHOLDER}"),
        };
    }
}

fn bounded_utf16(value: &str, limit: usize) -> bool {
    // Reject grossly oversized input before walking it. A UTF-16 unit needs at most three UTF-8 bytes.
    value.len() <= limit * 3 && value.encode_utf16().take(limit + 1).count() <= limit
}

fn json_qualification(raw: &str) -> MemoryFailureJsonQualification {
    let mut parser = serde_json::Deserializer::from_str(raw);
    if IgnoredAny::deserialize(&mut parser).is_ok() && parser.end().is_ok() {
        MemoryFailureJsonQualification::Parsed
    } else {
        MemoryFailureJsonQualification::Unparsed
    }
}

/// One row present in `sys.dm_os_out_of_memory_events` at capture time. Native causes are reported classifications;
/// the internal diagnostic factor is separate and establishes no corrective action or allocation owner.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = ID, validate = Self::validate_admission)]
pub struct MssqlOutOfMemoryObservation {
    /// Zero-based position in this frozen source read. It is not a native occurrence ID across captures.
    pub position: u32,
    /// Native SQL `datetime`; its offset is not established. Never compare it with UTC by appending an offset.
    pub event_time_without_offset: String,
    pub oom_cause: u8,
    pub oom_cause_desc: String,
    pub oom_factor: u8,
    pub oom_factor_desc: String,
    /// Native signed integer MB values. Their byte basis and negative diagnostic sentinels are not reinterpreted.
    pub available_physical_memory_mb: i32,
    pub process_memory_usage_mb: i32,
    pub non_sos_memory_usage_mb: i32,
    pub committed_memory_target_mb: i32,
    pub committed_memory_mb: i32,
    pub allocation_potential_memory_mb: i32,
    pub initial_job_object_memory_limit_mb: Option<i32>,
    pub current_job_object_memory_limit_mb: Option<i32>,
    pub possible_non_sos_leaked_memory_mb: Option<i32>,
    /// SQL NULL, a JSON `null` document and an unparsed document remain distinct.
    pub oom_resource_pools: Option<MemoryFailureJsonDocument>,
    pub top_memory_clerks: Option<MemoryFailureJsonDocument>,
    pub top_resource_pools: Option<MemoryFailureJsonDocument>,
    pub possible_leaked_memory_clerks: Option<MemoryFailureJsonDocument>,
}

/// The server ran out of memory.
pub struct OutOfMemory;

impl RecordedCase for OutOfMemory {
    type Seen = MssqlOutOfMemoryObservation;
    const KIND: RecordedKind<Self> = RecordedKind {
        of: TroubleOf::Server,
        opened_by: &[Opener::Read(
            "mssql.memory-failures",
            First::All("The newest ones that fit are read, and a list that is cut says since when it is complete."),
        )],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Once("the server ran out of memory"),
        responsible: crate::who::OUT_OF_MEMORY,
        names: &[Names::Part {
            kind: DerivedPartKind::ServiceLimit,
            shown_by: PartEvidence::EngineReported,
            name: MssqlOutOfMemoryObservation::limit,
        }],
        // The server keeps a record of the event alone, and the report lists what it keeps.
        over: IncidentRecovery::Moment(OldMoment::ShownElsewhere(RecordedAt::InItsRow(|event| {
            Moment::on_the_servers_clock(Some(&event.event_time_without_offset))
        }))),
        shown_by: |_| Some(Extent::default()),
        words: RecordedWords::ItsReport { title: |_| culprit_model::message!("view.memory_failures.incident") },
    };
    const FAMILY: Option<IncidentFamily> = Some(IncidentFamily::MemoryFailures);

    fn is_valid(&self) -> bool {
        true
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(Vec::new())
    }
}

impl ShownByRow for OutOfMemory {
    fn row<Request, Source, Row>(fact: &MssqlFact<Request, Source, Row>) -> Option<&MssqlOutOfMemoryObservation> {
        if let MssqlFact::MssqlOutOfMemory(event) = fact { Some(event) } else { None }
    }

    fn kept(_: &MssqlOutOfMemoryObservation) -> Option<Self> {
        Some(Self)
    }

    fn is_over(_: &MssqlOutOfMemoryObservation) -> bool {
        false
    }
}

impl MssqlOutOfMemoryObservation {
    /// All the memory that the server may have, if it gives that as the cause. The other causes are a leak, others on the
    /// same machine, or one pool, and the row has no number for a pool.
    /// https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-views/sys-dm-os-out-of-memory-events
    fn limit(&self) -> Option<PartName> {
        const MEMORY_LOW: u8 = 2;
        let [target, used] = [self.committed_memory_target_mb, self.committed_memory_mb];
        (self.oom_cause == MEMORY_LOW && target > 0 && used > 0).then(|| {
            PartName::new("committed_memory_target_mb").at(format!("{target} MB")).reached(format!("{used} MB"))
        })
    }

    pub(crate) fn redact_for_sharing(&mut self) {
        self.oom_cause_desc = culprit_model::REDACTED_PLACEHOLDER.into();
        self.oom_factor_desc = culprit_model::REDACTED_PLACEHOLDER.into();
        for document in [
            &mut self.oom_resource_pools,
            &mut self.top_memory_clerks,
            &mut self.top_resource_pools,
            &mut self.possible_leaked_memory_clerks,
        ]
        .into_iter()
        .flatten()
        {
            document.withhold_contents();
        }
    }

    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    /// The outer operational-record identity supplies the capture and subject. Identical native rows at different
    /// positions remain distinct; a position or content hash never identifies an occurrence across captures.
    pub fn key(&self) -> Result<String> {
        if self.position as usize >= MAX_MEMORY_FAILURE_OBSERVATIONS {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let bytes = serde_json::to_vec(&("mssql-memory-failure-position-v1", self.position))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok(culprit_model::plan::digest(&bytes))
    }

    pub fn is_valid(&self) -> bool {
        (self.position as usize) < MAX_MEMORY_FAILURE_OBSERVATIONS
            && native_datetime(&self.event_time_without_offset, "1753", 3)
            && [&self.oom_cause_desc, &self.oom_factor_desc]
                .into_iter()
                .all(|value| bounded_utf16(value, MAX_NATIVE_DESCRIPTION_UTF16))
            && [
                &self.oom_resource_pools,
                &self.top_memory_clerks,
                &self.top_resource_pools,
                &self.possible_leaked_memory_clerks,
            ]
            .into_iter()
            .flatten()
            .all(MemoryFailureJsonDocument::is_valid)
    }
}

/// Rows retained in a native memory-failure buffer when it was read. A complete buffer read is not complete
/// historical coverage; even an empty observation cannot establish absence of failures.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = ID, validate = Self::validate_admission)]
pub struct MemoryFailureSnapshot {
    pub source: String,
    pub observed_from: String,
    pub observed_until: String,
    /// Hosting scope, never the database selected to reach the source.
    pub scope: MeasurementScope,
    /// None is unowned hosting context. It does not fall back to a database or elastic-pool identity.
    pub resource: Option<SharedResourceIdentity>,
    pub observations: Vec<MssqlOutOfMemoryObservation>,
}

impl MemoryFailureSnapshot {
    fn hosting_scope(resource: &SharedResourceIdentity) -> Option<MeasurementScope> {
        if resource.engine != ID {
            return None;
        }
        match resource.kind {
            SharedResourceKind::Instance => Some(MeasurementScope::Server),
            SharedResourceKind::Pool => Some(MeasurementScope::Pool),
            _ => None,
        }
    }

    /// A native buffer belongs to a hosting resource, never the database used to reach it.
    pub fn retained_resource(target: &culprit_protocol::CollectionTarget) -> Option<&SharedResourceIdentity> {
        let culprit_protocol::CollectionTarget::Shared(resource) = target else { return None };
        Self::hosting_scope(resource).map(|_| resource)
    }

    /// The native position is independent of batch order and the offset-free event clock.
    pub fn from_observations(
        source: String,
        observed_from: String,
        observed_until: String,
        resource: SharedResourceIdentity,
        mut observations: Vec<MssqlOutOfMemoryObservation>,
    ) -> Result<Self> {
        observations.sort_by_key(|row| row.position);
        let scope = Self::hosting_scope(&resource).ok_or_else(|| CollectionStop::InvalidPage.error())?;
        let snapshot = Self { source, observed_from, observed_until, scope, resource: Some(resource), observations };
        snapshot.valid_capture_shape().then_some(snapshot).ok_or_else(|| CollectionStop::InvalidPage.error())
    }

    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.valid_capture_shape())
    }

    pub fn is_valid(&self) -> bool {
        self.valid_capture_shape()
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && self.observations.iter().all(MssqlOutOfMemoryObservation::is_valid)
    }

    fn valid_capture_shape(&self) -> bool {
        let mut positions = BTreeSet::new();
        valid_evidence_key(&self.source)
            // Retain readable raw clocks so the view can report a reversed interval against its own source.
            && culprit_model::UtcInstant::parse(&self.observed_from).is_ok()
            && culprit_model::UtcInstant::parse(&self.observed_until).is_ok()
            && match &self.resource {
                Some(resource) => resource.is_valid() && Self::hosting_scope(resource) == Some(self.scope),
                None => self.scope == MeasurementScope::Server,
            }
            && self.observations.len() <= MAX_MEMORY_FAILURE_OBSERVATIONS
            && self.observations.iter().all(|row| positions.insert(row.position))
    }
}

#[cfg(test)]
mod tests;
