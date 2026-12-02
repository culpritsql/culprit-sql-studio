//! Portable SHA-256 digests, canonical UTC bounds, and light plan/event primitives shared by portable and full builds.
use crate::{DatabaseIdentity, Engine, Error, ErrorCode, Result, t};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ts_rs::TS;

pub const MAX_NATIVE_FAILURE_OBSERVATIONS: usize = 4096;
pub const TIMESCALE_FRESHNESS_OPTION: &str = "culprit_aggregate_freshness";

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum OutboxProblem {
    Locked,
    Capacity,
    RecoveryRequired,
    SourceUnconfirmed,
    Integrity,
    UnsupportedFormat,
    MissingCapture,
    Storage,
    InvalidLimits,
}

pub fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Canonical lowercase SHA-256 identifiers used by native export and delivery contracts.
pub fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(feature = "telemetry")]
pub(crate) fn exact_counter(value: &str) -> bool {
    valid_counter(value) && value.parse::<u64>().is_ok_and(|number| number.to_string() == value)
}

#[cfg(feature = "telemetry")]
pub(crate) fn positive_id(value: &str) -> bool {
    exact_counter(value) && value != "0"
}

pub(crate) fn valid_counter(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 20
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok()
}

pub(crate) fn valid_key(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

pub(crate) fn valid_reset(reset: &crate::ResetMarker) -> bool {
    match reset {
        crate::ResetMarker::Unknown => true,
        crate::ResetMarker::At(at) => at.len() <= 64 && DateTime::parse_from_rfc3339(at).is_ok(),
        crate::ResetMarker::Generation(id) => valid_key(id),
    }
}

pub(crate) fn valid_local_time(at: &str) -> bool {
    at.len() <= 64 && chrono::NaiveDateTime::parse_from_str(at, "%Y-%m-%dT%H:%M:%S%.f").is_ok()
}

pub(crate) fn position_key(native: &str, position: u32) -> Result<String> {
    if position as usize >= MAX_NATIVE_FAILURE_OBSERVATIONS {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    serde_json::to_vec(&(native, position))
        .map(|bytes| digest(&bytes))
        .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))
}

pub(crate) fn unsigned_decimal(value: &str) -> bool {
    value.len() <= 20 && value.parse::<u64>().is_ok_and(|number| number.to_string() == value)
}

pub(crate) fn scoped_id(
    domain: &str,
    database: &DatabaseIdentity,
    source: &str,
    identity: &impl Serialize,
) -> Result<String> {
    #[derive(Serialize)]
    #[serde(untagged)]
    enum DatabaseScope<'a> {
        Native { engine: crate::Engine, incarnation: &'a str },
        Endpoint(&'a DatabaseIdentity),
    }
    let database = match database
        .incarnation
        .as_deref()
        .filter(|value| !value.is_empty() && !matches!(database.location, crate::DatabaseLocation::File { .. }))
    {
        Some(incarnation) => DatabaseScope::Native { engine: database.engine, incarnation },
        None => DatabaseScope::Endpoint(database),
    };
    let bytes = serde_json::to_vec(&(domain, database, source, identity))
        .map_err(|_| crate::Error::internal(crate::t!("collection.invalid_source")))?;
    Ok(digest(&bytes))
}

impl DatabaseIdentity {
    /// Stable resource identity for telemetry destinations; endpoints remain evidence when native identity is absent.
    pub fn telemetry_id(&self) -> Result<String> {
        scoped_id("database-resource-v1", self, "", &())
    }
}

pub fn canonical_time(value: &str) -> Result<String> {
    parse_utc_instant(value).map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}

/// Local acquisition bounds qualify observation clocks, never native event times or an atomic source snapshot.
pub struct ObservationBounds {
    from: DateTime<Utc>,
    until: DateTime<Utc>,
}

impl ObservationBounds {
    pub fn new(from: &str, until: &str) -> Option<Self> {
        let from = parse_utc_instant(from).ok()?;
        let until = parse_utc_instant(until).ok()?;
        (from <= until).then_some(Self { from, until })
    }

    pub fn contains(&self, instant: &str) -> bool {
        parse_utc_instant(instant).is_ok_and(|instant| self.from <= instant && instant <= self.until)
    }

    pub fn has_positive_duration(&self) -> bool {
        self.from < self.until
    }

    /// Compare the already validated interval without rounding native instants to a floating-point epoch.
    pub fn duration_at_most(&self, maximum: std::time::Duration) -> bool {
        self.duration().is_some_and(|elapsed| elapsed <= maximum)
    }

    pub(crate) fn duration(&self) -> Option<std::time::Duration> {
        self.until.signed_duration_since(self.from).to_std().ok()
    }
}

pub(crate) fn valid_utc_instant(value: &str) -> bool {
    parse_utc_instant(value).is_ok()
}

pub(crate) fn parse_utc_instant(value: &str) -> Result<DateTime<Utc>> {
    const MAX_INSTANT_BYTES: usize = 64;
    const NANOSECOND_DIGITS: usize = 9;
    if value.len() > MAX_INSTANT_BYTES
        || value.split_once('.').is_some_and(|(_, fraction)| {
            fraction.bytes().take_while(u8::is_ascii_digit).skip(NANOSECOND_DIGITS).any(|digit| digit != b'0')
        })
    {
        return Err(crate::Error::invalid(crate::t!("collection.invalid_source")));
    }
    DateTime::parse_from_rfc3339(value)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| crate::Error::invalid(crate::t!("collection.invalid_source")))
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum CollectionStop {
    Pending,
    Cancelled,
    CancellationUnconfirmed,
    TimedOut,
    PageLimit,
    QueryLimit,
    ByteLimit,
    RowLimit,
    Pressure,
    PressureUnavailable,
    SourceChanged,
    SourceUnavailable,
    /// The requested retained window has not closed at the native source yet; retry its exact bounds.
    SourceNotReady,
    StorageFailed,
    InvalidPage,
    MissingDefinitions,
    RetentionGap,
}

impl CollectionStop {
    pub fn error(self) -> Error {
        let error = match self {
            Self::TimedOut => crate::limits::timeout_error(),
            Self::CancellationUnconfirmed => {
                Error::new(ErrorCode::QueryFailed, t!("collection.cancellation_unconfirmed"))
            }
            Self::SourceNotReady => Error::new(ErrorCode::QueryFailed, t!("collection.source_not_ready")),
            _ => Error::new(ErrorCode::QueryFailed, t!("collection.source_stopped")),
        };
        error.with_detail(crate::ErrorDetail::CollectionStopped(self))
    }

    pub fn from_error(error: &Error) -> Self {
        if let Some(crate::ErrorDetail::CollectionStopped(reason)) = error.detail {
            return reason;
        }
        match error.code {
            ErrorCode::Timeout => Self::TimedOut,
            _ => Self::SourceUnavailable,
        }
    }
}

/// Frozen saved metadata only. This target establishes no database, replica, session or native member identity.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct ConfiguredConnectionIdentity {
    pub id: String,
    pub route_revision: String,
    pub name: String,
    pub engine: Engine,
}
impl ConfiguredConnectionIdentity {
    pub fn new(namespace: &str, route_revision: &str, name: &str, engine: Engine) -> Result<Self> {
        let id = digest(
            &serde_json::to_vec(&("configured-collector-connection-v1", namespace, name, engine))
                .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))?,
        );
        let target = Self { id, route_revision: route_revision.into(), name: name.into(), engine };
        if namespace.is_empty() || namespace.len() > 128 || !target.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(target)
    }
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.id)
            && valid_digest(&self.route_revision)
            && !self.name.trim().is_empty()
            && self.name.len() <= 256
            && !self.name.chars().any(char::is_control)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct MssqlCatalogIndexColumn {
    pub index_column_id: u32,
    pub column_id: u32,
    pub name: String,
    pub key_ordinal: u32,
    pub descending: bool,
    pub included: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct MssqlObjectIdentity {
    pub database_id: u32,
    pub object_id: u32,
    /// Native SQL Server datetime has no offset. No UTC instant is inferred from it.
    pub created_without_offset: String,
}
impl MssqlObjectIdentity {
    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(self)
            .map(|bytes| digest(&bytes))
            .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub(crate) fn is_valid(&self) -> bool {
        self.database_id > 0 && self.object_id > 0 && valid_local_time(&self.created_without_offset)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct ReportedMssqlAgentStep {
    pub job_id: String,
    pub step_id: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct ActivityClient {
    pub application: Option<String>,
    pub user: Option<String>,
    pub host: Option<String>,
}
impl ActivityClient {
    pub fn is_valid(&self) -> bool {
        [&self.application, &self.user, &self.host]
            .into_iter()
            .all(|value| value.as_deref().is_none_or(|value| value.len() <= 512))
    }

    /// Decode SQL Server Agent's client `program_name` convention (`SQLAgent - TSQL JobStep (Job 0x..., Step N)`).
    /// Any SQL client may supply `Application Name`, so this remains DB-reported client metadata rather than verified scheduler ownership.
    pub fn mssql_agent_tsql_step(&self) -> Option<ReportedMssqlAgentStep> {
        let raw = self.application.as_deref()?.trim();
        let rest = raw.strip_prefix("SQLAgent - TSQL JobStep (Job 0x")?.strip_suffix(')')?;
        let (hex_job, step_id) = rest.split_once(", Step ")?;
        if hex_job.len() != 32
            || step_id.is_empty()
            || step_id.starts_with('0')
            || !step_id.bytes().all(|byte| byte.is_ascii_digit())
            || !step_id.parse::<i32>().is_ok_and(|step| step > 0)
        {
            return None;
        }
        let mut bytes = [0u8; 16];
        for (index, slot) in bytes.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex_job[index * 2..index * 2 + 2], 16).ok()?;
        }
        let job_id = format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[3],
            bytes[2],
            bytes[1],
            bytes[0],
            bytes[5],
            bytes[4],
            bytes[7],
            bytes[6],
            bytes[8],
            bytes[9],
            bytes[10],
            bytes[11],
            bytes[12],
            bytes[13],
            bytes[14],
            bytes[15]
        );
        Some(ReportedMssqlAgentStep { job_id, step_id: step_id.to_owned() })
    }
}
