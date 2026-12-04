//! Portable SHA-256 digests, canonical UTC bounds, and light plan/event primitives shared by portable and full builds.
use crate::{DatabaseIdentity, EngineId, Result};
use chrono::DateTime;
pub use culprit_model::error_detail::{CollectionStop, OutboxProblem};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_NATIVE_FAILURE_OBSERVATIONS: usize = 4096;
pub use crate::engines::TIMESCALE_FRESHNESS_OPTION;

pub use culprit_model::plan::digest;
pub use culprit_model::valid_digest;

#[cfg(feature = "telemetry")]
pub(crate) fn exact_counter(value: &str) -> bool {
    culprit_model::Counter::parse(value).is_ok()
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

pub(crate) use culprit_model::ids::valid_evidence_key as valid_key;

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
    culprit_model::Counter::parse(value).is_ok()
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
        Native { engine: crate::EngineId, incarnation: &'a str },
        Endpoint(&'a DatabaseIdentity),
    }
    let database = match database
        .incarnation
        .as_deref()
        .filter(|value| !value.is_empty() && !matches!(database.location, crate::DatabaseLocation::File { .. }))
    {
        Some(incarnation) => DatabaseScope::Native { engine: database.engine.clone(), incarnation },
        None => DatabaseScope::Endpoint(database),
    };
    let bytes = serde_json::to_vec(&(domain, database, source, identity))
        .map_err(|_| crate::Error::internal(crate::t!("collection.invalid_source")))?;
    Ok(digest(&bytes))
}

/// Destination keys are derived in the telemetry owner.
pub trait DatabaseIdentityExt {
    fn telemetry_id(&self) -> Result<String>;
}

impl DatabaseIdentityExt for DatabaseIdentity {
    /// Stable resource identity for telemetry destinations; endpoints remain evidence when native identity is absent.
    fn telemetry_id(&self) -> Result<String> {
        scoped_id("database-resource-v1", self, "", &())
    }
}

pub use culprit_model::identity::ConfiguredConnectionIdentity;
pub use culprit_model::parse_utc_instant;
pub use culprit_model::time::{ObservationBounds, canonical_time};

pub(crate) fn valid_utc_instant(value: &str) -> bool {
    parse_utc_instant(value).is_ok()
}

/// Qualify a configured connection for the collector's namespace.
pub trait ConfiguredConnectionIdentityExt: Sized {
    fn new(namespace: &str, route_revision: &str, name: &str, engine: EngineId) -> Result<Self>;
}

impl ConfiguredConnectionIdentityExt for ConfiguredConnectionIdentity {
    fn new(namespace: &str, route_revision: &str, name: &str, engine: EngineId) -> Result<Self> {
        let id = digest(
            &serde_json::to_vec(&("configured-collector-connection-v1", namespace, name, &engine))
                .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))?,
        );
        let target = Self { id, route_revision: route_revision.into(), name: name.into(), engine };
        if namespace.is_empty() || namespace.len() > 128 || !target.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(target)
    }
}

pub use culprit_mssql_portable::plan::{MssqlCatalogIndexColumn, MssqlObjectIdentity};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct ReportedMssqlAgentStep {
    pub job_id: String,
    pub step_id: String,
}

pub use culprit_model::plan::ActivityClient;

/// Decode SQL Server Agent's client `program_name` convention (`SQLAgent - TSQL JobStep (Job 0x..., Step N)`).
/// Any SQL client may supply `Application Name`, so this remains DB-reported client metadata rather than verified scheduler ownership.
#[cfg(feature = "telemetry")]
pub(crate) fn mssql_agent_tsql_step(client: &ActivityClient) -> Option<ReportedMssqlAgentStep> {
    let raw = client.application.as_deref()?.trim();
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
