//! Portable SHA-256 digests, canonical UTC bounds, and light plan/event primitives shared by portable and full builds.
use crate::{DatabaseIdentity, EngineId, Result};
pub use culprit_model::error_detail::{CollectionStop, OutboxProblem};

pub use crate::engines::TIMESCALE_FRESHNESS_OPTION;
pub use culprit_model::plan::MAX_NATIVE_FAILURE_OBSERVATIONS;

pub use culprit_model::plan::digest;
pub use culprit_model::valid_digest;

pub(crate) fn exact_counter(value: &str) -> bool {
    culprit_model::Counter::parse(value).is_ok()
}

pub(crate) fn valid_counter(value: &str) -> bool {
    culprit_model::Counter::from_native_decimal(value).is_some()
}

pub(crate) use culprit_model::ids::valid_evidence_key as valid_key;

pub(crate) use culprit_model::time::{valid_local_time, valid_reset};

/// Destination keys are derived in the telemetry owner.
pub trait DatabaseIdentityExt {
    fn telemetry_id(&self) -> Result<String>;
}

impl DatabaseIdentityExt for DatabaseIdentity {
    /// Stable resource identity for telemetry destinations; endpoints remain evidence when native identity is absent.
    fn telemetry_id(&self) -> Result<String> {
        culprit_protocol::database_resource_id(self)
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
        let id = culprit_model::Digest::sha256(
            &serde_json::to_vec(&("configured-collector-connection-v1", namespace, name, &engine))
                .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))?,
        );
        let route_revision = culprit_model::Digest::parse(route_revision)
            .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))?;
        let target = Self { id, route_revision, name: name.into(), engine };
        if namespace.is_empty() || namespace.len() > 128 || !target.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(target)
    }
}

pub use culprit_mssql_portable::plan::{MssqlCatalogIndexColumn, MssqlObjectIdentity};

pub use culprit_model::plan::ActivityClient;
