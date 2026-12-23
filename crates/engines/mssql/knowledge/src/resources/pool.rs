//! Current SQL Server pool-native authority, clock and observed population.
use culprit_model::{
    EngineId, MeasurementScope, NativeIdentity, ResetMarker, SharedResourceIdentity, SharedResourceKind,
    StateSourceCoverage,
    time::{ObservationBounds, SourceContinuity, canonical_time},
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod history;
mod observation;
pub mod operational;
mod queries;
pub mod settings;
mod wait_counters;
pub use observation::*;
pub use queries::{
    SETTINGS_LAYOUT_SQL, current_pool_identity_query, pool_current_settings_query, pool_identity_query,
    pool_settings_membership_query,
};

pub const MSSQL_POOL_CURRENT_SOURCE: &str = "azure-pool-wait-counter-state";

pub fn is_mssql_pool_shared_target(target: &CollectionTarget) -> bool {
    matches!(target, CollectionTarget::Shared(pool) if pool.engine == crate::ID && pool.kind == SharedResourceKind::Pool)
}

pub fn requires_pool_wait_authority(owner: &EngineId, scope: MeasurementScope) -> bool {
    owner == &crate::ID && scope == MeasurementScope::Pool
}

/// These native points bracket one current read; engine startup/reset and historical row ownership stay unknown.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPoolCurrentPoint {
    pub pool: SharedResourceIdentity,
    pub member: NativeIdentity,
    /// Pool-local DMV database_id; never a sys.database_service_objectives catalog ID.
    pub database_id: u32,
    pub database_name: String,
    pub engine_edition: u32,
    #[serde(deserialize_with = "Option::deserialize")]
    pub native_tier: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub server_performance_state: Option<bool>,
    pub database_writable: bool,
    pub observed_at: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MssqlPoolScopeQualification {
    Qualified,
    UnqualifiedTier,
    VisibilityUnavailable,
}
impl MssqlPoolCurrentPoint {
    pub fn is_valid(&self) -> bool {
        self.database_writable && self.is_valid_for_operational()
    }
    /// The independent operational profile accepts either actual known role. Wait/history policies remain primary-only.
    pub fn is_valid_for_operational(&self) -> bool {
        crate::platform::EngineEdition::from_native(self.engine_edition.into())
            .is_ok_and(crate::platform::EngineEdition::is_azure_database)
            && self.pool.is_valid()
            && self.pool.engine == crate::ID
            && self.pool.kind == SharedResourceKind::Pool
            && self.pool.namespace.id == self.member.id
            && self.pool.namespace.qualifiers.len() == 1
            && self.pool.namespace.qualifiers.get("kind").map(String::as_str) == Some("azure-sql-logical-server")
            && self.pool.native.qualifiers.is_empty()
            && self.member.is_valid()
            && self.member.qualifiers.len() == 2
            && ["logical_database_guid", "physical_database_guid"]
                .into_iter()
                .all(|name| self.member.qualifiers.get(name).is_some_and(|guid| crate::authority::native_guid(guid)))
            && self.database_id > 0
            && self.database_id <= i32::MAX as u32
            && !self.database_name.trim().is_empty()
            && self.database_name.encode_utf16().count() <= 128
            && !self.database_name.chars().any(char::is_control)
            && self
                .native_tier
                .as_ref()
                .is_none_or(|tier| !tier.trim().is_empty() && tier.len() <= 128 && !tier.chars().any(char::is_control))
            && self.observed_at.len() <= 64
            && canonical_time(&self.observed_at).is_ok()
    }
    /// Native protocol labels, never translated wording or an EngineEdition-only scope guess.
    pub fn scope_qualification(&self) -> MssqlPoolScopeQualification {
        if !matches!(
            self.native_tier.as_deref(),
            Some("General Purpose" | "Business Critical" | "Basic" | "Standard" | "Premium")
        ) {
            return MssqlPoolScopeQualification::UnqualifiedTier;
        }
        if self.server_performance_state != Some(true) {
            return MssqlPoolScopeQualification::VisibilityUnavailable;
        }
        MssqlPoolScopeQualification::Qualified
    }
    pub fn same_membership(&self, other: &Self) -> bool {
        self.is_valid() && other.is_valid() && self.same_operational_membership(other)
    }
    pub fn same_operational_membership(&self, other: &Self) -> bool {
        self.is_valid_for_operational()
            && other.is_valid_for_operational()
            && self.pool == other.pool
            && self.member == other.member
            && self.database_id == other.database_id
            && self.database_name == other.database_name
            && self.engine_edition == other.engine_edition
            && self.native_tier == other.native_tier
            && self.server_performance_state == other.server_performance_state
            && self.database_writable == other.database_writable
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPoolCurrentAuthority {
    pub before: MssqlPoolCurrentPoint,
    pub after: MssqlPoolCurrentPoint,
    /// Present only for the explicit current operational pool profile. Wait-only reads do not acquire it.
    #[serde(deserialize_with = "Option::deserialize")]
    pub native: Option<Box<MssqlPoolNativeAuthority>>,
}
impl MssqlPoolCurrentAuthority {
    pub fn matches_snapshot<D: From<crate::dataset::MssqlDataset> + PartialEq>(
        &self,
        snapshot: &culprit_protocol::StateSnapshotDescription<culprit_protocol::DatasetFields<D>>,
    ) -> bool {
        snapshot.is_valid()
            && snapshot.dataset == self.snapshot_dataset()
            && self.matches_read(&snapshot.sources, snapshot.records, &snapshot.observed_from, &snapshot.observed_until)
    }

    pub fn snapshot_dataset<D: From<crate::dataset::MssqlDataset>>(&self) -> culprit_protocol::DatasetFields<D> {
        if self.native.is_some() {
            culprit_protocol::DatasetFields::Operational
        } else {
            culprit_protocol::DatasetFields::Native(D::from(crate::dataset::MssqlDataset::WaitCounters))
        }
    }

    pub fn wait_limitations(&self) -> [culprit_model::i18n::Message; 2] {
        use culprit_model::{message, t};
        let tier = self
            .before
            .native_tier
            .as_deref()
            .map(str::to_owned)
            .unwrap_or_else(|| t!("view.database_properties.unknown"));
        let scope = match self.before.scope_qualification() {
            MssqlPoolScopeQualification::Qualified => {
                message!("view.pool_waits.scope", tier = tier)
            }
            MssqlPoolScopeQualification::UnqualifiedTier => {
                message!("view.pool_waits.tier_unqualified", tier = tier)
            }
            MssqlPoolScopeQualification::VisibilityUnavailable => {
                message!("view.pool_waits.visibility_unavailable")
            }
        };
        [scope, message!("view.pool_waits.original")]
    }

    pub fn matches_original(
        &self,
        target: &CollectionTarget,
        source: &str,
        partition: &SourcePartition,
        continuity: &SourceContinuity,
    ) -> bool {
        let expected = if self.native.is_some() { MSSQL_POOL_OPERATIONAL_SOURCE } else { MSSQL_POOL_CURRENT_SOURCE };
        source == expected
            && *partition == SourcePartition::Target
            && *continuity == SourceContinuity::Unverified
            && matches!(target, CollectionTarget::Shared(pool) if pool == &self.before.pool)
    }

    pub fn accepts_wait_counter(&self, source: &str, scope: MeasurementScope, reset: &ResetMarker) -> bool {
        self.before.scope_qualification() == MssqlPoolScopeQualification::Qualified
            && source == crate::read_sources::activity::WAITS.id
            && scope == MeasurementScope::Pool
            && *reset == ResetMarker::Unknown
    }

    pub fn is_valid(&self) -> bool {
        (if self.native.is_some() {
            self.before.same_operational_membership(&self.after)
        } else {
            self.before.same_membership(&self.after)
        }) && ObservationBounds::new(&self.before.observed_at, &self.after.observed_at).is_some()
            && (self.native.is_some() || self.before.database_writable)
            && self.native.as_deref().is_none_or(|native| native.is_valid_for(&self.before))
    }
    pub fn accepts_sources(&self, sources: &[StateSourceCoverage]) -> bool {
        if let Some(native) = &self.native {
            return native.accepts_sources(sources);
        }
        sources.len() == 1
            && sources[0].is_valid()
            && sources[0].source == crate::read_sources::activity::WAITS.id
            && (self.before.scope_qualification() == MssqlPoolScopeQualification::Qualified
                || sources[0].records == 0
                    && sources[0].state == culprit_model::SourceState::Unavailable
                    && !sources[0].complete_scope)
    }

    pub fn matches_read(&self, sources: &[StateSourceCoverage], records: u32, from: &str, until: &str) -> bool {
        if !self.is_valid()
            || !self.accepts_sources(sources)
            || ObservationBounds::new(&self.before.observed_at, from).is_none()
            || canonical_time(&self.after.observed_at).ok() != canonical_time(until).ok()
        {
            return false;
        }
        self.native.is_some()
            || self.before.scope_qualification() == MssqlPoolScopeQualification::Qualified
            || records == 0
                && sources[0].records == 0
                && sources[0].state == culprit_model::SourceState::Unavailable
                && !sources[0].complete_scope
    }

    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        self.is_valid()
            && context.is_valid()
            && context.partition == SourcePartition::Target
            && context.target == CollectionTarget::Shared(self.before.pool.clone())
            && context.database_writable == Some(self.before.database_writable)
            && ObservationBounds::new(&self.before.observed_at, &context.observed_from).is_some()
            && canonical_time(&self.after.observed_at).ok() == canonical_time(&context.observed_until).ok()
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
