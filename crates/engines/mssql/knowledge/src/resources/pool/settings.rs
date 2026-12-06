use super::*;

pub const MSSQL_POOL_SETTINGS_SOURCE: &str = "pool-resource-governance-settings";
pub const MSSQL_POOL_SETTINGS_NAMESPACE: &str = "sys.dm_user_db_resource_governance";
pub const MSSQL_POOL_SETTING_NAMES: [&str; 6] =
    ["min_cpu", "max_cpu", "cap_cpu", "min_memory", "max_memory", "pool_max_io"];

pub fn mssql_pool_setting_unit(name: &str) -> Option<&'static str> {
    match name {
        "min_cpu" | "max_cpu" | "cap_cpu" | "min_memory" | "max_memory" => Some("percent"),
        "pool_max_io" => Some("io-operations-per-second"),
        _ => None,
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPoolSettingsPoint {
    pub database_id: u32,
    pub observed_at: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPoolSettingsMembership {
    /// The selected native database remains independent of optional elastic-pool membership.
    pub database: culprit_model::DatabaseIdentity,
    #[serde(deserialize_with = "Option::deserialize")]
    pub elastic_pool: Option<SharedResourceIdentity>,
    /// None means the bounded optional catalog lookup succeeded; a native NULL pool then means unpooled.
    #[serde(deserialize_with = "Option::deserialize")]
    pub elastic_pool_error: Option<culprit_model::ErrorCode>,
    /// The original native member route: logical server plus logical and physical database GUIDs.
    pub member: NativeIdentity,
    pub member_observed_at: String,
    pub database_writable: bool,
    /// Absent when layout or permission prevents the current settings row from being read.
    #[serde(deserialize_with = "Option::deserialize")]
    pub point: Option<MssqlPoolSettingsPoint>,
}

impl MssqlPoolSettingsMembership {
    pub fn is_valid(&self) -> bool {
        self.database.comparison(&self.database).allows_comparison()
            && self.database.engine == crate::ID
            && self.database.incarnation.as_ref() == self.member.qualifiers.get("logical_database_guid")
            && self.elastic_pool_error.is_none_or(|error| {
                matches!(error, culprit_model::ErrorCode::Unsupported | culprit_model::ErrorCode::PermissionDenied)
                    && self.elastic_pool.is_none()
            })
            && self.elastic_pool.as_ref().is_none_or(|pool| {
                pool.is_valid()
                    && pool.engine == crate::ID
                    && pool.kind == SharedResourceKind::Pool
                    && pool.namespace.id == self.member.id
                    && pool.namespace.qualifiers.get("kind").map(String::as_str) == Some("azure-sql-logical-server")
            })
            && self.member.is_valid()
            && self.member.qualifiers.len() == 2
            && ["logical_database_guid", "physical_database_guid"]
                .into_iter()
                .all(|key| self.member.qualifiers.get(key).is_some_and(|value| crate::authority::native_guid(value)))
            && self.database_writable
            && self.member_observed_at.len() <= 64
            && canonical_time(&self.member_observed_at).is_ok()
            && self.point.as_ref().is_none_or(|point| {
                point.database_id > 0
                    && point.database_id <= i32::MAX as u32
                    && point.observed_at.len() <= 64
                    && ObservationBounds::new(&self.member_observed_at, &point.observed_at).is_some()
            })
    }

    pub fn matches_read(&self, source: &StateSourceCoverage, records: u32, from: &str, until: &str) -> bool {
        if !self.is_valid()
            || source.source != MSSQL_POOL_SETTINGS_SOURCE
            || ObservationBounds::new(&self.member_observed_at, from).is_none()
        {
            return false;
        }
        match &self.point {
            Some(point) => {
                records == MSSQL_POOL_SETTING_NAMES.len() as u32
                    && source.records == records
                    && matches!(
                        source.state,
                        culprit_model::SourceState::Collected | culprit_model::SourceState::Partial
                    )
                    && ObservationBounds::new(from, until).is_some_and(|bounds| bounds.contains(&point.observed_at))
            }
            None => {
                records == 0
                    && source.records == 0
                    && source.state == culprit_model::SourceState::Unavailable
                    && !source.complete_scope
            }
        }
    }

    pub fn matches_target(&self, target: &CollectionTarget) -> bool {
        self.is_valid()
            && target.is_valid()
            && match target {
                CollectionTarget::Database(database) => database == &self.database,
                CollectionTarget::ConfiguredConnection(_) => false,
                CollectionTarget::Shared(pool) => {
                    self.elastic_pool_error.is_none() && self.elastic_pool.as_ref() == Some(pool)
                }
            }
    }
}

pub fn valid_pool_setting_value(name: &str, value: &str) -> bool {
    value.parse::<u32>().is_ok_and(|number| {
        value == number.to_string() && number <= if name == "pool_max_io" { i32::MAX as u32 } else { 100 }
    })
}
