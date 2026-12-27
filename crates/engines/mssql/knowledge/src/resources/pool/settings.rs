use super::*;
use crate::{
    facts::{
        MssqlFact,
        snapshot::{FactIn, OwnSource},
    },
    row::{NativeRow, integer, invalid_data, optional_integer, text},
};
use culprit_model::{ErrorCode, Result};
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};
use culprit_protocol::{CollectionBudget, CollectionStop, own_rows::HostRow, saved_report::OwnRead};
use std::collections::BTreeSet;

pub mod report;

pub const MSSQL_POOL_SETTINGS_SOURCE: &str = "pool-resource-governance-settings";
pub const MSSQL_POOL_SETTINGS_NAMESPACE: &str = "sys.dm_user_db_resource_governance";
pub const MSSQL_POOL_SETTING_NAMES: [&str; 6] =
    ["min_cpu", "max_cpu", "cap_cpu", "min_memory", "max_memory", "pool_max_io"];

/// A settled native pool-settings point retains its membership even when the values were unavailable.
pub struct PoolSettingsFrame {
    pub target: CollectionTarget,
    pub window: culprit_model::time::ObservationWindow,
    pub membership: MssqlPoolSettingsMembership,
    pub coverage: StateSourceCoverage,
    pub values: Vec<crate::catalog::settings::SettingRow>,
}

const MAX_TOTAL_QUERIES: u32 = 9;
const PAGE_BYTES: u32 = 16 * 1024;
const TOTAL_BYTES: u32 = 32 * 1024;

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    // SET1 + Azure profile1 + initial member1 + clocks2 + pressure1 + layout1 + point1 + final member1.
    caller.intersection(&CollectionBudget {
        max_queries: MAX_TOTAL_QUERIES,
        max_snapshot_rows: MSSQL_POOL_SETTING_NAMES.len() as u32,
        page_rows: MSSQL_POOL_SETTING_NAMES.len() as u32,
        page_bytes: PAGE_BYTES,
        total_bytes: TOTAL_BYTES,
        max_pages: MSSQL_POOL_SETTING_NAMES.len() as u32,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 15_000,
        ..CollectionBudget::upper_limits()
    })
}

/// Pool configuration can be read through the selected database or its original SQL Server pool.
pub fn permits_pool_source(source: &str, subject: &culprit_protocol::CollectionSubject) -> bool {
    source == MSSQL_POOL_SETTINGS_SOURCE && permits_settings_subject(subject)
}

pub fn permits_settings_subject(subject: &culprit_protocol::CollectionSubject) -> bool {
    use culprit_protocol::CollectionSubject;
    matches!(subject, CollectionSubject::Database)
        || matches!(
            subject,
            CollectionSubject::Shared { resource }
                if resource.engine == crate::ID && resource.kind == SharedResourceKind::Pool
        )
}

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
    /// Whether the capture is a read of the settings of this pool or database.
    pub fn fits_capture<D>(
        &self,
        source: &impl culprit_protocol::source_observation::CollectionSource,
        snapshot: &culprit_protocol::StateSnapshotDescription<culprit_protocol::DatasetFields<D>>,
    ) -> bool {
        let (target, partition) = source.target_partition();
        self.fits_read(target, partition, snapshot)
    }

    fn fits_read<D>(
        &self,
        target: &CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
        snapshot: &culprit_protocol::StateSnapshotDescription<culprit_protocol::DatasetFields<D>>,
    ) -> bool {
        *partition == culprit_protocol::SourcePartition::Target
            && self.matches_target(target)
            && self.matches_snapshot(snapshot)
    }

    pub fn matches_snapshot<D>(
        &self,
        snapshot: &culprit_protocol::StateSnapshotDescription<culprit_protocol::DatasetFields<D>>,
    ) -> bool {
        let [source] = snapshot.sources.as_slice() else { return false };
        snapshot.is_valid()
            && matches!(snapshot.dataset, culprit_protocol::DatasetFields::Settings)
            && self.matches_read(source, snapshot.records, &snapshot.observed_from, &snapshot.observed_until)
    }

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

/// A verified original or partial subset in the native publication order.
/// The fixed roster prevents a duplicate from filling another setting's slot.
pub struct PoolSettingsRows<'a> {
    membership: &'a MssqlPoolSettingsMembership,
    rows: [Option<&'a SettingObservation>; MSSQL_POOL_SETTING_NAMES.len()],
    read_complete: bool,
}

impl MssqlPoolSettingsMembership {
    pub fn checked_rows<'a>(
        &'a self,
        observations: impl IntoIterator<Item = &'a SettingObservation>,
        read_complete: bool,
    ) -> Option<PoolSettingsRows<'a>> {
        if !self.is_valid() {
            return None;
        }
        let mut rows = [None; MSSQL_POOL_SETTING_NAMES.len()];
        for row in observations {
            let slot = MSSQL_POOL_SETTING_NAMES.iter().position(|name| *name == row.name)?;
            if !setting_fits_membership(row, Some(self)) || rows[slot].replace(row).is_some() {
                return None;
            }
        }
        if read_complete && self.point.is_some() && rows.iter().any(Option::is_none) {
            return None;
        }
        Some(PoolSettingsRows { membership: self, rows, read_complete })
    }
}

/// A pool setting must belong to the observed membership and current point.
/// Ordinary source rows cannot borrow the pool namespace.
pub fn setting_fits_membership(row: &SettingObservation, membership: Option<&MssqlPoolSettingsMembership>) -> bool {
    if !row.is_valid() {
        return false;
    }
    let Some(membership) = membership else {
        return row.source != MSSQL_POOL_SETTINGS_SOURCE;
    };
    membership.point.is_some()
        && row.source == MSSQL_POOL_SETTINGS_SOURCE
        && row.namespace == MSSQL_POOL_SETTINGS_NAMESPACE
        && row.scope == culprit_model::MeasurementScope::Pool
        && row.nature == SettingNature::Configuration
        && mssql_pool_setting_unit(&row.name).is_some_and(|unit| row.unit.as_deref() == Some(unit))
        && row.value.as_deref().is_none_or(|value| valid_pool_setting_value(&row.name, value))
        && row.value_in_use.is_none()
        && row.value_for_secondary.is_none()
        && row.native_source.as_deref() == Some(MSSQL_POOL_SETTINGS_NAMESPACE)
        && row.native_context.is_none()
        && row.pending_restart.is_none()
        && row.native_is_default.is_none()
        && row.default_value.is_none()
        && row.default_source == SettingDefaultSource::Unknown
}

pub fn valid_pool_setting_value(name: &str, value: &str) -> bool {
    value
        .parse::<u32>()
        .is_ok_and(|number| value == number.to_string() && i64::from(number) <= pool_setting_maximum(name))
}

pub fn decode_pool_setting_value(row: &NativeRow, name: &str) -> Result<Option<String>> {
    if !MSSQL_POOL_SETTING_NAMES.contains(&name) {
        return Err(invalid_data());
    }
    optional_integer(row, name)?
        .map(|value| {
            (0..=pool_setting_maximum(name)).contains(&value).then(|| value.to_string()).ok_or_else(invalid_data)
        })
        .transpose()
}

pub fn pool_settings_membership_error(row: &NativeRow) -> Result<Option<ErrorCode>> {
    match integer(row, "elastic_pool_visibility")? {
        0 => Ok(None),
        1 => Ok(Some(ErrorCode::Unsupported)),
        2 => Ok(Some(ErrorCode::PermissionDenied)),
        _ => Err(invalid_data()),
    }
}

fn pool_setting_maximum(name: &str) -> i64 {
    if name == "pool_max_io" { i64::from(i32::MAX) } else { 100 }
}

pub fn supports_pool_settings_layout<'a>(rows: impl ExactSizeIterator<Item = &'a NativeRow>) -> Result<bool> {
    if rows.len() != MSSQL_POOL_SETTING_NAMES.len() {
        return Ok(false);
    }
    let mut names = BTreeSet::new();
    for row in rows {
        let name = text(row, "name")?;
        if !MSSQL_POOL_SETTING_NAMES.contains(&name.as_str()) || !names.insert(name.clone()) {
            return Ok(false);
        }
        let expected = if matches!(name.as_str(), "min_cpu" | "max_cpu" | "cap_cpu") { 48 } else { 56 };
        if integer(row, "system_type_id")? != expected {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The settings read that a capture recorded. `None` for a capture of something else.
pub fn recorded_membership<Source: OwnSource>(source: &Source) -> Result<Option<&MssqlPoolSettingsMembership>> {
    let scope: Option<&FactIn<Source::Row>> = source.lend();
    let (Some(MssqlFact::MssqlPoolSettingsScope { membership }), Some(snapshot)) = (scope, source.operational_header())
    else {
        return Ok(None);
    };
    if !membership.fits_capture(source, snapshot) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(Some(membership))
}

/// The same for a capture that the host lends. One without such a scope is a capture of something else.
fn lent_membership<'a, Row: HostRow>(read: &OwnRead<'a, FactIn<Row>>) -> Result<&'a MssqlPoolSettingsMembership> {
    match read.scope {
        Some(MssqlFact::MssqlPoolSettingsScope { membership })
            if membership.fits_read(&read.context.target, &read.context.partition, &read.header()) =>
        {
            Ok(membership)
        }
        _ => Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
    }
}

pub fn setting_fits_source(row: &SettingObservation, source: &impl OwnSource) -> bool {
    source.target_partition().0.engine() == crate::ID
        && recorded_membership(source).is_ok_and(|membership| setting_fits_membership(row, membership))
}

/// The settings of a capture, checked against the pool that it asked about.
pub fn recorded_rows<'a>(
    source: &'a impl OwnSource,
    rows: impl IntoIterator<Item = &'a SettingObservation>,
    read_complete: bool,
) -> Result<PoolSettingsRows<'a>> {
    let Some(membership) = recorded_membership(source)? else {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    if !source.partition_is_consistent() || !source.covers_request() {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    membership
        .checked_rows(rows, read_complete)
        .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;

    #[test]
    fn pool_configuration_distinguishes_native_null_zero_and_out_of_range_values() {
        let decode = |name, value| decode_pool_setting_value(&NativeRow::new([(name, value)]), name);
        assert_eq!(decode("max_cpu", Val::Null).unwrap(), None);
        assert_eq!(decode("max_cpu", Val::Int(0)).unwrap().as_deref(), Some("0"));
        assert!(decode("max_cpu", Val::Int(101)).is_err());
        assert!(decode("max_cpu", Val::Text("100".into())).is_err());
        assert!(decode("pool_max_io", Val::Int(i64::from(i32::MAX))).is_ok());
        assert!(decode("pool_max_io", Val::Int(i64::from(i32::MAX) + 1)).is_err());
        assert!(decode("group_max_io", Val::Int(100)).is_err());
    }

    #[test]
    fn pool_layout_rejects_missing_duplicate_and_wrong_native_columns() {
        let mut rows = MSSQL_POOL_SETTING_NAMES.map(|name| {
            let code = if matches!(name, "min_cpu" | "max_cpu" | "cap_cpu") { 48 } else { 56 };
            NativeRow::new([("name", Val::Text(name.into())), ("system_type_id", Val::Int(code))])
        });
        assert!(supports_pool_settings_layout(rows.iter()).unwrap());
        assert!(!supports_pool_settings_layout(rows.iter().skip(1)).unwrap());
        let first = rows[0].clone();
        rows[0].column_mut(1).unwrap().1 = Val::Int(56);
        assert!(!supports_pool_settings_layout(rows.iter()).unwrap());
        rows[0] = first.clone();
        rows[1] = first;
        assert!(!supports_pool_settings_layout(rows.iter()).unwrap());
    }
}
