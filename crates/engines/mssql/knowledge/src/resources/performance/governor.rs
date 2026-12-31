use super::*;
use culprit_model::{plan::digest, valid_digest};
use culprit_mssql_portable::reports::performance::MssqlResourceGovernorCounterContext;
use culprit_protocol::NativeReadContext;

pub const MSSQL_RESOURCE_GOVERNOR_COUNTER_KIND: &str = "sql-server-resource-governor-counters";
pub const MSSQL_RESOURCE_GOVERNOR_COUNTER_PROFILE: &str = "sqlserver-resource-governor-counters-v1";
pub const MSSQL_RESOURCE_GOVERNOR_REQUEST_PROPERTY: &str = "resource_governor_requested";

/// How many groups one read takes at most, and as many pools. A server has 64 pools at most, and any number of groups.
pub const MAX_GOVERNED_PLACES: usize = 64;

pub use culprit_mssql_portable::reports::performance::MssqlResourceGovernorCounterKind;
pub fn counter_object_family(kind: MssqlResourceGovernorCounterKind) -> &'static str {
    match kind {
        MssqlResourceGovernorCounterKind::WorkloadGroup => "Workload Group Stats",
        MssqlResourceGovernorCounterKind::ResourcePool => "Resource Pool Stats",
    }
}

pub fn resource_governor_counter_set(sample: &NativeCounterSet) -> bool {
    sample.identity.qualifiers.get("kind").map(String::as_str) == Some(MSSQL_RESOURCE_GOVERNOR_COUNTER_KIND)
}
pub fn resource_governor_candidate(sample: &NativeCounterSet) -> bool {
    resource_governor_counter_set(sample) || sample.properties.contains_key(MSSQL_RESOURCE_GOVERNOR_REQUEST_PROPERTY)
}

/// A requested population with no returned rows is unavailable, never an empty healthy group inventory.
pub fn resource_governor_requested_rows(sample: &NativeCounterSet) -> Result<Option<u32>> {
    let Some(requested) = sample.properties.get(MSSQL_RESOURCE_GOVERNOR_REQUEST_PROPERTY) else {
        return Ok(None);
    };
    if requested != "true" || resource_governor_counter_set(sample) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    observer(sample)?;
    let raw = sample
        .properties
        .get("resource_governor_native_rows")
        .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let rows = raw
        .parse::<u32>()
        .ok()
        .filter(|rows| rows.to_string() == *raw && *rows as usize <= PROFILE.governed_rows(MAX_GOVERNED_PLACES))
        .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    Ok(Some(rows))
}

pub struct MssqlResourceGovernorCounterSet<'a> {
    sample: &'a NativeCounterSet,
    metadata: MssqlResourceGovernorCounterContext,
}
impl<'a> MssqlResourceGovernorCounterSet<'a> {
    pub fn from_sample(sample: &'a NativeCounterSet) -> Result<Self> {
        if !sample.is_valid()
            || !resource_governor_counter_set(sample)
            || sample.identity.qualifiers.get("native_object").map(String::as_str)
                != Some("sys.dm_os_performance_counters")
            || sample.scope != culprit_model::MeasurementScope::Server
            || !sample.ratios.is_empty()
            || !sample.ratio_gaps.is_empty()
            || sample.counters.is_empty()
            || sample.properties.get(PERFORMANCE_COUNTER_PROFILE_PROPERTY).map(String::as_str)
                != Some(MSSQL_RESOURCE_GOVERNOR_COUNTER_PROFILE)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        observer(sample)?;
        let kind = match sample.identity.qualifiers.get("resource_kind").map(String::as_str) {
            Some("workload-group") => MssqlResourceGovernorCounterKind::WorkloadGroup,
            Some("resource-pool") => MssqlResourceGovernorCounterKind::ResourcePool,
            _ => return Err(culprit_model::locate_error!(invalid())),
        };
        let name = sample.properties.get("resource_name").ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if name.is_empty() || name.encode_utf16().count() > 128 || sample.identity.id != digest(name.as_bytes()) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let group = optional_id(sample, "group_id")?;
        let pool = optional_id(sample, "pool_id")?;
        let started = sample.properties.get("statistics_started_without_offset").cloned();
        if kind == MssqlResourceGovernorCounterKind::ResourcePool && group.is_some()
            || kind == MssqlResourceGovernorCounterKind::WorkloadGroup && group.is_some() != pool.is_some()
            || started.as_deref().is_some_and(|value| {
                value.len() != 27
                    || !value.is_ascii()
                    || &value[..4] < "1753"
                    || !culprit_model::time::valid_local_time(value)
            })
            || pool.is_none() && started.is_some()
            || sample.counters.iter().any(|counter| {
                counter.native_instance.as_deref() != Some(name.as_str())
                    || !counter.native_object.ends_with(&format!(":{}", counter_object_family(kind)))
                    || counter.reset != culprit_model::ResetMarker::Unknown
            })
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(Self {
            sample,
            metadata: MssqlResourceGovernorCounterContext {
                kind,
                native_group_id: group,
                native_pool_id: pool,
                statistics_started_without_offset: started,
            },
        })
    }
    pub fn context(&self) -> MssqlResourceGovernorCounterContext {
        self.metadata.clone()
    }
    pub fn has_native_ids(&self) -> bool {
        self.metadata.native_pool_id.is_some()
    }
    pub fn observed_at(&self) -> Result<&'a str> {
        let raw = self
            .sample
            .properties
            .get(PERFORMANCE_COUNTER_CLOCK_PROPERTY)
            .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if canonical_time(raw)?.as_str() != raw.as_str() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(raw)
    }
}

impl MssqlResourceGovernorCounterSet<'_> {
    pub fn claims_pool(sample: &NativeCounterSet) -> bool {
        matches!(observer(sample), Ok(Observer::Pool))
    }

    /// Context-only callers cannot supply the additional private native pool anchor/epoch authority.
    pub fn fits_context(sample: &NativeCounterSet, context: &NativeReadContext) -> bool {
        let Ok(Observer::Instance { instance, epoch }) = observer(sample) else {
            return false;
        };
        sample
            .properties
            .get(PERFORMANCE_COUNTER_CLOCK_PROPERTY)
            .is_some_and(|at| context.contains_instance_point(crate::ID, instance, epoch, at))
    }
}
enum Observer<'a> {
    Instance { instance: &'a str, epoch: &'a str },
    Pool,
}
fn observer(sample: &NativeCounterSet) -> Result<Observer<'_>> {
    let properties =
        if resource_governor_counter_set(sample) { &sample.identity.qualifiers } else { &sample.properties };
    let instance = properties.get("resource_governor_instance_id");
    let epoch = properties.get("resource_governor_instance_epoch");
    let pool = properties.get("resource_governor_elastic_pool_id");
    let anchor = properties.get("resource_governor_anchor_id");
    let pool_epoch = properties.get("resource_governor_pool_process_epoch");
    match (instance, epoch, pool, anchor, pool_epoch) {
        (Some(instance), Some(epoch), None, None, None) if valid_digest(instance) && valid_digest(epoch) => {
            Ok(Observer::Instance { instance, epoch })
        }
        (None, None, Some(pool), Some(anchor), Some(epoch))
            if [pool, anchor, epoch].into_iter().all(|value| valid_digest(value)) =>
        {
            Ok(Observer::Pool)
        }
        _ => Err(culprit_model::locate_error!(invalid())),
    }
}

fn optional_id(sample: &NativeCounterSet, key: &str) -> Result<Option<String>> {
    sample
        .properties
        .get(key)
        .map(|value| {
            value
                .parse::<i32>()
                .ok()
                .filter(|id| *id > 0 && id.to_string() == *value)
                .map(|_| value.clone())
                .ok_or_else(|| culprit_model::locate_error!(invalid()))
        })
        .transpose()
}
fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        MeasurementScope, NativeIdentity, ResetMarker,
        native_counters::{CounterNature, CounterUnit, NativeCounterSample},
        runtime_measurement::MeasurementValue,
    };

    /// What one workload group finished, with the numbers and the start of its statistics.
    fn group() -> NativeCounterSet {
        let name = "reporting";
        let properties = [
            (PERFORMANCE_COUNTER_PROFILE_PROPERTY, MSSQL_RESOURCE_GOVERNOR_COUNTER_PROFILE),
            (PERFORMANCE_COUNTER_CLOCK_PROPERTY, "2020-01-01T12:00:00.500000000Z"),
            ("resource_name", name),
            ("group_id", "3"),
            ("pool_id", "2"),
            ("statistics_started_without_offset", "2019-12-31T22:00:00.0000000"),
        ];
        NativeCounterSet {
            identity: NativeIdentity::new(digest(name.as_bytes()))
                .qualified("kind", MSSQL_RESOURCE_GOVERNOR_COUNTER_KIND)
                .qualified("native_object", "sys.dm_os_performance_counters")
                .qualified("resource_kind", "workload-group")
                .qualified("resource_governor_instance_id", digest(b"instance"))
                .qualified("resource_governor_instance_epoch", digest(b"epoch")),
            scope: MeasurementScope::Server,
            counters: vec![NativeCounterSample {
                key: "completed".into(),
                value: MeasurementValue::count(7),
                unit: CounterUnit::Count,
                nature: CounterNature::Cumulative,
                scope: MeasurementScope::Server,
                reset: ResetMarker::Unknown,
                native_object: "SQLServer:Workload Group Stats".into(),
                native_name: "Requests completed/sec".into(),
                native_instance: Some(name.into()),
                native_type: Some("272696576".into()),
            }],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: properties.map(|(key, value)| (key.into(), value.into())).into(),
        }
    }

    /// A server has 64 pools at most, and one read takes as many groups. A saved read with more rows, or with a number that
    /// no server writes like this, isn't one of ours.
    #[test]
    fn a_saved_read_has_no_more_rows_than_one_read_can_bring() {
        let rows = |value: String| {
            let mut sample = group();
            let kind = "sql-server-performance-counters";
            sample.identity.qualifiers.insert("kind".into(), kind.into());
            let start = digest(b"epoch");
            sample.properties = [
                (MSSQL_RESOURCE_GOVERNOR_REQUEST_PROPERTY, "true".to_owned()),
                ("resource_governor_native_rows", value),
                ("resource_governor_instance_id", digest(b"instance")),
                ("resource_governor_instance_epoch", start),
            ]
            .map(|(name, value)| (name.to_owned(), value))
            .into();
            resource_governor_requested_rows(&sample)
        };
        let most = 64 * PROFILE.investigation_fields.len();
        assert_eq!(rows(most.to_string()).unwrap(), Some(most as u32));
        assert!(rows((most + 1).to_string()).is_err());
        assert!(rows("007".into()).is_err() && rows("+7".into()).is_err());
        assert_eq!(rows("7".into()).unwrap(), Some(7));
    }

    #[test]
    fn the_counters_of_a_group_are_its_own_and_start_at_a_time_it_can_have() {
        let accepted = |change: &dyn Fn(&mut NativeCounterSet)| {
            let mut sample = group();
            change(&mut sample);
            MssqlResourceGovernorCounterSet::from_sample(&sample).is_ok()
        };
        let started = |value: &'static str| {
            accepted(&|sample| {
                sample.properties.insert("statistics_started_without_offset".into(), value.into());
            })
        };
        let without = |property: &'static str| {
            accepted(&|sample| {
                sample.properties.remove(property);
            })
        };
        assert!(accepted(&|_| ()));
        assert!(started("1753-01-01T00:00:00.0000000"));
        assert!(!started("1752-12-31T23:59:59.0000000"), "earlier than any time the server can store");
        assert!(!started("2019-12-31T22:00:00") && !started("2019-12-31T25:00:00.0000000"));
        assert!(!without("pool_id") && !without("group_id"), "a group is known with its pool or not at all");

        assert!(!accepted(&|sample| sample.counters[0].native_instance = Some("another group".into())));
        assert!(!accepted(&|sample| sample.counters[0].native_object = "SQLServer:Resource Pool Stats".into()));
        assert!(!accepted(&|sample| sample.counters[0].reset = ResetMarker::Generation(digest(b"start"))));
        assert!(!accepted(&|sample| {
            sample.properties.insert("resource_name".into(), "another group".into());
        }));
    }
}
