//! Source-owned CPU populations retain process, instance, capacity and sample clocks separately.
use culprit_model::{
    Error, MeasurementScope, ResetMarker, Result,
    native_counters::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSample, NativeCounterSet},
    time::{canonical_time, valid_local_time},
    valid_digest,
};
use culprit_protocol::{CollectionStop, NativeReadContext, ObservedSample};

/// Source of the native instance topology counters associated with a process CPU profile.
pub const PROCESSOR_TOPOLOGY_SOURCE: &str = "processor topology";

pub const MSSQL_PROCESS_CPU_OBJECT: &str = "sys.dm_os_sys_info";
pub const MSSQL_PROCESS_CPU_KIND: &str = "sql-server-process-cpu";
pub const MSSQL_PROCESS_CPU_COUNTERS: [&str; 2] = ["process_user_time_ms", "process_kernel_time_ms"];
pub const MAX_MSSQL_PROCESSOR_OBSERVATIONS: u32 = 4;

/// The host, scheduler and node counts and any CPU totals from the same native row.
pub struct Topology {
    host_processors: u64,
    online_schedulers: u64,
    numa_nodes: u64,
    cpu: Option<NativeCounterSet>,
}
impl Topology {
    const GAUGE_COUNT: usize = 3;
    const GAUGES: [(&str, &str, &str); Self::GAUGE_COUNT] = [
        ("host-logical-processors", MSSQL_PROCESS_CPU_OBJECT, "cpu_count"),
        ("visible-online-user-schedulers", super::MSSQL_SCHEDULER_OBJECT, "online_schedulers"),
        ("visible-online-numa-nodes", super::MSSQL_SCHEDULER_OBJECT, "numa_nodes"),
    ];
    pub fn record_count(&self) -> usize {
        Self::GAUGE_COUNT + usize::from(self.cpu.is_some())
    }
    pub fn new(
        host_processors: u64,
        online_schedulers: u64,
        numa_nodes: u64,
        cpu: Option<NativeCounterSet>,
    ) -> Result<Self> {
        if host_processors == 0 || numa_nodes > online_schedulers {
            return Err(crate::row::invalid_data());
        }
        Ok(Self { host_processors, online_schedulers, numa_nodes, cpu })
    }
    pub fn application(&self) -> (Option<f64>, Option<f64>) {
        (
            (self.online_schedulers > 0).then_some(self.online_schedulers as f64),
            (self.numa_nodes > 0).then_some(self.numa_nodes as f64),
        )
    }
    pub fn gauges(&self) -> [NativeCounterSample; Self::GAUGE_COUNT] {
        let values = [self.host_processors, self.online_schedulers, self.numa_nodes];
        std::array::from_fn(|index| {
            let (key, object, name) = Self::GAUGES[index];
            NativeCounterSample::gauge(key, values[index], CounterUnit::Count, MeasurementScope::Server, object, name)
        })
    }

    /// The original row must name the same gauge as its native descriptor.
    pub fn accepts_gauge(source: &str, key: &str, sample: &NativeCounterSample) -> bool {
        source == PROCESSOR_TOPOLOGY_SOURCE
            && sample.key == key
            && Self::GAUGES.iter().any(|&(gauge, object, name)| {
                gauge == key && object == sample.native_object && name == sample.native_name
            })
            && sample.native_instance.is_none()
            && sample.native_type.is_none()
            && sample.unit == CounterUnit::Count
            && sample.nature == CounterNature::Gauge
            && sample.scope == MeasurementScope::Server
            && sample.reset == ResetMarker::Unknown
    }

    pub fn cpu_counters(&self) -> Option<&NativeCounterSet> {
        self.cpu.as_ref()
    }
    pub fn into_cpu_counters(self) -> Option<NativeCounterSet> {
        self.cpu
    }
}

pub struct MssqlProcessCpuPoint<'a> {
    sample: &'a NativeCounterSet,
    user_ms: Option<u64>,
    kernel_ms: Option<u64>,
}

impl<'a> MssqlProcessCpuPoint<'a> {
    pub fn from_sample(sample: &'a NativeCounterSet) -> Result<Self> {
        if !sample.is_valid()
            || sample.scope != MeasurementScope::Server
            || sample.identity.qualifiers.len() != 4
            || sample.identity.qualifiers.get("kind").map(String::as_str) != Some(MSSQL_PROCESS_CPU_KIND)
            || sample.identity.qualifiers.get("native_object").map(String::as_str) != Some(MSSQL_PROCESS_CPU_OBJECT)
            || sample.identity.qualifiers.get("instance_id").is_none_or(|value| !valid_digest(value))
            || sample.identity.qualifiers.get("instance_epoch").is_none_or(|value| !valid_digest(value))
            || native(&sample.identity.id)? == 0
            || sample.properties.len() != 3
            || !sample.ratios.is_empty()
            || !sample.ratio_gaps.is_empty()
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let property = |name| {
            sample.properties.get(name).map(String::as_str).ok_or_else(|| culprit_model::locate_error!(invalid()))
        };
        if native(property("started_at_ticks")?)? > native(property("sample_ms_ticks")?)?
            || canonical_time(property("observed_at")?).is_err()
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let mut values = std::collections::BTreeMap::new();
        for counter in &sample.counters {
            let MeasurementValue::Integer(value) = &counter.value else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            if value.as_i64().is_none() {
                return Err(culprit_model::locate_error!(invalid()));
            }
            if !MSSQL_PROCESS_CPU_COUNTERS.contains(&counter.key.as_str())
                || counter.native_name != counter.key
                || counter.native_object != MSSQL_PROCESS_CPU_OBJECT
                || counter.unit != CounterUnit::Milliseconds
                || counter.nature != CounterNature::Cumulative
                || counter.reset != ResetMarker::Generation(sample.identity.qualifiers["instance_epoch"].clone())
                || counter.native_instance.is_some()
                || counter.native_type.is_some()
                || values.insert(counter.key.as_str(), value.get()).is_some()
            {
                return Err(culprit_model::locate_error!(invalid()));
            }
        }
        Ok(Self {
            sample,
            user_ms: values.get(MSSQL_PROCESS_CPU_COUNTERS[0]).copied(),
            kernel_ms: values.get(MSSQL_PROCESS_CPU_COUNTERS[1]).copied(),
        })
    }

    pub fn from_original(sample: &'a NativeCounterSet, context: &NativeReadContext) -> Result<Self> {
        let point = Self::from_sample(sample)?;
        if !point.fits(context) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(point)
    }

    pub fn fits(&self, context: &NativeReadContext) -> bool {
        fits_point(self.sample, context)
    }

    pub fn process_id(&self) -> &'a str {
        &self.sample.identity.id
    }
    pub fn observed_at(&self) -> &'a str {
        &self.sample.properties["observed_at"]
    }
    pub fn started_ticks(&self) -> &'a str {
        &self.sample.properties["started_at_ticks"]
    }
    pub fn sampled_ticks(&self) -> &'a str {
        &self.sample.properties["sample_ms_ticks"]
    }
    pub fn user_ms(&self) -> Option<u64> {
        self.user_ms
    }
    pub fn kernel_ms(&self) -> Option<u64> {
        self.kernel_ms
    }
}

fn native(value: &str) -> Result<u64> {
    culprit_model::Counter::parse_i64(value)
        .map(|value| value as u64)
        .ok_or_else(|| culprit_model::locate_error!(invalid()))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

pub const MSSQL_CPU_PROFILE_SOURCE: &str = "mssql-process-cpu";
pub const MSSQL_CPU_POOLS_SOURCE: &str = "mssql-engine-cpu-pools";
pub const MSSQL_CPU_HISTORY_SOURCE: &str = "mssql-process-cpu-history";
pub const MAX_MSSQL_CPU_POOLS: u32 = 64;
pub const MAX_MSSQL_CPU_OBSERVATIONS: u32 = MAX_MSSQL_PROCESSOR_OBSERVATIONS + MAX_MSSQL_CPU_POOLS + 1;
pub const MSSQL_CPU_POOL_KIND: &str = "sql-server-engine-cpu-pool";
pub const MSSQL_CPU_POOL_OBJECT: &str = "sys.dm_resource_governor_resource_pools";
pub const MSSQL_CPU_HISTORY_KIND: &str = "sql-server-process-cpu-history";
pub const MSSQL_CPU_HISTORY_OBJECT: &str = "sys.dm_os_ring_buffers";
const FULL_CPU_PERCENT: u32 = 100;
const COMMON: [&str; 5] = ["observed_at", "started_at_ticks", "sample_ms_ticks", "engine_edition", "major"];

pub(crate) fn process_cpu_candidate(sample: &NativeCounterSet) -> bool {
    candidate(sample, MSSQL_PROCESS_CPU_KIND, MSSQL_PROCESS_CPU_OBJECT)
        || sample.counters.iter().any(|counter| {
            counter.native_object == MSSQL_PROCESS_CPU_OBJECT
                && MSSQL_PROCESS_CPU_COUNTERS.contains(&counter.native_name.as_str())
        })
}

pub fn cpu_pool_candidate(sample: &NativeCounterSet) -> bool {
    candidate(sample, MSSQL_CPU_POOL_KIND, MSSQL_CPU_POOL_OBJECT)
}
pub fn cpu_history_candidate(sample: &NativeCounterSet) -> bool {
    candidate(sample, MSSQL_CPU_HISTORY_KIND, MSSQL_CPU_HISTORY_OBJECT)
}

/// Operational and dedicated CPU captures use the same source, gauge and process binding.
pub struct CpuProfileRow<'a> {
    pub(super) source: &'a str,
    pub(super) key: &'a str,
    point: ProcessorPoint<'a>,
}

enum ProcessorPoint<'a> {
    NumaNode,
    Cpu(CpuPoint<'a>),
}

pub(super) enum CpuPoint<'a> {
    Gauge,
    Totals(MssqlProcessCpuPoint<'a>),
    Pool(MssqlCpuPoolPoint<'a>),
    History(MssqlCpuHistoryPoint<'a>),
}

impl<'a> CpuProfileRow<'a> {
    pub fn from_gauge(original: ObservedSample<'a>, gauge: &NativeCounterSample) -> Result<Self> {
        if !original.is_plain_at(gauge.scope)
            || !gauge.is_valid()
            || !Topology::accepts_gauge(original.source, original.key, gauge)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(Self { source: original.source, key: original.key, point: ProcessorPoint::Cpu(CpuPoint::Gauge) })
    }

    pub fn from_counters(original: ObservedSample<'a>, counters: &'a NativeCounterSet) -> Result<Self> {
        use super::counter_samples::CounterReadBinding;
        let binding = CounterReadBinding::from_observation(counters, &original).ok_or_else(invalid)?;
        let point = match binding {
            CounterReadBinding::NumaNode => ProcessorPoint::NumaNode,
            CounterReadBinding::ProcessCpu(point) => ProcessorPoint::Cpu(CpuPoint::Totals(point)),
            CounterReadBinding::CpuPool(point) => ProcessorPoint::Cpu(CpuPoint::Pool(point)),
            CounterReadBinding::CpuHistory(point) => ProcessorPoint::Cpu(CpuPoint::History(point)),
            _ => return Err(culprit_model::locate_error!(invalid())),
        };
        Ok(Self { source: original.source, key: original.key, point })
    }

    pub(super) fn is_numa_node(&self) -> bool {
        matches!(self.point, ProcessorPoint::NumaNode)
    }

    pub fn fits(&self, context: &NativeReadContext) -> bool {
        let ProcessorPoint::Cpu(point) = &self.point else { return false };
        match point {
            CpuPoint::Gauge => true,
            CpuPoint::Totals(totals) => totals.fits(context),
            CpuPoint::Pool(pool) => fits_point(pool.sample, context),
            CpuPoint::History(history) => fits_point(history.sample, context),
        }
    }

    pub(super) fn into_point(self, context: &NativeReadContext) -> Result<CpuPoint<'a>> {
        if self.fits(context)
            && let ProcessorPoint::Cpu(point) = self.point
        {
            return Ok(point);
        }
        Err(culprit_model::locate_error!(invalid()))
    }
}

fn candidate(sample: &NativeCounterSet, kind: &str, object: &str) -> bool {
    sample.identity.qualifiers.get("kind").is_some_and(|value| value == kind)
        || sample.identity.qualifiers.get("native_object").is_some_and(|value| value == object)
}

fn validate_point(
    sample: &NativeCounterSet,
    kind: &str,
    object: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<()> {
    if !sample.is_valid()
        || sample.scope != MeasurementScope::Server
        || sample.identity.qualifiers.len() != 4
        || sample.identity.qualifiers.get("kind").map(String::as_str) != Some(kind)
        || sample.identity.qualifiers.get("native_object").map(String::as_str) != Some(object)
        || sample.identity.qualifiers.get("instance_id").is_none_or(|value| !valid_digest(value))
        || sample.identity.qualifiers.get("instance_epoch").is_none_or(|value| !valid_digest(value))
        || !sample.ratios.is_empty()
        || !sample.ratio_gaps.is_empty()
        || COMMON.iter().chain(required).any(|name| !sample.properties.contains_key(*name))
        || sample.properties.keys().any(|name| {
            !COMMON.contains(&name.as_str()) && !required.contains(&name.as_str()) && !optional.contains(&name.as_str())
        })
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    if !crate::platform::BOXED_EDITIONS.contains(&crate::row::narrow(native(property(sample, "engine_edition")?)?)?)
        || native(property(sample, "major")?)? < 11
        || native(property(sample, "started_at_ticks")?)? > native(property(sample, "sample_ms_ticks")?)?
        || canonical_time(property(sample, "observed_at")?)? != property(sample, "observed_at")?
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok(())
}
fn property<'a>(sample: &'a NativeCounterSet, name: &str) -> Result<&'a str> {
    sample.properties.get(name).map(String::as_str).ok_or_else(|| culprit_model::locate_error!(invalid()))
}
fn fits_point(sample: &NativeCounterSet, context: &NativeReadContext) -> bool {
    context.contains_instance_point(
        crate::ID,
        &sample.identity.qualifiers["instance_id"],
        &sample.identity.qualifiers["instance_epoch"],
        &sample.properties["observed_at"],
    )
}

pub struct MssqlCpuPoolPoint<'a> {
    sample: &'a NativeCounterSet,
    total_ms: Option<u64>,
}
impl<'a> MssqlCpuPoolPoint<'a> {
    pub fn from_sample(sample: &'a NativeCounterSet) -> Result<Self> {
        validate_point(
            sample,
            MSSQL_CPU_POOL_KIND,
            MSSQL_CPU_POOL_OBJECT,
            &["host_logical_processors", "statistics_started_without_offset"],
            &[],
        )?;
        if native(&sample.identity.id)? > i32::MAX as u64
            || !(1..=i32::MAX as u64).contains(&native(property(sample, "host_logical_processors")?)?)
            || !valid_local_time(property(sample, "statistics_started_without_offset")?)
            || sample.counters.len() > 1
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let mut total_ms = None;
        for counter in &sample.counters {
            let MeasurementValue::Integer(value) = &counter.value else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            if value.as_i64().is_none() {
                return Err(culprit_model::locate_error!(invalid()));
            }
            if counter.key != "total_cpu_usage_ms"
                || counter.native_name != counter.key
                || counter.native_object != MSSQL_CPU_POOL_OBJECT
                || counter.native_instance.as_deref() != Some(sample.identity.id.as_str())
                || counter.native_type.is_some()
                || counter.unit != CounterUnit::Milliseconds
                || counter.nature != CounterNature::Cumulative
                || counter.scope != MeasurementScope::Server
                || counter.reset != ResetMarker::Unknown
            {
                return Err(culprit_model::locate_error!(invalid()));
            }
            total_ms = Some(value.get());
        }
        Ok(Self { sample, total_ms })
    }
    pub fn from_original(sample: &'a NativeCounterSet, context: &NativeReadContext) -> Result<Self> {
        let point = Self::from_sample(sample)?;
        if !fits_point(sample, context) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(point)
    }
    pub fn pool_id(&self) -> &'a str {
        &self.sample.identity.id
    }
    pub fn total_ms(&self) -> Option<u64> {
        self.total_ms
    }
    pub fn statistics_started(&self) -> &'a str {
        &self.sample.properties["statistics_started_without_offset"]
    }
    pub fn observed_at(&self) -> &'a str {
        &self.sample.properties["observed_at"]
    }
    pub fn sample_ticks(&self) -> &'a str {
        &self.sample.properties["sample_ms_ticks"]
    }
    pub fn host_processors(&self) -> &'a str {
        &self.sample.properties["host_logical_processors"]
    }
    pub fn instance_id(&self) -> &'a str {
        &self.sample.identity.qualifiers["instance_id"]
    }
    pub fn instance_epoch(&self) -> &'a str {
        &self.sample.identity.qualifiers["instance_epoch"]
    }
}

/// Native raw fields are retained even when their platform/range cannot qualify them as percentages.
pub struct MssqlCpuHistoryPoint<'a> {
    sample: &'a NativeCounterSet,
}
impl<'a> MssqlCpuHistoryPoint<'a> {
    pub fn from_sample(sample: &'a NativeCounterSet) -> Result<Self> {
        validate_point(
            sample,
            MSSQL_CPU_HISTORY_KIND,
            MSSQL_CPU_HISTORY_OBJECT,
            &["record_ms_ticks"],
            &["host_platform", "process_utilization", "system_idle"],
        )?;
        if native(&sample.identity.id)? > i32::MAX as u64 || !sample.counters.is_empty() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let record = native(property(sample, "record_ms_ticks")?)?;
        if record < native(property(sample, "started_at_ticks")?)?
            || record > native(property(sample, "sample_ms_ticks")?)?
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if let Some(platform) = sample.properties.get("host_platform")
            && (platform.is_empty() || platform.len() > 32)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        for name in ["process_utilization", "system_idle"] {
            if let Some(value) = sample.properties.get(name)
                && value.parse::<i32>().ok().is_none_or(|number| number.to_string() != *value)
            {
                return Err(culprit_model::locate_error!(invalid()));
            }
        }
        Ok(Self { sample })
    }
    pub fn from_original(sample: &'a NativeCounterSet, context: &NativeReadContext) -> Result<Self> {
        let point = Self::from_sample(sample)?;
        if !fits_point(sample, context) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(point)
    }
    pub fn observed_at(&self) -> &'a str {
        &self.sample.properties["observed_at"]
    }
    pub fn record_ticks(&self) -> &'a str {
        &self.sample.properties["record_ms_ticks"]
    }
    pub fn sample_ticks(&self) -> &'a str {
        &self.sample.properties["sample_ms_ticks"]
    }
    pub fn platform(&self) -> Option<&'a str> {
        self.sample.properties.get("host_platform").map(String::as_str)
    }
    pub fn raw_process(&self) -> Option<&'a str> {
        self.sample.properties.get("process_utilization").map(String::as_str)
    }
    pub fn raw_idle(&self) -> Option<&'a str> {
        self.sample.properties.get("system_idle").map(String::as_str)
    }
    pub fn process_percent(&self) -> Option<&'a str> {
        let major = native(&self.sample.properties["major"]).ok()?;
        match self.platform()? {
            "Windows" if major >= 14 => (),
            "Linux" if major >= 15 => (),
            _ => return None,
        }
        percent(self.raw_process()?)
    }
    pub fn idle_percent(&self) -> Option<&'a str> {
        if self.platform() != Some("Windows") {
            return None;
        }
        percent(self.raw_idle()?)
    }
    /// Microsoft's Performance Dashboard derives other-process CPU from the same retained Windows record.
    /// Missing, unsupported or incompatible native percentages establish no remainder or sample window.
    /// https://github.com/microsoft/tigertoolbox/blob/7b858167fcfb9e55898f70a8a93e80cb881a5ca9/SQL-performance-dashboard-reports/setup.sql#L283-L311
    pub fn other_process_percent(&self) -> Option<u32> {
        let process = self.process_percent()?.parse::<u32>().ok()?;
        let idle = self.idle_percent()?.parse::<u32>().ok()?;
        FULL_CPU_PERCENT.checked_sub(idle)?.checked_sub(process)
    }
}
fn percent(value: &str) -> Option<&str> {
    value.parse::<u32>().ok().filter(|value| *value <= FULL_CPU_PERCENT).map(|_| value)
}

#[cfg(test)]
mod tests;
