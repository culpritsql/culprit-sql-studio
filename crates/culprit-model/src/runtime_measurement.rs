//! Source-reported runtime and wait measurements, including unresolved native statement references.
use crate::{NativeIdentity, ids::valid_evidence_key as valid_key, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A known native entity can remain unresolved when its definition was not retained or cannot be read.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativeDefinitionReference {
    pub native: NativeIdentity,
    pub definition_id: Option<String>,
}
impl NativeDefinitionReference {
    pub fn is_valid(&self) -> bool {
        self.native.is_valid() && self.definition_id.as_deref().is_none_or(valid_digest)
    }
    pub fn is_resolved(&self) -> bool {
        self.definition_id.is_some()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementReferences {
    /// None means that even the native query identity could not be resolved.
    pub query: Option<NativeDefinitionReference>,
    /// None means the source supplies no plan for this measurement. An unresolved known plan is explicit.
    pub plan: Option<NativeDefinitionReference>,
}
impl StatementReferences {
    pub fn is_valid(&self) -> bool {
        self.query.as_ref().is_none_or(NativeDefinitionReference::is_valid)
            && self.plan.as_ref().is_none_or(NativeDefinitionReference::is_valid)
            && (self.plan.as_ref().is_none_or(|plan| !plan.is_resolved())
                || self.query.as_ref().is_some_and(NativeDefinitionReference::is_resolved))
    }
    pub fn is_resolved(&self) -> bool {
        self.query.as_ref().is_some_and(NativeDefinitionReference::is_resolved)
            && self.plan.as_ref().is_none_or(NativeDefinitionReference::is_resolved)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementCounter {
    pub key: RuntimeMetricKey,
    pub unit: RuntimeMetricUnit,
    pub total: MeasurementValue,
}
impl StatementCounter {
    pub fn is_valid(&self) -> bool {
        self.key.accepts(self.unit)
            && self.total.is_valid()
            && (!matches!(
                self.key,
                RuntimeMetricKey::Executions
                    | RuntimeMetricKey::Errors
                    | RuntimeMetricKey::Warnings
                    | RuntimeMetricKey::Rows
                    | RuntimeMetricKey::TemporaryBlocksRead
                    | RuntimeMetricKey::TemporaryBlocksWritten
                    | RuntimeMetricKey::TemporaryTables
                    | RuntimeMetricKey::TemporaryDiskTables
                    | RuntimeMetricKey::SortMergePasses
            ) || matches!(self.total, MeasurementValue::Integer(_)))
    }

    /// A time in milliseconds. 2.5 hours are already more picoseconds than this type can tell apart. Unlike a count, a
    /// time may be off by one of them.
    pub fn milliseconds(&self) -> Option<f64> {
        self.unit.milliseconds(match self.total {
            MeasurementValue::Integer(time) => time.get() as f64,
            MeasurementValue::Real(time) => time,
        })
    }
}
pub const MAX_STATEMENT_METRICS: usize = 64;
/// Query Store describes wait categories and execution outcomes with nvarchar(128).
pub const MAX_NATIVE_WAIT_DESCRIPTION_UNITS: usize = 128;

fn required_nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    reader: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::<T>::deserialize(reader)
}

pub use crate::native_counters::MeasurementValue;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(tag = "kind", content = "name", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum RuntimeMetricKey {
    Executions,
    /// The source's exact cumulative statement error count, without an inferred reason or failing request.
    Errors,
    /// The source's exact cumulative warning count; warnings are not failed executions.
    Warnings,
    Duration,
    CpuTime,
    LogicalReads,
    PhysicalReads,
    /// Native read I/O operations, independent of pages read, bytes or page-server requests.
    PhysicalReadOperations,
    LogicalWrites,
    Rows,
    Parallelism,
    /// Per-execution peak memory; an average of peaks is distinct from average resident memory.
    PeakMemory,
    LogBytes,
    /// Per-execution average temporary-space use, in native bytes or pages. Weighting it by executions yields
    /// used-space observations, never write traffic, simultaneous allocation or a measured peak.
    TemporaryStorage,
    TemporaryBlocksRead,
    TemporaryBlocksWritten,
    TemporaryReadTime,
    TemporaryWriteTime,
    TemporaryTables,
    TemporaryDiskTables,
    SortMergePasses,
    Native(String),
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum RuntimeMetricUnit {
    Picoseconds,
    Nanoseconds,
    Microseconds,
    Milliseconds,
    Seconds,
    Count,
    Bytes,
    Pages { bytes_per_page: u32 },
    Ratio,
}
impl RuntimeMetricUnit {
    pub fn is_valid(self) -> bool {
        !matches!(self, Self::Pages { bytes_per_page: 0 })
    }
    /// Convert measured durations without accepting negative values, overflow or positive underflow.
    pub fn milliseconds(self, value: f64) -> Option<f64> {
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        let milliseconds = match self {
            Self::Picoseconds => value / 1_000_000_000.0,
            Self::Nanoseconds => value / 1_000_000.0,
            Self::Microseconds => value / 1_000.0,
            Self::Milliseconds => value,
            Self::Seconds => value * 1_000.0,
            _ => return None,
        };
        // A positive reading that underflows is unknown. A measured zero stays zero.
        (milliseconds.is_finite() && (value == 0.0 || milliseconds > 0.0)).then_some(milliseconds)
    }

    pub fn is_time(self) -> bool {
        matches!(self, Self::Picoseconds | Self::Nanoseconds | Self::Microseconds | Self::Milliseconds | Self::Seconds)
    }
}
impl RuntimeMetricKey {
    pub fn accepts(&self, unit: RuntimeMetricUnit) -> bool {
        unit.is_valid()
            && match self {
                Self::Duration | Self::CpuTime | Self::TemporaryReadTime | Self::TemporaryWriteTime => unit.is_time(),
                Self::PhysicalReadOperations
                | Self::Executions
                | Self::Errors
                | Self::Warnings
                | Self::Rows
                | Self::TemporaryTables
                | Self::TemporaryDiskTables
                | Self::SortMergePasses => unit == RuntimeMetricUnit::Count,
                Self::TemporaryBlocksRead | Self::TemporaryBlocksWritten => {
                    matches!(unit, RuntimeMetricUnit::Pages { bytes_per_page }
                        if crate::workload::StatementTemporaryWork::valid_page_size(bytes_per_page))
                }
                Self::LogicalReads | Self::PhysicalReads | Self::LogicalWrites => matches!(
                    unit,
                    RuntimeMetricUnit::Count | RuntimeMetricUnit::Bytes | RuntimeMetricUnit::Pages { .. }
                ),
                Self::PeakMemory | Self::TemporaryStorage => {
                    matches!(unit, RuntimeMetricUnit::Bytes | RuntimeMetricUnit::Pages { .. })
                }
                Self::LogBytes => unit == RuntimeMetricUnit::Bytes,
                Self::Parallelism => unit == RuntimeMetricUnit::Ratio,
                Self::Native(name) => valid_key(name),
            }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct RuntimeMetric {
    pub key: RuntimeMetricKey,
    pub unit: RuntimeMetricUnit,
    #[serde(deserialize_with = "required_nullable")]
    pub average: Option<f64>,
    #[serde(deserialize_with = "required_nullable")]
    pub minimum: Option<MeasurementValue>,
    #[serde(deserialize_with = "required_nullable")]
    pub maximum: Option<MeasurementValue>,
    /// The value of the latest execution. None when the source doesn't say which one that is.
    #[serde(deserialize_with = "required_nullable")]
    pub last: Option<MeasurementValue>,
    #[serde(deserialize_with = "required_nullable")]
    pub standard_deviation: Option<f64>,
}
impl RuntimeMetric {
    pub fn average(key: RuntimeMetricKey, unit: RuntimeMetricUnit, average: f64) -> Self {
        Self { key, unit, average: Some(average), minimum: None, maximum: None, last: None, standard_deviation: None }
    }
    pub fn is_valid(&self) -> bool {
        let number = |value: f64| value.is_finite() && value >= 0.0;
        self.key.accepts(self.unit)
            && [self.average, self.standard_deviation].into_iter().flatten().all(number)
            && [&self.minimum, &self.maximum, &self.last].into_iter().flatten().all(MeasurementValue::is_valid)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativeMeasurementKey {
    pub native: NativeIdentity,
    pub references: StatementReferences,
    /// Source-owned comparison population inside this exact observation. Some asserts disjoint fragments and
    /// preserves outcome, replica, reset and context distinctions independently of plan and native row identity.
    /// None authorizes no aggregation beyond the complete native references and qualifiers.
    pub cohort: Option<NativeIdentity>,
}
impl NativeMeasurementKey {
    /// An archive has columns only for what everybody may read of the name, so no part of it may be withheld.
    pub fn is_valid(&self) -> bool {
        self.native.is_valid()
            && self.native.original.is_none()
            && self.references.is_valid()
            && self.cohort.as_ref().is_none_or(NativeIdentity::is_valid)
    }
}
/// The native owner validates its optional remote-page evidence independently of portable runtime metrics.
pub trait RuntimePageStatistics {
    fn is_valid(&self) -> bool;
}

impl RuntimePageStatistics for std::convert::Infallible {
    fn is_valid(&self) -> bool {
        match *self {}
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct RuntimeMeasurement<PageStatistics> {
    pub key: NativeMeasurementKey,
    pub executions: crate::Counter,
    pub metrics: Vec<RuntimeMetric>,
    /// Source-qualified remote 8-KiB page reads of these same executions. Native integer
    /// statistics remain exact and independent from physical/local-cache reads and execution time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub page_server_reads: Option<Box<PageStatistics>>,
    /// Whether the plan was forced when the source was read. `None` if nobody read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub is_forced: Option<bool>,
    /// UTC instants, normalized at the shared export boundary without changing their nanosecond precision.
    pub first_execution_at: Option<String>,
    pub last_execution_at: Option<String>,
}
impl<PageStatistics> RuntimeMeasurement<PageStatistics> {
    pub fn canonicalize_instants(&mut self) -> crate::Result<()> {
        for instant in [&mut self.first_execution_at, &mut self.last_execution_at].into_iter().flatten() {
            *instant = crate::time::canonical_time(instant)?;
        }
        Ok(())
    }

    pub fn metric(&self, key: &RuntimeMetricKey) -> Option<&RuntimeMetric> {
        self.metrics.iter().find(|metric| &metric.key == key)
    }
    pub fn is_valid(&self) -> bool
    where
        PageStatistics: RuntimePageStatistics,
    {
        let mut keys = std::collections::BTreeSet::new();
        self.key.is_valid()
            && self.metrics.len() <= MAX_STATEMENT_METRICS
            && self.metrics.iter().all(|metric| metric.is_valid() && keys.insert(&metric.key))
            && self.page_server_reads.as_ref().is_none_or(|statistics| statistics.is_valid())
            && [&self.first_execution_at, &self.last_execution_at]
                .into_iter()
                .flatten()
                .all(|at| crate::parse_utc_instant(at).is_ok())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct WaitMeasurement {
    pub key: NativeMeasurementKey,
    /// Source-native category identity, independent of a localized label or a particular engine's numeric codes.
    pub category: String,
    pub unit: RuntimeMetricUnit,
    /// `None` when the source gave a number that can't be right.
    #[serde(deserialize_with = "required_nullable")]
    pub total: Option<MeasurementValue>,
    pub average: Option<f64>,
    pub minimum: Option<MeasurementValue>,
    pub maximum: Option<MeasurementValue>,
    /// The value of the latest execution. None when the source doesn't say which one that is.
    #[serde(deserialize_with = "required_nullable")]
    pub last: Option<MeasurementValue>,
    /// Standard deviation in `unit` over all executions that waited, never inferred from a total.
    #[serde(deserialize_with = "required_nullable")]
    pub standard_deviation: Option<f64>,
    /// Original native labels, independent of the category/outcome identities used by interpretation.
    #[serde(deserialize_with = "required_nullable")]
    pub category_description: Option<String>,
    #[serde(deserialize_with = "required_nullable")]
    pub outcome_description: Option<String>,
}
impl WaitMeasurement {
    pub fn is_valid(&self) -> bool {
        self.key.is_valid()
            && valid_key(&self.category)
            && self.unit.is_time()
            && self.average.is_none_or(|value| value.is_finite() && value >= 0.0)
            && [&self.total, &self.minimum, &self.maximum, &self.last]
                .into_iter()
                .flatten()
                .all(MeasurementValue::is_valid)
            && self.standard_deviation.is_none_or(|value| value.is_finite() && value >= 0.0)
            && [&self.category_description, &self.outcome_description]
                .into_iter()
                .flatten()
                .all(|value| value.encode_utf16().count() <= MAX_NATIVE_WAIT_DESCRIPTION_UNITS)
    }
}

#[cfg(test)]
mod tests;
