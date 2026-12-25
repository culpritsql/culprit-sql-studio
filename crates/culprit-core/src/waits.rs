//! Where database time goes, explained: waits by category with the queries behind each, a "right now" sample, and the
//! pressure signals every engine reports in its own way. SQL Server, PostgreSQL and MySQL fill the same shapes; what an
//! engine can't measure is left out and said so, never guessed.

#[cfg(test)]
export_bindings!(Pressure,);

use culprit_postgres_knowledge::retention::RetentionSnapshot;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::model::WaitStat;
/// Live samples preserve native names after leaving the provider.
pub type WaitSample = culprit_model::waits::WaitSample<WaitStat>;

/// Pressure signals from cheap counters, collected with every scan.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Default, culprit_model::EngineOwners)]
pub struct Pressure {
    #[serde(flatten)]
    #[ts(flatten)]
    pub base: culprit_model::resources::Pressure,
    #[serde(flatten)]
    #[ts(flatten)]
    pub native: PressureNative,
}

/// Original measurements that cannot be reconstructed from normalized pressure values.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
pub struct PressureNative {
    /// Shared native point retained independently of optional-read admission or selected-database grading.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub instance_resources: Option<Box<culprit_mssql::resources::instance::InstanceResourceRead>>,
    /// Original wait rows from the existing read, separate from lossy category summaries and short samples.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub wait_counters: Option<Box<crate::telemetry::WaitCounterSnapshot>>,
    /// Original native connection/session counters, separate populations and source coverage. Client acquisition
    /// clocks or a configured database route never qualify a physical member or a counter's lifetime.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub connection_outcomes: Option<Box<crate::ConnectionOutcomeSnapshot>>,
    /// Acquisition-time native configuration, independent of historical utilization and current throttling.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub configured_log_rates: Option<Box<culprit_mssql::resources::log_rates::ConfiguredLogRateRead>>,
    pub grants: Vec<crate::telemetry::StatementGrantSnapshot>,
    /// Bounded native cleanup retainers and source visibility. Data and catalog horizons remain independent.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub retention: Option<RetentionSnapshot>,
    /// Explicitly requested current execution-memory participants. Missing is never a measured empty source.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub request_memory: Option<crate::telemetry::RequestMemorySnapshot>,
    /// Original replication points and native-source visibility; the legacy summary does not replace them.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub replication: Option<Box<crate::telemetry::ReplicationSnapshot>>,
    /// Native shared-resource measurements. Missing means unavailable or not measured; size or fullness alone
    /// does not establish pressure, a query owner or a cause. Source coverage retains partial reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub resource_counters: Option<Vec<culprit_model::native_counters::NativeCounterSet>>,
}

impl From<crate::telemetry::StatementGrantSnapshot> for PressureNative {
    fn from(grants: crate::telemetry::StatementGrantSnapshot) -> Self {
        Self { grants: vec![grants], ..Default::default() }
    }
}

impl From<RetentionSnapshot> for PressureNative {
    fn from(retention: RetentionSnapshot) -> Self {
        Self { retention: Some(retention), ..Default::default() }
    }
}

impl std::ops::Deref for Pressure {
    type Target = culprit_model::resources::Pressure;

    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl std::ops::DerefMut for Pressure {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.base
    }
}
