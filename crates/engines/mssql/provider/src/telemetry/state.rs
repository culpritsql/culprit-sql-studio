//! What a server, a database or a pool reports about its current state, read from scripted servers.
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(super) mod pool_operational;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use pool_operational::pool_operational_fixture;

#[cfg(test)]
use super::{point, subject};
#[cfg(test)]
use crate::{
    SourceReadMetrics,
    read::{ReadError, ReadSession},
};
#[cfg(test)]
use culprit_model::resources::FileScope;
#[cfg(test)]
use culprit_model::time::canonical_time;
#[cfg(test)]
use culprit_model::wire_leaves::valid_digest;
#[cfg(test)]
use culprit_model::{
    EngineId, Error, ErrorCode, FileKind, MeasurementScope, NativeIdentity, ResetMarker, Result,
    SharedResourceIdentity, SharedResourceKind, SourceState, StateSourceCoverage,
};
#[cfg(test)]
use culprit_mssql_knowledge::{
    catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
    operations::current::{OperationalFrame, OperationalPopulation},
    resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
};
#[cfg(test)]
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget, NativeReadContext, SourcePartition,
    SourceShutdown,
};
#[cfg(test)]
use culprit_read::NativeFrozenCapture;
#[cfg(test)]
use std::sync::Arc;

#[cfg(test)]
pub(super) mod database_counters;
#[cfg(test)]
mod fixtures;
#[cfg(test)]
use fixtures::{NativeOperational, native_budget, operational};
#[cfg(test)]
pub(super) mod local_operational;
#[cfg(test)]
pub(super) mod memory_failure_tests;
#[cfg(test)]
pub(super) mod numa_node_tests;
#[cfg(test)]
pub(super) mod pool_current;
#[cfg(test)]
pub(super) mod process_cpu;
#[cfg(test)]
pub(super) mod settings;
#[cfg(test)]
pub(super) mod shared_tests;
#[cfg(test)]
pub(super) mod suspect_pages;
#[cfg(test)]
pub(super) mod tests;
#[cfg(test)]
pub(super) mod wait_counters;
