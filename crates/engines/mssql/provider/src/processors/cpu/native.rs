pub(crate) use culprit_mssql_knowledge::resources::reads::processors::cpu::native::*;

use crate::{
    instance,
    read::{Parameter, ReadError},
    value::Rec,
};
use culprit_model::{ResetMarker, native_counters::NativeCounterSet};
use culprit_mssql_knowledge::resources::processor::{MAX_MSSQL_CPU_POOLS, MssqlCpuHistoryPoint, MssqlCpuPoolPoint};
use culprit_protocol::CollectionStop;
pub(crate) mod tests;
