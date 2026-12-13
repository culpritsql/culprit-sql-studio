use crate::read::ReadError;
use culprit_model::Coverage;
pub(crate) use culprit_mssql_knowledge::operations::reads::version_store::*;
use culprit_mssql_knowledge::scan::areas::version_store::application_with;
use culprit_protocol::CollectionStop;

use culprit_model::{
    MeasurementScope,
    measurement::CounterUnit,
    native_counters::{CounterNature, NativeCounterSample},
};

pub(crate) mod persistent;

pub(crate) mod tests;
