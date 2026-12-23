#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::resources::reads::schedulers::*;

#[cfg(test)]
use crate::read::ReadError;
#[cfg(test)]
use culprit_model::native_counters::NativeCounterSet;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_mssql_knowledge::resources::schedulers::MSSQL_SCHEDULER_FIELDS;
#[cfg(test)]
use culprit_protocol::CollectionStop;
#[cfg(test)]
use std::collections::BTreeSet;
#[cfg(test)]
mod native_tests;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) fn fixture_columns() -> Vec<crate::value::Rec> {
    culprit_mssql_knowledge::catalog::reads::native_counter_fields::fixture::all_columns(MSSQL_SCHEDULER_FIELDS)
}
