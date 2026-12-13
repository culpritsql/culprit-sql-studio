//! Driver bindings and fixtures for declared resource reads.
mod admission;
#[cfg(test)]
mod instance_admission;
pub(crate) mod managed_instance;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod pool;
#[cfg(test)]
use crate::read::Parameter;
#[cfg(test)]
use crate::read::ReadError;
pub(crate) use admission::admit_resources;
#[cfg(test)]
use culprit_model::resources::DataIoAccounting;
pub(crate) use culprit_mssql_knowledge::resources::reads::history::*;
pub(crate) use culprit_mssql_knowledge::resources::reads::instance_admission::admit_instance_resources;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::resources::reads::instance_admission::{
    InstancePressurePoint, read_instance_pressure,
};
#[cfg(test)]
use culprit_mssql_knowledge::resources::reads::{latest, sql};
#[cfg(test)]
use culprit_mssql_knowledge::scan::resources::snapshot_from;
#[cfg(test)]
use culprit_protocol::{CollectionStop, SourceShutdown};
#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod test_support;
