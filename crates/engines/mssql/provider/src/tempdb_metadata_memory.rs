pub(crate) use culprit_mssql_knowledge::resources::reads::tempdb_metadata_memory::*;

#[cfg(test)]
use crate::{
    instance,
    read::{Parameter, ReadError},
    value::Rec,
};
#[cfg(test)]
use culprit_model::{ErrorCode, MeasurementScope};
#[cfg(test)]
use culprit_protocol::CollectionStop;
#[cfg(test)]
pub(crate) mod tests;
