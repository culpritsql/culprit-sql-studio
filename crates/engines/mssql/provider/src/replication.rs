#[cfg(test)]
use crate::read::{NativeRead, invalid_data};
#[cfg(test)]
use crate::{read::ReadError, value::Rec};
#[cfg(test)]
use culprit_model::{Coverage, Result};
pub(crate) use culprit_mssql_knowledge::replication::reads::*;
#[cfg(test)]
use culprit_mssql_knowledge::replication::samples::OwnedSample;
#[cfg(test)]
use culprit_mssql_knowledge::scan::areas::replication::{collect_from, record_application_result, record_local_role};
#[cfg(test)]
use culprit_protocol::CollectionStop;

#[cfg(test)]
pub(crate) mod authority;

#[cfg(test)]
pub(crate) mod azure_state;

#[cfg(test)]
pub(crate) mod hyperscale;

#[cfg(test)]
mod native;

#[cfg(test)]
mod selection;

#[cfg(test)]
pub(crate) mod tests;
