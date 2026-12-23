//! The tests of the Extended Events read and of the scan that shares it.
#[cfg(test)]
use crate::sources;
#[cfg(test)]
use crate::{
    database_identity,
    read::{Parameter, ReadError},
};
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::native_failures::reads::*;
#[cfg(test)]
use culprit_mssql_knowledge::scan::areas::native_failures::collect_from;
#[cfg(test)]
use culprit_protocol::CollectionStop;

#[cfg(test)]
use culprit_model::{Error, ErrorCode};

#[cfg(test)]
pub(crate) mod tests;
