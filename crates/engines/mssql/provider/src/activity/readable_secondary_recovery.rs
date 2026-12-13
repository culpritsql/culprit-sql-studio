pub(crate) use culprit_mssql_knowledge::activity::reads::held::readable_secondary_recovery::*;

use super::ActivityReader;
use crate::local_source::Context;
use culprit_model::Result;
use culprit_mssql_knowledge::replication::recovery::RecoveryRead;
use culprit_protocol::{CollectionStop, LocalResourceReadScope};

#[cfg(test)]
pub(crate) mod tests;
