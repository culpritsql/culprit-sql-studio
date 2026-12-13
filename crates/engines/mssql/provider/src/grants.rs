#[cfg(test)]
use crate::{
    cached_statements::{MAX_HASH_SELECTORS, bind_hashes},
    read::{Parameter, ReadError},
};
#[cfg(test)]
use culprit_model::Result;
pub(crate) use culprit_mssql_knowledge::plan_cache::reads::grants::*;
#[cfg(test)]
use culprit_mssql_knowledge::scan::areas::grants::{collect_application, collect_from};
#[cfg(test)]
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};

#[cfg(test)]
use culprit_mssql_knowledge::plan_cache::grants::StatementGrantStatistics;

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod native_tests;
