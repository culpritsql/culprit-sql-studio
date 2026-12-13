pub(crate) use culprit_mssql_knowledge::activity::reads::held::tempdb::*;

use super::ActivityReader;
#[cfg(feature = "native-test-support")]
use crate::read::{NativeRead, Parameter, optional_counter};
use crate::value::Rec;
#[cfg(feature = "native-test-support")]
use culprit_mssql_knowledge::request_work::task_space::NativeTaskSpace as TaskSpaceObservation;
use culprit_mssql_knowledge::request_work::task_space::TaskRequestContext;
#[cfg(test)]
use culprit_protocol::CollectionStop;
#[cfg(feature = "native-test-support")]
use std::collections::BTreeMap;

#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::activity::TASK_SPACE_PERMISSION;

#[cfg(feature = "native-test-support")]
mod native_tests;

#[cfg(feature = "native-test-support")]
pub use native_tests::{
    qualification::{TaskSpaceReceipts, run_task_space_cost_matrix},
    with_task_space_fixture,
};

#[cfg(test)]
pub(crate) mod tests;
