pub(crate) use culprit_mssql_knowledge::deadlock_history::reads::*;

#[cfg(test)]
pub(crate) mod native;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod system_health;
#[cfg(test)]
use crate::read::invalid_data;
#[cfg(test)]
use culprit_model::{MeasurementScope, Result};

#[cfg(test)]
mod native_tests;
