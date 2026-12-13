pub(crate) use culprit_mssql_knowledge::activity::reads::waits::{MAX_WAIT_TYPES, Scope, read};
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::activity::waits::{activity_wait_class, is_lock_wait_type, wait_type_category};
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::activity::waits::{categories, deltas, totals};

#[cfg(test)]
pub(crate) mod tests;
