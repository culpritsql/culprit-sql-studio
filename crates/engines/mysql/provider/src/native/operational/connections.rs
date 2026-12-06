//! One bounded SHOW read reuses the retained operational decoder; unavailable variables are never invented.
use crate::{
    native::invalid,
    read::QueryRead,
    vars::{self, VariableSet},
};
use culprit_model::{Result, native_counters::NativeCounterSet};
use culprit_mysql_knowledge::operations::{STATUS, status_counter_set};
use std::collections::BTreeSet;

/// Global instance counters, independent of Performance Schema consumers. FLUSH STATUS can reset these
/// independently of process uptime; no startup age or selected database owns their values.
/// https://dev.mysql.com/doc/refman/8.4/en/server-status-variables.html
/// https://mariadb.com/docs/server/server-management/variables-and-modes/server-status-variables
pub(crate) async fn read(reader: &mut impl QueryRead) -> Result<Vec<NativeCounterSet>> {
    let names =
        STATUS.iter().filter(|spec| spec.connection_outcome.is_some()).map(|spec| spec.name).collect::<Vec<_>>();
    let rows = vars::records(reader, VariableSet::Status, &names).await?;
    let mut seen = BTreeSet::new();
    rows.iter()
        .map(|row| {
            let name = super::text(row, "variable_name")?;
            if !names.iter().any(|expected| expected.eq_ignore_ascii_case(&name))
                || !seen.insert(name.to_ascii_lowercase())
            {
                return Err(invalid());
            }
            status_counter_set(row, None)
        })
        .collect()
}

#[cfg(test)]
mod tests;
