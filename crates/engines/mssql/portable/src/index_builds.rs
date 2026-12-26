//! What SQL Server's list of indexes leaves out: an index that somebody is still building, and an operation that hasn't
//! ended, which makes the server refuse every other change of the table's indexes.

use culprit_model::{
    IndexStep, ServerPolicyInput, UnfinishedIndexOperation, format,
    i18n::{Message, MessageValue},
    message,
};

/// Every index that somebody is building: it has counters already, and no storage yet. A right on the database is enough
/// to see that. The server keeps some tables of its own that always look like this. It has no literals, so that a shared
/// copy, which hides those, shows it as it is.
const RUNNING_BUILDS: &str = "SELECT OBJECT_NAME(s.object_id) AS on_table, s.index_id \
FROM sys.dm_db_index_operational_stats(DB_ID(), NULL, NULL, NULL) AS s \
WHERE NOT EXISTS (SELECT * FROM sys.internal_tables AS i WHERE i.object_id = s.object_id) AND NOT EXISTS \
(SELECT * FROM sys.dm_db_partition_stats AS p WHERE p.object_id = s.object_id AND p.index_id = s.index_id);";

/// How to see whether somebody is building an index, or rebuilding a disabled one.
pub fn look_for_a_build() -> Message {
    message!("core.engines.mssql.look_for_a_build", sql = RUNNING_BUILDS)
}

pub fn before_an_index_change(_: ServerPolicyInput<'_>, step: IndexStep<'_>) -> Option<Message> {
    match step {
        IndexStep::Create | IndexStep::Rebuild => Some(look_for_a_build()),
        IndexStep::Change { schema, table, unfinished } => unfinished_operation(schema, table, unfinished),
        // A build that fails leaves nothing behind.
        IndexStep::DropInvalid { .. } => None,
    }
}

fn unfinished_operation(schema: &str, table: &str, operation: &UnfinishedIndexOperation) -> Option<Message> {
    let quoted = |name| crate::GRAMMAR.quote_strict(name).ok();
    let on = format!("{} ON {}.{}", quoted(&operation.index)?, quoted(schema)?, quoted(table)?);
    Some(message!(
        "core.engines.mssql.unfinished_index_operation",
        index = &operation.index,
        table = format!("{schema}.{table}"),
        paused = MessageValue::keyword(if operation.paused { "yes" } else { "no" }),
        at = format::short_when_value(&operation.started_at),
        done = MessageValue::Percent(f64::from(operation.percent_done) / 100.0),
        on = on
    ))
}

#[cfg(test)]
mod tests;
