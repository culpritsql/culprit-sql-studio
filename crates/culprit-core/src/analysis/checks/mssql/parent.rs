//! Current table-only candidates cannot borrow an indexed view or an unknown catalog subject.

use crate::analysis::checks::indexes::*;
use culprit_model::EngineId;

#[cfg(test)]
pub(crate) fn permits_table_index_advice(snapshot: &Snapshot, schema: &str, name: &str) -> bool {
    permits_table_index_advice_in(snapshot, snapshot.server.engine.clone(), schema, name)
}

pub(crate) fn permits_table_index_advice_in(snapshot: &Snapshot, engine: EngineId, schema: &str, name: &str) -> bool {
    if engine != culprit_portable_roster::engine_ids::MSSQL {
        return true;
    }
    let table_source_unreadable = snapshot.sources.iter().any(|source| {
        source.source == culprit_model::coverage::sources::TABLES
            && matches!(
                source.state,
                culprit_model::coverage::SourceState::Unavailable | culprit_model::coverage::SourceState::NotApplicable
            )
    });
    let matches = |parent_schema: &str, parent_name: &str| {
        parent_schema.eq_ignore_ascii_case(schema) && parent_name.eq_ignore_ascii_case(name)
    };
    culprit_mssql::optimizer_requests::permits_table_advice(
        table_source_unreadable,
        || {
            crate::facts::mssql::indexed_views(snapshot).is_some_and(|catalog| {
                !catalog.is_valid()
                    || matches!(
                        catalog.source.state,
                        culprit_model::coverage::SourceState::Unavailable
                            | culprit_model::coverage::SourceState::NotApplicable
                    )
                    || catalog.indexes.iter().any(|index| matches(&index.parent_schema, &index.parent_name))
            })
        },
        || snapshot.tables.iter().filter(|table| matches(&table.schema, &table.name)).count(),
    )
}
