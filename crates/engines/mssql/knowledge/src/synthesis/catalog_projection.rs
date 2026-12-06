//! Project typed SQL Server retained catalog records and relational options into portable catalog rows.
use culprit_model::{
    LocalizedText, SourceId, SourceOutcome, SourceState,
    catalog::{CatalogExpression, ColumnInfo, IndexFilterFacts},
    message,
    plan::DefinitionPayload,
};
use culprit_mssql_portable::plan::MssqlObjectIdentity;

use crate::catalog::{
    columns::MssqlColumnDefinition, indexes::MssqlIndexSnapshot, partitions::MssqlPartitionBoundary,
    projection::MssqlIndexPresentation, triggers::MssqlDmlTrigger,
};

/// A retained table-storage option derived from a SQL Server trigger or partition boundary row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MssqlTableOption {
    pub parent: MssqlObjectIdentity,
    pub option: String,
}

/// Outcome of projecting a retained SQL Server partition boundary row into a table storage option.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartitionProjection {
    /// Non-leading index or empty boundary — valid and requires no table option.
    Skip,
    /// Boundary display expression was unavailable; catalog projection is partial.
    PartialCatalog,
    /// Boundary display value could not produce a valid storage option.
    Invalid,
    /// Valid storage option to attach to the parent table.
    Option(MssqlTableOption),
}

/// Outcome of projecting a retained SQL Server DML trigger row into a table storage option.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TriggerProjection {
    /// Event metadata incomplete; catalog projection is partial.
    PartialCatalog,
    /// Valid trigger with an optional table-storage option.
    Complete(Option<MssqlTableOption>),
}

/// Build the retained [`MssqlIndexPresentation`] for `index`, returning `None` if a filtered index
/// lacks its native SHA-256 fingerprint or available filter text.
pub fn project_index_presentation(index: &MssqlIndexSnapshot) -> Option<MssqlIndexPresentation> {
    let (filter, filter_facts) = match &index.filter {
        None => (None, None),
        Some(CatalogExpression {
            native_sha256: Some(fingerprint),
            payload: DefinitionPayload::Available { text, .. },
        }) => (
            Some(text.clone()),
            Some(IndexFilterFacts {
                fingerprint: fingerprint.as_str().to_owned(),
                matching_queries: vec![],
                equalities: None,
            }),
        ),
        Some(_) => return None,
    };
    Some(MssqlIndexPresentation { filter, filter_facts, last_read: None })
}

/// Project a retained SQL Server column definition, refusing unavailable default expressions.
pub fn project_column_info(column: &MssqlColumnDefinition) -> Option<ColumnInfo> {
    let default = match &column.default {
        None => None,
        Some(CatalogExpression { payload: DefinitionPayload::Available { text, .. }, .. }) => Some(text.clone()),
        Some(_) => return None,
    };
    Some(column.clone().into_column_info(default))
}

/// Project a retained SQL Server DML trigger into a table storage option.
pub fn project_trigger_option(trigger: &MssqlDmlTrigger) -> TriggerProjection {
    if !trigger.event_metadata_complete() {
        return TriggerProjection::PartialCatalog;
    }
    let option =
        trigger.table_storage_option().map(|option| MssqlTableOption { parent: trigger.parent.clone(), option });
    TriggerProjection::Complete(option)
}

/// Project a retained SQL Server partition boundary into a table storage option.
pub fn project_partition_option(boundary: &MssqlPartitionBoundary) -> PartitionProjection {
    if boundary.index_id > 1 || boundary.boundary_id.is_none() {
        return PartitionProjection::Skip;
    }
    let Some(CatalogExpression { payload: DefinitionPayload::Available { text, .. }, .. }) = &boundary.display_value
    else {
        return PartitionProjection::PartialCatalog;
    };
    let Some(option) = boundary.display_storage_option(Some(text)) else {
        return PartitionProjection::Invalid;
    };
    PartitionProjection::Option(MssqlTableOption { parent: boundary.table.clone(), option })
}

/// Assemble the combined `constraints` source outcome from SQL Server's retained foreign-key and
/// check-constraint coverage.
pub fn constraints_source_outcome(assessed: bool, constraints_empty: bool) -> SourceOutcome {
    SourceOutcome {
        source: SourceId::parse(crate::read_sources::catalog::CONSTRAINTS.id).expect("a valid source identifier"),
        state: if !assessed {
            SourceState::Partial
        } else if constraints_empty {
            SourceState::Empty
        } else {
            SourceState::Collected
        },
        reason: (!assessed).then(|| LocalizedText::new(message!("view.synthesis.context.constraint_scope"))),
    }
}

#[cfg(test)]
mod tests {
    use super::constraints_source_outcome;
    use culprit_model::SourceState;

    #[test]
    fn constraints_outcome_reflects_partial_empty_and_collected_states() {
        let partial = constraints_source_outcome(false, true);
        assert_eq!(partial.state, SourceState::Partial);
        assert!(partial.reason.is_some());

        let empty = constraints_source_outcome(true, true);
        assert_eq!(empty.state, SourceState::Empty);
        assert!(empty.reason.is_none());

        let collected = constraints_source_outcome(true, false);
        assert_eq!(collected.state, SourceState::Collected);
        assert!(collected.reason.is_none());
    }
}
