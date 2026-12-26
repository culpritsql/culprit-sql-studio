//! Row names, native clocks and visibility come from the same authorized catalog.
use crate::presentation::text::compact_label;
use culprit_core::{IndexStat, SnapshotDraft, TableStat};
use culprit_model::{Engine, coverage::SourceState, error::Result, t};
use culprit_model::{disclosure::SqlDisclosure, error_detail::DeliveryProblem};
use culprit_mssql::own_reports;
use culprit_portable_roster::engine_ids;
use serde_json::{Value, json};

const MAX_COLUMNS: usize = 16;
const MAX_COLUMN_NAME: usize = 300;

pub struct NativeCatalog<'a> {
    snapshot: &'a SnapshotDraft,
}

struct CatalogSource {
    state: Option<SourceState>,
    qualification: Option<String>,
}

impl<'a> NativeCatalog<'a> {
    pub fn from_snapshot(snapshot: &'a SnapshotDraft, owner: Engine) -> Option<Self> {
        let id = owner.id();
        (id == engine_ids::MSSQL && snapshot.server.engine == id).then_some(Self { snapshot })
    }

    pub fn columnstore_configuration(&self, index: &IndexStat) -> Option<Value> {
        let configuration = index
            .mssql()
            .and_then(|m| m.columnstore.as_ref())
            .filter(|value| value.is_for_index(&index.schema, &index.table, &index.name))?;
        let source =
            self.snapshot.sources.iter().find(|source| source.source == culprit_model::coverage::sources::INDEXES);
        if source.is_some_and(|source| source.state == SourceState::Unavailable) {
            return None;
        }
        Some(json!({
            "source_state":source.map(|source|source.state),
            "native_table":configuration.table,
            "native_index_id":configuration.index_id,
            "table_modified_without_offset":configuration.table_modified_without_offset,
            "compression_delay_availability":configuration.compression_delay_availability,
            "compression_delay_minutes":configuration.compression_delay_minutes,
            "column_store_order_availability":configuration.column_store_order_availability,
            "data_clustering_availability":configuration.data_clustering_availability,
            "columns_total":configuration.columns.len(),
            "columns_shown":configuration.columns.len().min(MAX_COLUMNS),
            "columns":configuration.columns.iter().take(MAX_COLUMNS).map(|column|json!({
                "index_column_id":column.index_column_id,"column_id":column.column_id,"name":compact_label(&column.name, MAX_COLUMN_NAME),
                "column_store_order_ordinal":column.column_store_order_ordinal,"data_clustering_ordinal":column.data_clustering_ordinal,
            })).collect::<Vec<_>>(),
        }))
    }

    fn table_source(&self) -> Option<CatalogSource> {
        let source =
            self.snapshot.sources.iter().find(|source| source.source == culprit_model::coverage::sources::TABLES);
        if source.is_some_and(|source| !matches!(source.state, SourceState::Collected | SourceState::Partial)) {
            return None;
        }
        let state = source.map(|source| source.state);
        let qualification = culprit_mssql_portable::reports::catalog::table_source_qualification(state);
        Some(CatalogSource { state, qualification })
    }

    pub fn table_configuration(&self, table: &TableStat) -> Option<Value> {
        let configuration =
            table.mssql().and_then(|m| m.storage_configuration.as_ref()).filter(|value| value.is_valid())?;
        let source = self.table_source()?;
        Some(json!({
            "source_state":source.state,
            "memory_optimized":configuration.memory_optimized,
            "durability":configuration.durability,
            "durability_desc":configuration.durability_desc,
            "qualification":t!("view.table_storage.qualification"),
            "source_qualification":source.qualification,
        }))
    }

    pub fn change_data_capture(&self, table: &TableStat) -> Option<Value> {
        let source = self.table_source()?;
        Some(json!({
            "tracked_by_cdc":table.mssql().and_then(|m| m.tracked_by_cdc),
            "source_state":source.state,
            "source_qualification":source.qualification,
            "qualification":t!("view.table_cdc.qualification"),
        }))
    }
}

/// How one index is stored, from the catalog that the scan read.
pub fn index_configuration(
    snapshot: &SnapshotDraft,
    index: &IndexStat,
    policy: SqlDisclosure,
) -> Result<Option<Value>> {
    let report = culprit_core::analysis::table_catalog::explain_index(snapshot, index)?;
    Ok(report.map(|report| own_reports::index_configuration::shown(&report, policy)))
}

/// How one table without a clustered index is stored.
pub fn heap_configuration(snapshot: &SnapshotDraft, heap: &TableStat, policy: SqlDisclosure) -> Result<Option<Value>> {
    let report = culprit_core::analysis::table_catalog::explain_heap(snapshot, heap)?;
    Ok(report.map(|report| own_reports::index_configuration::shown(&report, policy)))
}

/// Recompute the selected table's typed section from its original catalog.
pub fn table_full_text(snapshot: &SnapshotDraft, table: &TableStat, policy: SqlDisclosure) -> Result<Option<Value>> {
    let Some(report) =
        culprit_core::analysis::table_catalog::full_text_for_tables(snapshot, std::slice::from_ref(table))?
    else {
        return Ok(None);
    };
    let entry = report.entries.first().ok_or_else(|| DeliveryProblem::Integrity.error())?;
    let mut value = own_reports::table_full_text::table_fields(entry);
    let (source_reason, limitations) = report.disclosed_source_and_limitations(policy);
    value["source_state"] = json!(report.source_state);
    value["source_reason"] = json!(source_reason);
    value["limitations"] = json!(limitations);
    Ok(Some(value))
}

pub fn table_temporal(snapshot: &SnapshotDraft, table: &TableStat, policy: SqlDisclosure) -> Result<Option<Value>> {
    let Some(report) =
        culprit_core::analysis::table_catalog::temporal_for_tables(snapshot, std::slice::from_ref(table))?
    else {
        return Ok(None);
    };
    let entry = report.entries.first().ok_or_else(|| DeliveryProblem::Integrity.error())?;
    let (source_reason, limitations) = report.disclosed_source_and_limitations(policy);
    Ok(Some(json!({
        "fields":entry.fields,"qualification":report.qualification,
        "source_state":report.source_state,"source_reason":source_reason,"limitations":limitations,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_mssql_portable::reports::catalog::{TableFullTextReport, TableTemporalReport};

    #[test]
    fn redacted_table_catalog_reports_preserve_custom_limitations_and_withhold_raw_source_reasons() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&engine_ids::MSSQL).unwrap();
        let redacted = SqlDisclosure::redacted(owner);

        let text =
            |s: &str| culprit_model::i18n::ReportText::from(culprit_model::i18n::Message::Text { text: s.into() });

        let full_text = TableFullTextReport {
            title: text("Full-text"),
            summary: "Summary".into(),
            source_state: Some(SourceState::Partial),
            source_reason: Some(text("driver error secret")),
            read_complete: Some(false),
            native_rows: None,
            observed_rows: 0,
            observed_from: None,
            observed_until: None,
            limitations: vec!["custom knowledge limitation".into()],
            entries: vec![],
        };
        let (reason, limits) = full_text.disclosed_source_and_limitations(redacted);
        assert_eq!(reason, None);
        assert!(limits.iter().any(|item| item == "…"), "custom limitation projected via policy.opaque: {limits:?}");
        assert!(limits.contains(&t!("view.table_full_text.limit.partial")));
        assert!(limits.contains(&t!("view.table_full_text.limit.read")));

        let temporal = TableTemporalReport {
            title: text("Temporal"),
            summary: "Summary".into(),
            qualification: "qual".into(),
            source_state: None,
            source_reason: Some(text("driver error secret")),
            read_complete: Some(false),
            native_rows: None,
            observed_rows: 0,
            observed_from: None,
            observed_until: None,
            limitations: vec!["custom temporal limitation".into()],
            entries: vec![],
        };
        let (reason, limits) = temporal.disclosed_source_and_limitations(redacted);
        assert_eq!(reason, None);
        assert!(limits.iter().any(|item| item == "…"), "custom limitation projected via policy.opaque: {limits:?}");
        assert!(limits.contains(&t!("view.table_temporal.limit.history")));
        assert!(limits.contains(&t!("view.table_catalog.unknown_source")));
        assert!(limits.contains(&t!("view.table_temporal.limit.read")));
    }
}
