//! Row names, native clocks and visibility come from the same authorized catalog.
use crate::{
    catalog::{
        interpretation::scan::{CatalogScan, Index, Table},
        projection::{MssqlIndexExt, MssqlTableExt},
    },
    own_reports,
};
use culprit_check_kit::presentation::text::compact_label;
use culprit_model::{
    Engine, EngineId, Result, SourceOutcome, SourceState, catalog::IndexStat, coverage::sources,
    disclosure::SqlDisclosure, error_detail::DeliveryProblem, t,
};
use serde_json::{Value, json};

const MAX_COLUMNS: usize = 16;
const MAX_COLUMN_NAME: usize = 300;

pub struct NativeCatalog<'a> {
    sources: &'a [SourceOutcome],
}

struct CatalogSource {
    state: Option<SourceState>,
    qualification: Option<String>,
}

impl<'a> NativeCatalog<'a> {
    pub const fn new(sources: &'a [SourceOutcome]) -> Self {
        Self { sources }
    }

    pub fn open(snapshot_engine: &EngineId, sources: &'a [SourceOutcome], owner: Engine) -> Option<Self> {
        let id = owner.id();
        (id == crate::ID && snapshot_engine == &id).then_some(Self::new(sources))
    }

    pub fn columnstore_configuration(&self, index: &IndexStat, native: Option<&MssqlIndexExt>) -> Option<Value> {
        let configuration = native?
            .columnstore
            .as_ref()
            .filter(|value| value.is_for_index(&index.schema, &index.table, &index.name))?;
        let source = self.sources.iter().find(|source| source.source == sources::INDEXES);
        if source.is_some_and(|source| source.state == SourceState::Unavailable) {
            return None;
        }
        Some(json!({
            "source_state": source.map(|source| source.state),
            "native_table": configuration.table,
            "native_index_id": configuration.index_id,
            "table_modified_without_offset": configuration.table_modified_without_offset,
            "compression_delay_availability": configuration.compression_delay_availability,
            "compression_delay_minutes": configuration.compression_delay_minutes,
            "column_store_order_availability": configuration.column_store_order_availability,
            "data_clustering_availability": configuration.data_clustering_availability,
            "columns_total": configuration.columns.len(),
            "columns_shown": configuration.columns.len().min(MAX_COLUMNS),
            "columns": configuration.columns.iter().take(MAX_COLUMNS).map(|column| json!({
                "index_column_id": column.index_column_id,
                "column_id": column.column_id,
                "name": compact_label(&column.name, MAX_COLUMN_NAME),
                "column_store_order_ordinal": column.column_store_order_ordinal,
                "data_clustering_ordinal": column.data_clustering_ordinal,
            })).collect::<Vec<_>>(),
        }))
    }

    fn table_source(&self) -> Option<CatalogSource> {
        let source = self.sources.iter().find(|source| source.source == sources::TABLES);
        if source.is_some_and(|source| !matches!(source.state, SourceState::Collected | SourceState::Partial)) {
            return None;
        }
        let state = source.map(|source| source.state);
        let qualification = culprit_mssql_portable::reports::catalog::table_source_qualification(state);
        Some(CatalogSource { state, qualification })
    }

    pub fn table_configuration(&self, native: Option<&MssqlTableExt>) -> Option<Value> {
        let configuration = native?.storage_configuration.as_ref().filter(|value| value.is_valid())?;
        let source = self.table_source()?;
        Some(json!({
            "source_state": source.state,
            "memory_optimized": configuration.memory_optimized,
            "durability": configuration.durability,
            "durability_desc": configuration.durability_desc,
            "qualification": t!("view.table_storage.qualification"),
            "source_qualification": source.qualification,
        }))
    }

    pub fn change_data_capture(&self, native: Option<&MssqlTableExt>) -> Option<Value> {
        let source = self.table_source()?;
        Some(json!({
            "tracked_by_cdc": native.and_then(|m| m.tracked_by_cdc),
            "source_state": source.state,
            "source_qualification": source.qualification,
            "qualification": t!("view.table_cdc.qualification"),
        }))
    }
}

/// How one index is stored, from the catalog that the scan read.
pub fn index_configuration(
    scan: CatalogScan<'_>,
    index: Option<Index<'_>>,
    policy: SqlDisclosure,
) -> Result<Option<Value>> {
    let report = scan.indexes(index.into_iter())?;
    Ok(report.map(|report| own_reports::index_configuration::shown(&report, policy)))
}

/// How one table without a clustered index is stored.
pub fn heap_configuration(
    scan: CatalogScan<'_>,
    heap: Option<Table<'_>>,
    policy: SqlDisclosure,
) -> Result<Option<Value>> {
    let report = scan.heaps(heap.into_iter())?;
    Ok(report.map(|report| own_reports::index_configuration::shown(&report, policy)))
}

/// Recompute the selected table's typed section from its original catalog.
pub fn table_full_text(
    scan: CatalogScan<'_>,
    table: Option<Table<'_>>,
    policy: SqlDisclosure,
) -> Result<Option<Value>> {
    let Some(report) = scan.full_text(table.into_iter())? else {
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

pub fn table_temporal(scan: CatalogScan<'_>, table: Option<Table<'_>>, policy: SqlDisclosure) -> Result<Option<Value>> {
    let Some(report) = scan.temporal(table.into_iter())? else {
        return Ok(None);
    };
    let entry = report.entries.first().ok_or_else(|| DeliveryProblem::Integrity.error())?;
    let (source_reason, limitations) = report.disclosed_source_and_limitations(policy);
    Ok(Some(json!({
        "fields": entry.fields,
        "qualification": report.qualification,
        "source_state": report.source_state,
        "source_reason": source_reason,
        "limitations": limitations,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_mssql_portable::reports::catalog::{TableFullTextReport, TableTemporalReport};

    #[test]
    fn redacted_table_catalog_reports_preserve_custom_limitations_and_withhold_raw_source_reasons() {
        let redacted = SqlDisclosure::redacted(crate::test_support::engine());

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
