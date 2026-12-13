//! Row names, native clocks and visibility come from the same authorized catalog.
use crate::presentation::text::compact_label;
use culprit_core::{IndexStat, SnapshotDraft, TableStat};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{ResolvedEngine, coverage::SourceState, error::Result, t};
use culprit_mssql_portable::reports::catalog::TableFullTextEntry;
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
    pub fn from_snapshot(snapshot: &'a SnapshotDraft, owner: ResolvedEngine) -> Option<Self> {
        let id = owner.id();
        (id == engine_ids::MSSQL && snapshot.server.engine == id).then_some(Self { snapshot })
    }

    pub fn columnstore_configuration(&self, index: &IndexStat) -> Option<Value> {
        let configuration = index
            .mssql
            .as_ref()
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
        let qualification = match state {
            Some(SourceState::Partial) => Some(t!("view.table_catalog.partial")),
            None => Some(t!("view.table_catalog.unknown_source")),
            _ => None,
        };
        Some(CatalogSource { state, qualification })
    }

    pub fn table_configuration(&self, table: &TableStat) -> Option<Value> {
        let configuration =
            table.mssql.as_ref().and_then(|m| m.storage_configuration.as_ref()).filter(|value| value.is_valid())?;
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
            "tracked_by_cdc":table.mssql.as_ref().and_then(|m| m.tracked_by_cdc),
            "source_state":source.state,
            "source_qualification":source.qualification,
            "qualification":t!("view.table_cdc.qualification"),
        }))
    }
}

/// Recompute the selected table's typed section from its original catalog.
pub fn table_full_text(
    snapshot: &SnapshotDraft,
    table: &TableStat,
    policy: culprit_model::disclosure::SqlDisclosure,
) -> Result<Option<Value>> {
    let Some(report) =
        culprit_core::analysis::table_catalog::full_text_for_tables(snapshot, std::slice::from_ref(table))?
    else {
        return Ok(None);
    };
    let entry = report.entries.first().ok_or_else(|| DeliveryProblem::Integrity.error())?;
    let mut value = full_text_fields(entry);
    // `source_reason` carries driver/engine error text (ProseSource::Engine): withhold on redacted paths.
    // `limitations` are derived from zero-argument product catalog messages on `source_state`/`read_complete`.
    let source_reason = if policy.allows_original() { report.source_reason } else { None };
    let limitations = if policy.allows_original() {
        report.limitations
    } else {
        let mut safe = Vec::new();
        if report.source_state.is_none() {
            safe.push(t!("view.table_full_text.limit.source_unknown"));
        }
        if report.source_state == Some(SourceState::Partial) {
            safe.push(t!("view.table_full_text.limit.partial"));
        }
        if report.read_complete == Some(false) {
            safe.push(t!("view.table_full_text.limit.read"));
        }
        safe
    };
    value["source_state"] = json!(report.source_state);
    value["source_reason"] = json!(source_reason);
    value["limitations"] = json!(limitations);
    Ok(Some(value))
}

pub(crate) fn full_text_fields(entry: &TableFullTextEntry) -> Value {
    json!({
        "summary":entry.summary,"metrics":entry.metrics,"qualification":entry.qualification,"verify":entry.verify,
    })
}

pub fn table_temporal(
    snapshot: &SnapshotDraft,
    table: &TableStat,
    policy: culprit_model::disclosure::SqlDisclosure,
) -> Result<Option<Value>> {
    let Some(report) =
        culprit_core::analysis::table_catalog::temporal_for_tables(snapshot, std::slice::from_ref(table))?
    else {
        return Ok(None);
    };
    let entry = report.entries.first().ok_or_else(|| DeliveryProblem::Integrity.error())?;
    let source_reason = if policy.allows_original() { report.source_reason } else { None };
    let limitations = if policy.allows_original() {
        report.limitations
    } else {
        let mut safe = vec![t!("view.table_temporal.limit.history")];
        if report.source_state.is_none() {
            safe.push(t!("view.table_catalog.unknown_source"));
        }
        if report.source_state == Some(SourceState::Partial) {
            safe.push(t!("view.table_catalog.partial"));
        }
        if report.read_complete == Some(false) {
            safe.push(t!("view.table_temporal.limit.read"));
        }
        safe
    };
    Ok(Some(json!({
        "fields":entry.fields,"qualification":report.qualification,
        "source_state":report.source_state,"source_reason":source_reason,"limitations":limitations,
    })))
}
