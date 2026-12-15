//! SQL Server catalog records shared by interpretation and presentation.
use crate::plan::MssqlCatalogIndexColumn;
use crate::plan::MssqlObjectIdentity;
use culprit_model::Metric;
use culprit_model::SourceOutcome;
use culprit_model::SourceState;
use culprit_model::StateSourceCoverage;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct DatabasePropertyField {
    pub key: String,
    pub label: String,
    pub value: Option<String>,
    pub native_code: Option<String>,
    pub native_description: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct DatabasePropertiesReport<Target, ObservationContext> {
    pub target: Option<Target>,
    pub context: Option<ObservationContext>,
    pub native_source: Option<StateSourceCoverage>,
    pub source_state: Option<SourceState>,
    pub read_complete: Option<bool>,
    pub observation_key: Option<String>,
    pub observed_at: Option<String>,
    pub native_database_id: Option<String>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub fields: Vec<DatabasePropertyField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IndexConfigurationField {
    pub key: String,
    pub label: String,
    pub text: String,
    pub availability: MssqlCatalogAvailability,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PartitionConfigurationEntry {
    pub partition_id: String,
    pub partition_number: u32,
    pub hobt_id: String,
    pub fields: Vec<IndexConfigurationField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IndexConfigurationReport<Dataset, Context> {
    /// Unknown for an explicitly withdrawn original. A current scan never supplies its missing scope.
    pub dataset: Option<Dataset>,
    /// Authenticated originals retain this context independently of the current scan. Ordinary scan fields have none.
    pub context: Option<Context>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub qualification: String,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub read_complete: Option<bool>,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub entries: Vec<IndexConfigurationEntry>,
    pub limitations: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IndexConfigurationEntry {
    pub observation_key: Option<String>,
    pub parent_kind: MssqlIndexParentKind,
    pub parent_object: MssqlObjectIdentity,
    pub parent_schema: String,
    pub parent_name: String,
    pub parent_modified_without_offset: String,
    pub index_id: u32,
    pub index_name: Option<String>,
    pub type_code: u32,
    pub fields: Vec<IndexConfigurationField>,
    pub partition_identity_availability: MssqlCatalogAvailability,
    pub partitions_complete: bool,
    pub retained_partitions: u32,
    pub presented_partitions: u32,
    pub partitions_limited: bool,
    pub partitions: Vec<PartitionConfigurationEntry>,
    pub limitations: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum MssqlIndexParentKind {
    Table,
    IndexedView,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IndexedViewIndexEntry {
    pub observation_key: Option<String>,
    pub parent_object: MssqlObjectIdentity,
    pub parent_schema: String,
    pub parent_name: String,
    pub parent_modified_without_offset: String,
    pub index_id: u32,
    pub index_name: String,
    pub type_code: u32,
    pub native_type: String,
    pub unique: bool,
    pub disabled: bool,
    pub reserved_bytes: Option<String>,
    pub native_columns: u32,
    pub columns_limited: bool,
    pub columns: Vec<MssqlCatalogIndexColumn>,
    pub usage: MssqlIndexUsage,
    pub configuration: Option<Box<IndexConfigurationEntry>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IndexedViewsReport<NativeContext> {
    /// A current scan has no authenticated original context; it cannot supply one by matching names.
    pub context: Option<NativeContext>,
    pub source: SourceOutcome,
    pub read_complete: Option<bool>,
    /// Combined native Indexes rows, including table indexes. Unknown after refused acquisition.
    pub native_index_rows: Option<u32>,
    pub observed_index_rows: u32,
    pub observed_view_indexes: u32,
    pub entries_limited: bool,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub qualification: String,
    pub entries: Vec<IndexedViewIndexEntry>,
    pub limitations: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct MssqlIndexUsageCounters {
    pub row_present: bool,
    pub user_seeks: Option<String>,
    pub user_scans: Option<String>,
    pub user_lookups: Option<String>,
    /// Update operations, not rows modified.
    pub user_updates: Option<String>,
    pub last_user_seek_without_offset: Option<String>,
    pub last_user_scan_without_offset: Option<String>,
    pub last_user_lookup_without_offset: Option<String>,
    pub last_user_update_without_offset: Option<String>,
    pub reset: culprit_model::ResetMarker,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum MssqlIndexUsage {
    NotCollected,
    NotApplicable,
    Observed(Box<MssqlIndexUsageCounters>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct TableFullTextEntry {
    pub schema: String,
    pub table: String,
    /// Present only for an original native Operational row, not a reconstructed scan position.
    pub observation_key: Option<String>,
    pub summary: String,
    pub metrics: Vec<Metric>,
    pub qualification: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct TableFullTextReport {
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub observed_from: Option<String>,
    pub observed_until: Option<String>,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub read_complete: Option<bool>,
    pub entries: Vec<TableFullTextEntry>,
    pub limitations: Vec<String>,
}

#[cfg(feature = "native-profile")]
impl TableFullTextReport {
    /// Canonical catalog-state limitation strings for a full-text table report.
    pub fn state_limitations(source_state: Option<SourceState>, read_complete: Option<bool>) -> Vec<String> {
        let mut limitations = Vec::new();
        if source_state.is_none() {
            limitations.push(culprit_model::t!("view.table_full_text.limit.source_unknown"));
        }
        if source_state == Some(SourceState::Partial) {
            limitations.push(culprit_model::t!("view.table_full_text.limit.partial"));
        }
        if read_complete == Some(false) {
            limitations.push(culprit_model::t!("view.table_full_text.limit.read"));
        }
        limitations
    }

    /// Project `(source_reason, limitations)` for disclosure without discarding Knowledge's `limitations` list.
    pub fn disclosed_source_and_limitations(
        &self,
        policy: culprit_model::disclosure::SqlDisclosure,
    ) -> (Option<culprit_model::i18n::ReportText>, Vec<String>) {
        if policy.allows_original() {
            (self.source_reason.clone(), self.limitations.clone())
        } else {
            let known = Self::state_limitations(self.source_state, self.read_complete);
            let mut limitations: Vec<String> = self
                .limitations
                .iter()
                .map(|text| if known.contains(text) { text.clone() } else { policy.opaque(text).to_owned() })
                .collect();
            for item in known {
                if !limitations.contains(&item) {
                    limitations.push(item);
                }
            }
            (None, limitations)
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct TableTemporalField {
    pub key: String,
    pub label: String,
    pub text: String,
    pub availability: MssqlCatalogAvailability,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct TableTemporalEntry {
    pub schema: String,
    pub table: String,
    pub observation_key: Option<String>,
    pub fields: Vec<TableTemporalField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct TableTemporalReport {
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub observed_from: Option<String>,
    pub observed_until: Option<String>,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub read_complete: Option<bool>,
    pub qualification: String,
    pub entries: Vec<TableTemporalEntry>,
    pub limitations: Vec<String>,
}

#[cfg(feature = "native-profile")]
impl TableTemporalReport {
    /// Canonical catalog-state limitation strings for a temporal table report.
    pub fn state_limitations(source_state: Option<SourceState>, read_complete: Option<bool>) -> Vec<String> {
        let mut limitations = vec![culprit_model::t!("view.table_temporal.limit.history")];
        if let Some(qualification) = table_source_qualification(source_state) {
            limitations.push(qualification);
        }
        if read_complete == Some(false) {
            limitations.push(culprit_model::t!("view.table_temporal.limit.read"));
        }
        limitations
    }

    /// Project `(source_reason, limitations)` for disclosure without discarding Knowledge's `limitations` list.
    pub fn disclosed_source_and_limitations(
        &self,
        policy: culprit_model::disclosure::SqlDisclosure,
    ) -> (Option<culprit_model::i18n::ReportText>, Vec<String>) {
        if policy.allows_original() {
            (self.source_reason.clone(), self.limitations.clone())
        } else {
            let known = Self::state_limitations(self.source_state, self.read_complete);
            let mut limitations: Vec<String> = self
                .limitations
                .iter()
                .map(|text| if known.contains(text) { text.clone() } else { policy.opaque(text).to_owned() })
                .collect();
            for item in known {
                if !limitations.contains(&item) {
                    limitations.push(item);
                }
            }
            (None, limitations)
        }
    }
}

/// Qualification note for the `tables` catalog source state shared across MSSQL table catalog projections.
#[cfg(feature = "native-profile")]
pub fn table_source_qualification(state: Option<SourceState>) -> Option<String> {
    match state {
        Some(SourceState::Partial) => Some(culprit_model::t!("view.table_catalog.partial")),
        None => Some(culprit_model::t!("view.table_catalog.unknown_source")),
        _ => None,
    }
}

/// Availability of a selected native catalog projection, independent of presence, configuration or health.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub enum MssqlCatalogAvailability {
    Available,
    Unsupported,
    PermissionDenied,
    Unknown,
}

const ORIGIN_FIELDS: [&str; 7] = [
    "native_database_id",
    "catalog_database_id",
    "catalog_created_without_offset",
    "local_replica_role",
    "local_replica_role_source",
    "local_replica_role_observed_at",
    "local_replica_role_error_number",
];
impl<Target, ObservationContext> DatabasePropertiesReport<Target, ObservationContext> {
    pub const MAX_ORIGIN_FIELDS: usize = ORIGIN_FIELDS.len();

    pub fn origin_fields(&self) -> impl Iterator<Item = &DatabasePropertyField> {
        self.fields.iter().filter(|field| ORIGIN_FIELDS.contains(&field.key.as_str()))
    }
}
