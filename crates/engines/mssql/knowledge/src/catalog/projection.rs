//! One SQL Server interpretation for scan and retained catalog rows.
use super::{
    columns::MssqlColumnDefinition, index_operations::contention::IndexContention, indexes,
    statistics::MssqlStatisticsSnapshot, tables,
};
use culprit_model::Counter;
use culprit_model::catalog::{ColumnInfo, IndexFilterFacts, IndexStat, StatisticsInfo, TableStat};
use indexes::{MssqlIndexParentKind, MssqlIndexSnapshot, MssqlIndexUsage, MssqlIndexUsageCounters};
use serde::{Deserialize, Serialize};
use tables::MssqlTableSnapshot;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlTableExt {
    /// SQL Server's original table-scoped full-text catalog metadata; unavailable on other providers.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub full_text: Option<tables::MssqlTableFullText>,
    /// Original SQL Server table configuration; it establishes neither memory pressure nor observed data loss.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub storage_configuration: Option<tables::MssqlTableStorageConfiguration>,
    /// SQL Server's table enrollment at this catalog observation; NULL remains unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub tracked_by_cdc: Option<bool>,
    /// Same-row SQL Server temporal/history configuration, not observed cleanup or history completeness.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub temporal_configuration: Option<tables::MssqlTableTemporalConfiguration>,
    /// Original heap index-zero partition configuration; no whole-table compression is inferred.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub heap_configuration: Option<Box<indexes::MssqlIndexConfiguration>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlIndexExt {
    /// Persisted SQL Server columnstore configuration from the same native index read; not rowgroup health.
    pub columnstore: Option<Box<indexes::MssqlColumnstoreConfiguration>>,
    /// Persisted native options and a bounded per-partition configuration, never physical state or advice.
    pub configuration: Option<Box<indexes::MssqlIndexConfiguration>>,
    /// Lock and latch waits on this index.
    pub contention: Option<IndexContention>,
}

impl MssqlIndexExt {
    pub fn is_empty(&self) -> bool {
        self.columnstore.is_none() && self.configuration.is_none() && self.contention.is_none()
    }
}

/// Display SQL and an acquired optional UTC label stay separate from native offset-free facts.
/// Retained callers supply only their known payload; no native local time is converted to UTC here.
pub struct MssqlIndexPresentation {
    pub filter: Option<String>,
    pub filter_facts: Option<IndexFilterFacts>,
    pub last_read: Option<String>,
    /// The latest that its usage counters may have started and that it may have been created. `None` for a scan, which
    /// finds out more than one row can say.
    pub counters_since: Option<String>,
    pub created_at_latest: Option<String>,
}
fn display(value: Option<Counter>) -> Option<f64> {
    value.map(|value| value.get() as f64)
}

/// A SQL Server catalog scan before its portable rows and native companions are bound to a snapshot.
#[derive(Default)]
pub struct CatalogRows {
    pub tables: Vec<ProjectedTable>,
    pub indexes: Vec<ProjectedIndex>,
    pub columns: Vec<ColumnInfo>,
    pub foreign_keys: Vec<culprit_model::catalog::ForeignKey>,
    pub statistics: Vec<StatisticsInfo>,
    pub missing_indexes: Vec<culprit_model::catalog::MissingIndex>,
    pub constraints: Vec<culprit_model::catalog::ConstraintIssue>,
}

#[derive(Clone, Debug)]
pub struct ProjectedTable {
    pub row: TableStat,
    pub native: MssqlTableExt,
}

#[derive(Clone, Debug)]
pub struct ProjectedIndex {
    pub row: IndexStat,
    pub native: Option<MssqlIndexExt>,
}

impl MssqlTableSnapshot {
    pub fn into_table_stat(self) -> Option<ProjectedTable> {
        let value = self;
        let has_primary_key = value.has_primary_key?;
        Some(ProjectedTable {
            row: TableStat {
                schema: value.schema,
                name: value.name,
                kind: None,
                definition: None,
                rows: display(value.estimated_rows),
                total_bytes: display(value.reserved_bytes),
                data_bytes: display(value.data_bytes),
                index_bytes: display(value.index_bytes),
                in_row_bytes: display(value.in_row_bytes),
                lob_bytes: display(value.lob_bytes),
                overflow_bytes: display(value.row_overflow_bytes),
                has_primary_key,
                is_heap: value.is_heap,
                seq_scans: None,
                seq_rows_read: None,
                index_scans: None,
                inserts: None,
                updates: None,
                deletes: None,
                dead_rows: None,
                modifications_since_analyze: None,
                last_vacuum: None,
                last_analyze: None,
                forwarded_records: None,
                forwarded_fetches: None,
                xid_age: None,
                storage: None,
                partition_of: None,
                counters_since: None,
                unfinished_index_operation: value.index_operation.unfinished,
            },
            native: MssqlTableExt {
                full_text: Some(value.full_text),
                heap_configuration: value.heap_configuration,
                storage_configuration: Some(value.storage_configuration),
                tracked_by_cdc: value.tracked_by_cdc,
                temporal_configuration: Some(value.temporal_configuration),
            },
        })
    }
}

impl MssqlIndexSnapshot {
    pub fn into_index_stat(self, presentation: MssqlIndexPresentation) -> Option<ProjectedIndex> {
        let index = self;
        if index.parent_kind != MssqlIndexParentKind::Table {
            return None;
        }
        let counter = |field: fn(&MssqlIndexUsageCounters) -> Option<Counter>| match &index.usage {
            MssqlIndexUsage::Observed(usage) if !usage.row_present => Some(0.0),
            MssqlIndexUsage::Observed(usage) => display(field(usage)),
            _ => None,
        };
        let (seeks, scans, lookups, writes) = (
            counter(|v| v.user_seeks),
            counter(|v| v.user_scans),
            counter(|v| v.user_lookups),
            counter(|v| v.user_updates),
        );
        let mut keys = index.columns.iter().filter(|column| column.key_ordinal > 0).collect::<Vec<_>>();
        keys.sort_by_key(|column| column.key_ordinal);
        let columns = keys
            .into_iter()
            .map(|column| if column.descending { format!("{} DESC", column.name) } else { column.name.clone() })
            .collect();
        let mssql =
            MssqlIndexExt { columnstore: index.columnstore, configuration: index.configuration, contention: None };
        Some(ProjectedIndex {
            row: IndexStat {
                filter_facts: presentation.filter_facts,
                schema: index.parent_schema,
                table: index.parent_name,
                name: index.name,
                kind: index.native_type.to_ascii_lowercase(),
                columns,
                include: index.columns.into_iter().filter(|column| column.included).map(|column| column.name).collect(),
                filter: presentation.filter,
                is_unique: index.unique,
                is_primary_key: index.primary_key,
                is_exclusion: false,
                is_clustered: matches!(index.type_code, 1 | 5),
                is_disabled: index.disabled,
                state: None,
                maintained: None,
                has_statistics: None,
                size_bytes: display(index.reserved_bytes),
                reads: seeks.zip(scans).zip(lookups).map(|((a, b), c)| a + b + c),
                writes,
                seeks,
                scans,
                lookups,
                last_read: presentation.last_read,
                definition: None,
                created_at_latest: presentation.created_at_latest,
                unread_days: None,
                partition_of: None,
                missing_parts: None,
                opclasses: None,
                counters_since: presentation.counters_since,
            },
            native: (!mssql.is_empty()).then_some(mssql),
        })
    }
}

impl MssqlColumnDefinition {
    pub fn into_column_info(self, default: Option<String>) -> ColumnInfo {
        let column = self;
        ColumnInfo {
            data_type: declared_type(&column),
            generated: column.identity || column.computed.is_some(),
            schema: column.schema,
            table: column.table_name,
            name: column.name,
            nullable: column.nullable,
            default,
            ordinal: column.column_id,
        }
    }
}
fn declared_type(column: &MssqlColumnDefinition) -> String {
    let name = &column.type_name;
    let length = column.max_length;
    match name.to_ascii_lowercase().as_str() {
        "varchar" | "char" | "varbinary" | "binary" if length < 0 => format!("{name}(max)"),
        "varchar" | "char" | "varbinary" | "binary" => format!("{name}({length})"),
        "nvarchar" | "nchar" if length < 0 => format!("{name}(max)"),
        "nvarchar" | "nchar" => format!("{name}({})", length / 2),
        "decimal" | "numeric" => format!("{name}({},{})", column.precision, column.scale),
        "datetime2" | "datetimeoffset" | "time" => format!("{name}({})", column.scale),
        _ => name.clone(),
    }
}

impl MssqlStatisticsSnapshot {
    pub fn into_statistics_info(self, last_updated: Option<String>) -> StatisticsInfo {
        StatisticsInfo {
            schema: self.schema,
            table: self.table_name,
            name: self.name,
            auto_created: self.auto_created,
            last_updated,
            rows: display(self.rows),
            rows_sampled: display(self.rows_sampled),
            modifications: display(self.modifications),
        }
    }
}
