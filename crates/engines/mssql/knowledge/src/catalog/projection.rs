//! One SQL Server interpretation for scan and retained catalog rows.
use super::{columns::MssqlColumnDefinition, indexes, statistics::MssqlStatisticsSnapshot, tables};
use culprit_model::catalog::{ColumnInfo, IndexFilterFacts, IndexStat, StatisticsInfo, TableStat};
use indexes::{MssqlIndexParentKind, MssqlIndexSnapshot, MssqlIndexUsage, MssqlIndexUsageCounters};
use serde::{Deserialize, Serialize};
use tables::MssqlTableSnapshot;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlTableExt {
    /// SQL Server's original table-scoped full-text catalog metadata; unavailable on other providers.
    pub full_text: Option<tables::MssqlTableFullText>,
    /// Original SQL Server table configuration; it establishes neither memory pressure nor observed data loss.
    pub storage_configuration: Option<tables::MssqlTableStorageConfiguration>,
    /// SQL Server's table enrollment at this catalog observation; NULL remains unknown.
    pub tracked_by_cdc: Option<bool>,
    /// Same-row SQL Server temporal/history configuration, not observed cleanup or history completeness.
    pub temporal_configuration: Option<tables::MssqlTableTemporalConfiguration>,
    /// Original heap index-zero partition configuration; no whole-table compression is inferred.
    pub heap_configuration: Option<Box<indexes::MssqlIndexConfiguration>>,
}

impl MssqlTableExt {
    pub fn is_empty(&self) -> bool {
        self.full_text.is_none()
            && self.storage_configuration.is_none()
            && self.tracked_by_cdc.is_none()
            && self.temporal_configuration.is_none()
            && self.heap_configuration.is_none()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlIndexExt {
    /// Persisted SQL Server columnstore configuration from the same native index read; not rowgroup health.
    pub columnstore: Option<Box<indexes::MssqlColumnstoreConfiguration>>,
    /// Persisted native options and a bounded per-partition configuration, never physical state or advice.
    pub configuration: Option<Box<indexes::MssqlIndexConfiguration>>,
}

impl MssqlIndexExt {
    pub fn is_empty(&self) -> bool {
        self.columnstore.is_none() && self.configuration.is_none()
    }
}

/// Display SQL and an acquired optional UTC label stay separate from native offset-free facts.
/// Retained callers supply only their known payload; no native local time is converted to UTC here.
pub struct MssqlIndexPresentation {
    pub filter: Option<String>,
    pub filter_facts: Option<IndexFilterFacts>,
    pub last_read: Option<String>,
}
fn display(value: Option<String>) -> Option<f64> {
    value.and_then(|value| value.parse::<u64>().ok()).map(|value| value as f64)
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
    pub contention: Option<super::index_operations::contention::IndexContention>,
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
        let counter = |field: fn(&MssqlIndexUsageCounters) -> &Option<String>| match &index.usage {
            MssqlIndexUsage::Observed(usage) if !usage.row_present => Some(0.0),
            MssqlIndexUsage::Observed(usage) => {
                field(usage).as_ref().and_then(|value| value.parse::<u64>().ok()).map(|value| value as f64)
            }
            _ => None,
        };
        let (seeks, scans, lookups, writes) = (
            counter(|v| &v.user_seeks),
            counter(|v| &v.user_scans),
            counter(|v| &v.user_lookups),
            counter(|v| &v.user_updates),
        );
        let mut keys = index.columns.iter().filter(|column| column.key_ordinal > 0).collect::<Vec<_>>();
        keys.sort_by_key(|column| column.key_ordinal);
        let columns = keys
            .into_iter()
            .map(|column| if column.descending { format!("{} DESC", column.name) } else { column.name.clone() })
            .collect();
        let mssql = MssqlIndexExt { columnstore: index.columnstore, configuration: index.configuration };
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
                is_clustered: matches!(index.type_code, 1 | 5),
                is_disabled: index.disabled,
                state: None,
                maintained: None,
                has_statistics: None,
                size_bytes: index.reserved_bytes.and_then(|value| value.parse::<u64>().ok()).map(|value| value as f64),
                reads: seeks.zip(scans).zip(lookups).map(|((a, b), c)| a + b + c),
                writes,
                seeks,
                scans,
                lookups,
                last_read: presentation.last_read,
                definition: None,
                created_at_latest: None,
                partition_of: None,
                opclasses: None,
                counters_since: None,
            },
            native: (!mssql.is_empty()).then_some(mssql),
            contention: None,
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
