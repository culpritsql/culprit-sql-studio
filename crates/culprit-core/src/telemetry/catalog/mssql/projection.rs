//! Install the owner-projected catalog into the concrete snapshot, retaining native extensions.
use crate::telemetry::{MssqlIndexSnapshot, MssqlTableSnapshot, SettingObservation};
use crate::{IndexStat, MeasurementScope, Setting, TableStat};
pub use culprit_mssql::catalog::projection::MssqlIndexPresentation;

impl TableStat {
    pub fn from_mssql_catalog(row: MssqlTableSnapshot) -> Option<Self> {
        let (portable, mssql) = row.into_table_stat()?;
        Some(Self {
            schema: portable.schema,
            name: portable.name,
            rows: portable.rows,
            total_bytes: portable.total_bytes,
            data_bytes: portable.data_bytes,
            index_bytes: portable.index_bytes,
            has_primary_key: portable.has_primary_key,
            is_heap: portable.is_heap,
            seq_scans: portable.seq_scans,
            seq_rows_read: portable.seq_rows_read,
            index_scans: portable.index_scans,
            inserts: portable.inserts,
            updates: portable.updates,
            deletes: portable.deletes,
            dead_rows: portable.dead_rows,
            modifications_since_analyze: portable.modifications_since_analyze,
            last_vacuum: portable.last_vacuum,
            last_analyze: portable.last_analyze,
            forwarded_records: portable.forwarded_records,
            xid_age: portable.xid_age,
            forwarded_fetches: portable.forwarded_fetches,
            in_row_bytes: portable.in_row_bytes,
            lob_bytes: portable.lob_bytes,
            overflow_bytes: portable.overflow_bytes,
            partition_of: portable.partition_of,
            counters_since: portable.counters_since,
            kind: portable.kind,
            definition: portable.definition,
            storage: None,
            mssql: Some(mssql),
        })
    }
}

impl IndexStat {
    pub fn from_mssql_catalog(row: MssqlIndexSnapshot, presentation: MssqlIndexPresentation) -> Option<Self> {
        let (portable, mssql) = row.into_index_stat(presentation)?;
        Some(Self {
            schema: portable.schema,
            table: portable.table,
            name: portable.name,
            kind: portable.kind,
            columns: portable.columns,
            include: portable.include,
            filter: portable.filter,
            is_unique: portable.is_unique,
            is_primary_key: portable.is_primary_key,
            is_clustered: portable.is_clustered,
            is_disabled: portable.is_disabled,
            state: portable.state,
            maintained: portable.maintained,
            has_statistics: portable.has_statistics,
            size_bytes: portable.size_bytes,
            reads: portable.reads,
            writes: portable.writes,
            seeks: portable.seeks,
            scans: portable.scans,
            lookups: portable.lookups,
            last_read: portable.last_read,
            definition: portable.definition,
            created_at_latest: portable.created_at_latest,
            partition_of: portable.partition_of,
            opclasses: portable.opclasses,
            counters_since: portable.counters_since,
            filter_facts: portable.filter_facts,
            mssql,
            docdb: None,
            contention: None,
        })
    }
}

impl SettingObservation {
    /// SQL Server native settings distinguish configured and effective server values.
    pub fn to_mssql_setting(&self) -> Option<Setting> {
        let value = self;
        let observed = if value.namespace == "sys.configurations" {
            value.value_in_use.as_ref()?
        } else {
            value.value.as_ref()?
        };
        Some(Setting {
            name: if value.namespace == "sys.database_query_store_options" {
                format!("query_store_options.{}", value.name)
            } else {
                value.name.clone()
            },
            value: observed.clone(),
            default_value: value.default_value.clone(),
            scope: match value.scope {
                MeasurementScope::Database => "database",
                MeasurementScope::Server => "server",
                _ => return None,
            }
            .into(),
        })
    }
}
