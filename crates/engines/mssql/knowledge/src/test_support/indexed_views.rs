//! The clustered index of an indexed view.
use crate::catalog::indexes::MssqlIndexSnapshot;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_mssql_portable::reports::catalog::{MssqlIndexParentKind, MssqlIndexUsage};

pub fn view() -> MssqlIndexSnapshot {
    MssqlIndexSnapshot {
        parent_kind: MssqlIndexParentKind::IndexedView,
        parent_object: MssqlObjectIdentity {
            database_id: 7,
            object_id: 101,
            created_without_offset: "2026-11-10T07:00:00.123".into(),
        },
        parent_schema: "reporting".into(),
        parent_name: "Revenue".into(),
        parent_modified_without_offset: "2026-11-10T07:01:00.123".into(),
        index_id: 1,
        name: "cx_revenue".into(),
        type_code: 1,
        native_type: "CLUSTERED".into(),
        parent_memory_optimized: None,
        unique: true,
        primary_key: false,
        disabled: false,
        columns: vec![],
        columnstore: None,
        configuration: None,
        filter: None,
        reserved_bytes: None,
        usage: MssqlIndexUsage::NotCollected,
    }
}
