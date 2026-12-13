//! Native script inputs shared by the decoder and installed SQL Server capture.
use crate::read::scripted_input::replace;
use culprit_mssql_knowledge::catalog::reads::full_text_populations::RUNTIME_FIELDS;
use culprit_mssql_knowledge::operations::full_text_populations::MssqlFullTextPopulationTarget;
use culprit_mssql_knowledge::row::{NativeRow, Val};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
pub fn selection() -> MssqlFullTextPopulationTarget {
    MssqlFullTextPopulationTarget {
        table: MssqlObjectIdentity {
            database_id: 7,
            object_id: 100,
            created_without_offset: "2020-01-01T00:00:00.0000000".into(),
        },
        table_modified_without_offset: "2020-01-01T00:00:00.0000000".into(),
        catalog_id: 2,
        unique_index_id: 1,
    }
}
pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("schema_name", Val::Text("dbo".into())),
        ("table_name", Val::Text("OriginalDocuments".into())),
        ("database_id", Val::Int(7)),
        ("object_id", Val::Int(100)),
        ("catalog_id", Val::Int(2)),
        ("unique_index_id", Val::Int(1)),
        ("created_without_offset", Val::Text("2020-01-01T00:00:00.000".into())),
        ("modified_without_offset", Val::Text("2020-01-01T00:00:00.000".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00.4Z".into())),
        ("can_view_definition", Val::Int(1)),
        ("can_read_state", Val::Int(1)),
        ("layout_available", Val::Int(1)),
        ("population_present", Val::Int(1)),
        ("population_database_id", Val::Int(7)),
        ("population_table_id", Val::Int(100)),
        ("population_catalog_id", Val::Int(2)),
        ("population_type", Val::Int(1)),
        ("population_type_description", Val::Text("Full population".into())),
        ("status", Val::Int(5)),
        ("status_description", Val::Text("Processing normally".into())),
        ("completion_type", Val::Null),
        ("completion_type_description", Val::Null),
        ("queued_population_type", Val::Int(0)),
        ("queued_population_type_description", Val::Null),
        ("is_clustered_index_scan", Val::Bool(true)),
        ("range_count", Val::Int(4)),
        ("completed_range_count", Val::Int(2)),
        ("outstanding_batch_count", Val::Int(0)),
        ("started_without_offset", Val::Text("2020-01-01T00:00:00.007".into())),
    ])
}
pub fn empty_row() -> NativeRow {
    let mut fields = RUNTIME_FIELDS.iter().map(|name| (*name, Val::Null)).collect::<Vec<_>>();
    fields.push(("population_present", Val::Int(0)));
    replace(&row(), &fields)
}
