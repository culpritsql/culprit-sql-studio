use crate::query_store::fragment::QueryStoreFragment;
use crate::query_store::reads::waits::Summary;
use crate::row::{NativeRow, Val};
use culprit_model::runtime_measurement::{MeasurementValue, StatementReferences};
use culprit_protocol::TelemetryStream;

#[test]
fn unknown_raw_categories_survive_export_while_invalid_native_id_and_time_are_rejected() {
    let row = NativeRow::of(&[
        ("row_id", Val::Int(1)),
        ("plan_id", Val::Int(2)),
        ("replica_group_id", Val::Int(0)),
        ("execution_type", Val::Int(0)),
        ("wait_category", Val::Int(250)),
        ("total_query_wait_time_ms", Val::Int(40)),
        ("avg_query_wait_time_ms", Val::Float(20.0)),
        ("min_query_wait_time_ms", Val::Int(10)),
        ("max_query_wait_time_ms", Val::Int(30)),
        ("last_query_wait_time_ms", Val::Null),
        ("stdev_query_wait_time_ms", Val::Null),
        ("wait_category_desc", Val::Null),
        ("execution_type_desc", Val::Null),
    ]);
    let QueryStoreFragment::QueryWaits(wait) =
        crate::query_store::reads::fixture::record(&row, TelemetryStream::QueryWaits, StatementReferences::default())
            .unwrap()
    else {
        panic!("native wait record")
    };
    assert_eq!(wait.category, "250");
    assert_eq!(wait.total, MeasurementValue::count(40));
    for id in [-1, 256] {
        let row = NativeRow::of(&[
            ("replica_group_id", Val::Null),
            ("wait_category", Val::Int(id)),
            ("wait_category_desc", Val::Text("Lock".into())),
            ("wait_ms", Val::Int(10)),
        ]);
        assert!(Summary::decode(&row, false).is_err());
    }
}
