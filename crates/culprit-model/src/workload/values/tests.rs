use crate::workload::StatementWorkBaseline;

#[test]
fn invalid_historical_work_invalidates_the_baseline_instead_of_disappearing() {
    let mut baseline = serde_json::json!({
        "from": "2026-03-01T10:00:00Z",
        "until": "2026-03-01T11:00:00Z",
        "executions": 2.0,
        "mean_time_ms": 3.0,
        "temporary_work": {
            "kind": "table-creation",
            "source": "native",
            "created_tables": "1",
            "disk_tables": "0"
        }
    });
    let row: StatementWorkBaseline = serde_json::from_value(baseline.clone()).unwrap();
    assert!(row.temporary_work.unwrap().has_observed_work());
    baseline["temporary_work"]["disk_tables"] = "01".into();
    assert!(serde_json::from_value::<StatementWorkBaseline>(baseline).is_err());
}
