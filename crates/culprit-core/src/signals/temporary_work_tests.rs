use super::QueryCosts;
use culprit_model::workload::StatementWorkBaseline;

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

#[test]
fn current_and_previous_worker_counts_require_canonical_exact_counters_at_decode() {
    fn costs(requested: &str, launched: &str, previous: bool) -> serde_json::Value {
        let workers = serde_json::json!({ "requested": requested, "launched": launched });
        if previous {
            serde_json::json!({ "preceding_work": {
                "from": "2026-03-01T10:00:00Z", "until": "2026-03-01T11:00:00Z",
                "executions": 2.0, "mean_time_ms": 3.0, "parallel_workers": workers
            }})
        } else {
            serde_json::json!({ "parallel_workers": workers })
        }
    }

    for previous in [false, true] {
        let row: QueryCosts = serde_json::from_value(costs(&u64::MAX.to_string(), "0", previous)).unwrap();
        let workers = if previous {
            row.preceding_work.as_ref().unwrap().parallel_workers.as_ref().unwrap()
        } else {
            row.parallel_workers.as_ref().unwrap()
        };
        assert_eq!(workers.counts(), Some((u64::MAX, 0)));
        for malformed in ["01", " 1", "18446744073709551616", "-1"] {
            for wire in [costs(malformed, "0", previous), costs("2", malformed, previous)] {
                assert!(serde_json::from_value::<QueryCosts>(wire.clone()).is_err(), "{wire}");
            }
        }
    }
}

#[test]
fn query_costs_keep_native_and_portable_fields_flat_and_refuse_unknown_fields() {
    let mut row = QueryCosts { clickhouse: Some(Box::default()), ..Default::default() };
    row.failed = Some(2.0);
    row.aborted = Some(3.0);
    let json = serde_json::to_string(&row).unwrap();
    assert!(json.starts_with(r#"{"clickhouse":{"bytes_read":"#));
    assert!(json.contains(r#""failed":2.0,"aborted":3.0"#));
    assert!(json.ends_with(r#""compile_history":null}"#));
    let decoded: QueryCosts = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, row);
    assert_eq!(decoded.unfinished(), Some(5.0));
    assert!(!decoded.is_empty());
    let wire = serde_json::to_value(row).unwrap();
    assert!(wire.get("base").is_none());
    for name in ["base", "unregistered_metric"] {
        let mut unknown = wire.clone();
        unknown[name] = serde_json::json!({});
        assert!(serde_json::from_value::<QueryCosts>(unknown).is_err(), "{name}");
    }
}
