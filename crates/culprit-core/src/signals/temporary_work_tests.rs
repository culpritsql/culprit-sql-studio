use super::QueryCosts;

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
    let mut row =
        QueryCosts { native: Some(crate::NativeQueryCosts::Clickhouse(Box::default())), ..Default::default() };
    row.failed = Some(2.0);
    row.aborted = Some(3.0);
    let json = serde_json::to_string(&row).unwrap();
    assert!(json.starts_with(r#"{"failed":2.0,"aborted":3.0"#));
    assert!(json.contains(r#""native":{"engine":"clickhouse","facts":{"bytes_read":"#));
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
