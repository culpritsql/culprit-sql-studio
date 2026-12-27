use super::{
    fixture::{layout, row},
    *,
};
use crate::{
    resources::native_fields::MssqlNativeFieldValue,
    row::{Val, replace, text},
    session::scripted::FakeRead,
};
use culprit_model::native_counters::CounterNature;
use culprit_protocol::SourceShutdown;

#[tokio::test]
async fn both_native_populations_use_two_fixed_reads_with_exact_units_signed_masks_and_no_cross_population_join() {
    for kind in MssqlNumaNodeKind::ALL {
        let mut io = FakeRead::new(vec![Ok(layout(kind)), Ok(vec![row(kind)])]);
        let values = read(&mut io, kind, 1).await.unwrap();
        let point = MssqlNumaNodePoint::from_sample(&values[0]).unwrap();
        assert_eq!(point.kind(), kind);
        assert_eq!(io.calls.len(), 2);
        assert!(io.calls.iter().all(|call| call.sql.contains("/* culprit */")));
        assert!(io.calls[1].sql.contains(kind.object()));
        assert!(!io.calls[1].sql.contains("JOIN"));
        assert_eq!(io.calls[1].limit, 2);
        assert!(
            values[0].counters.iter().all(|counter| counter.reset == culprit_model::ResetMarker::Unknown
                && counter.nature == CounterNature::Gauge)
        );
        if kind == MssqlNumaNodeKind::Cpu {
            assert_eq!(values[0].properties["cpu_affinity_mask"], i64::MIN.to_string());
        }
        assert_eq!(io.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn absent_columns_native_nulls_and_zero_remain_distinct_and_never_trigger_a_second_reader() {
    let kind = MssqlNumaNodeKind::Memory;
    let mut columns = layout(kind);
    columns.retain(|row| text(row, "name").unwrap() != "target_kb");
    let native = replace(
        &row(kind),
        &[("target_kb", Val::Null), ("pages_kb", Val::Null), ("locked_page_allocations_kb", Val::Int(0))],
    );
    let mut io = FakeRead::new(vec![Ok(columns), Ok(vec![native])]);
    let values = read(&mut io, kind, 1).await.unwrap();
    let point = MssqlNumaNodePoint::from_sample(&values[0]).unwrap();
    let field = |name| kind.fields().iter().find(|field| field.name == name).unwrap();
    assert!(matches!(point.field(field("target_kb")).unwrap(), MssqlNativeFieldValue::ColumnUnavailable));
    assert!(matches!(point.field(field("pages_kb")).unwrap(), MssqlNativeFieldValue::NativeNull));
    assert!(matches!(point.field(field("locked_page_allocations_kb")).unwrap(), MssqlNativeFieldValue::Counter(0)));
    assert_eq!(io.calls.len(), 2);
    assert_eq!(io.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn missing_native_identity_duplicate_ids_overflow_and_malformed_values_refuse_without_fallback() {
    for change in ["identity-layout", "duplicate", "overflow", "negative-count", "wrong-type"] {
        let kind = MssqlNumaNodeKind::Cpu;
        let mut columns = layout(kind);
        let mut rows = vec![row(kind)];
        let limit = if change == "duplicate" { 2 } else { 1 };
        match change {
            "identity-layout" => columns.retain(|row| text(row, "name").unwrap() != "node_id"),
            "duplicate" => rows.push(row(kind)),
            "overflow" => rows.push(replace(&row(kind), &[("node_id", Val::Int(1))])),
            "negative-count" => rows[0] = replace(&rows[0], &[("cpu_count", Val::Int(-1))]),
            _ => rows[0] = replace(&rows[0], &[("active_worker_count", Val::Float(1.5))]),
        }
        let mut io = FakeRead::new(vec![Ok(columns), Ok(rows)]);
        assert!(read(&mut io, kind, limit).await.is_err(), "{change}");
        assert!(io.calls.len() <= 2);
        assert_eq!(io.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn nodes_are_ordered_by_their_number_here_and_not_on_the_server() {
    for (kind, number) in [(MssqlNumaNodeKind::Cpu, "node_id"), (MssqlNumaNodeKind::Memory, "memory_node_id")] {
        let node = |id: i64| replace(&row(kind), &[(number, Val::Int(id))]);
        let mut io = FakeRead::new(vec![Ok(layout(kind)), Ok(vec![node(10), node(2), node(9)])]);
        let nodes = read(&mut io, kind, 3).await.unwrap();
        assert_eq!(nodes.iter().map(|node| node.identity.id.as_str()).collect::<Vec<_>>(), ["2", "9", "10"]);
        assert!(!io.calls[1].sql.contains("ORDER BY"));
    }
}
