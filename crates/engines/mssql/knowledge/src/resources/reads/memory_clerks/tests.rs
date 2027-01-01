use super::{fixture::row, *};
use crate::{
    resources::MSSQL_MEMORY_CLERK_OBJECT as NATIVE_OBJECT,
    row::{Val, replace},
    session::scripted::FakeRead,
};
use culprit_model::{
    Error, ErrorCode, ResetMarker,
    native_counters::{CounterNature, MeasurementValue},
};
use culprit_protocol::SourceShutdown;

#[tokio::test]
async fn component_allocations_are_exact_shared_gauges_without_query_ownership_or_pointer_export() {
    let mut reader = FakeRead::new(vec![Ok(vec![row()])]);
    let samples = read(&mut reader, 20).await.unwrap().largest;
    let sample = &samples[0];
    assert_eq!(sample.identity.id, "CACHESTORE_SQLCP");
    assert_eq!(sample.properties["name"], "SQL Plans");
    assert_eq!(sample.scope, MeasurementScope::Server);
    assert!(sample.is_valid());
    let counter = |name: &str| sample.counters.iter().find(|counter| counter.key == name).unwrap();
    assert_eq!(counter("pages_kb").value, MeasurementValue::count(9_007_199_254_740_993));
    assert_eq!(counter("pages_kb").unit, CounterUnit::Kibibytes);
    assert_eq!(counter("awe_allocated_kb").value.integer(), Some(0));
    assert_eq!(counter("minimum_page_size_in_bytes").unit, CounterUnit::Bytes);
    assert_eq!(counter("minimum_page_size_in_bytes").value.integer(), Some(8192));
    assert_eq!(counter("maximum_page_size_in_bytes").value.integer(), Some(65536));
    assert!(!sample.counters.iter().any(|counter| counter.key == "shared_memory_reserved_kb"));
    assert!(sample.counters.iter().all(|counter| counter.nature == CounterNature::Gauge
        && counter.reset == ResetMarker::Unknown
        && counter.scope == MeasurementScope::Server));
    assert!(!sample.properties.contains_key("query_id") && !sample.identity.qualifiers.contains_key("query_id"));
    let sql = &reader.calls[0].sql;
    assert!(sql.contains("GROUP BY type_key,name_key,memory_node_id") && sql.contains("TOP (@P1)"));
    assert!(sql.contains("CONVERT(varbinary(512),name)"), "member collation cannot merge native names");
    // The key of the table is the key of the groups, so the server has nothing to sort. This read also runs while query
    // memory is short.
    assert!(sql.contains("PRIMARY KEY(type_key,name_key,memory_node_id,clerk)"), "{sql}");
    assert!(sql.contains("PRIMARY KEY(pages DESC,place)") && sql.contains("ORDER BY pages DESC,place"), "{sql}");
    assert!(sql.contains("OPTION(ORDER GROUP,MAXDOP 1,OPTIMIZE FOR(@every=1))"), "a hash would take query memory");
    let of_one_row = sql.matches("OPTIMIZE FOR(@every=1)").count();
    assert_eq!(of_one_row, sql.matches("INSERT @").count(), "for more rows the server sorts what it inserts");
    assert!(
        !sql.contains("memory_clerk_address") && !sql.contains("sys.dm_os_memory_objects") && !sql.contains("DBCC")
    );
    assert_eq!(reader.calls[0].limit, 20);
}

#[test]
fn every_declared_dimension_has_one_projection_decode_and_native_provenance() {
    let sql = query();
    let sample = decode(&row()).unwrap();
    assert_eq!(FIELDS.len(), 9);
    for field in FIELDS {
        assert_eq!(sql.matches(&format!(" AS {}", field.key())).count(), 1, "one field alias for {}", field.key());
        if !field.counts_rows() {
            assert!(field.projection().contains(&format!("COUNT_BIG({})=COUNT_BIG(*)", field.column())));
        }
        if let Some(counter) = sample.counters.iter().find(|counter| counter.key == field.key()) {
            assert_eq!(counter.native_name, field.column());
            assert_eq!(counter.native_object, NATIVE_OBJECT);
        }
    }
    assert!(!sql.contains("SUM(page_size_in_bytes)"), "allocation granularity is not memory consumption");
}

#[test]
fn native_group_identity_preserves_names_nodes_and_types_without_using_memory_values() {
    let original = decode(&row()).unwrap();
    assert_eq!(original.identity, decode(&replace(&row(), &[("pages_kb", Val::Text("1".into()))])).unwrap().identity);
    for change in [
        ("name", Val::Text("SQL Plans ".into())),
        ("name", Val::Text("sql plans".into())),
        ("memory_node_id", Val::Int(64)),
        ("type", Val::Text("CACHESTORE_OBJCP".into())),
    ] {
        assert_ne!(original.identity, decode(&replace(&row(), &[change])).unwrap().identity);
    }
    let unnamed = decode(&replace(&row(), &[("name", Val::Text("".into()))])).unwrap();
    assert_eq!(unnamed.properties["name"], "");
    assert!(unnamed.is_valid());
}

#[tokio::test]
async fn malformed_overflowed_and_permission_denied_reads_never_publish_partial_memory() {
    for change in [
        ("type", Val::Null),
        ("name", Val::Null),
        ("memory_node_id", Val::Int(32768)),
        ("pages_kb", Val::Text("-1".into())),
        ("pages_kb", Val::Text("18446744073709551616".into())),
        ("pages_kb", Val::Float(42.0)),
        ("clerk_count", Val::Null),
        ("clerk_count", Val::Text("0".into())),
    ] {
        let first = replace(&row(), &[("all_groups", Val::Int(2))]);
        let other = replace(&first, &[("name", Val::Text("Another component".into()))]);
        let mut reader = FakeRead::new(vec![Ok(vec![first, replace(&other, &[change])])]);
        assert!(read(&mut reader, 20).await.is_err());
        assert_eq!(reader.calls.len(), 1);
    }
    for (all, wrong) in [(2, "duplicate native groups cannot become separate owners"), (0, "fewer than it shows")] {
        let row = replace(&row(), &[("all_groups", Val::Int(all))]);
        let mut reader = FakeRead::new(vec![Ok(vec![row.clone(); all.max(1) as usize])]);
        assert!(read(&mut reader, 20).await.is_err(), "{wrong}");
    }
    let mut reader = FakeRead::new(vec![Err(Error::new(ErrorCode::PermissionDenied, "fixture denied").into())]);
    assert_eq!(read(&mut reader, 20).await.unwrap_err().code, ErrorCode::PermissionDenied);
    assert_eq!(reader.calls.len(), 1);
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    assert_eq!(CollectionStop::from_error(&read(&mut reader, 20).await.unwrap_err()), CollectionStop::TimedOut);
    let mut reader = FakeRead::new(vec![]);
    assert!(read(&mut reader, 0).await.is_err());
    assert!(reader.calls.is_empty());
    let mut reader = FakeRead::new(vec![Ok(vec![])]);
    assert_eq!(
        CollectionStop::from_error(&read(&mut reader, 20).await.unwrap_err()),
        CollectionStop::SourceUnavailable,
        "a running engine must not publish an absent clerk view as healthy zero memory"
    );
}

#[tokio::test]
async fn a_list_without_room_for_all_groups_has_the_largest_and_says_how_many_there_are() {
    let largest = replace(&row(), &[("all_groups", Val::Int(600))]);
    let mut reader = FakeRead::new(vec![Ok(vec![largest])]);
    let clerks = read(&mut reader, 1).await.unwrap();
    assert_eq!((clerks.largest.len(), clerks.all, reader.calls[0].limit), (1, 600, 1));
}

#[tokio::test]
async fn retiring_a_read_requires_the_callers_explicit_native_shutdown() {
    let mut reader = FakeRead::new(vec![]).pause_on_query(1);
    reader.shutdown = SourceShutdown::Unconfirmed;
    {
        let pending = read(&mut reader, 20);
        tokio::pin!(pending);
        assert!(tokio::time::timeout(std::time::Duration::from_millis(1), &mut pending).await.is_err());
    }
    assert_eq!(reader.calls.len(), 1);
    assert_eq!(reader.closed, 0, "the native owner must perform shutdown before admission can reopen");
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(reader.closed, 1);
}
