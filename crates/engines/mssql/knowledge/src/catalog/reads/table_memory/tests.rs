use super::fixture::{row, selection, target_row};
use super::*;
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::{Counter, StateSourceCoverage};

#[test]
fn one_selected_metadata_relation_preserves_exact_ids_native_units_and_fixed_layout_witness() {
    for memory in [false, true] {
        let sql = query(permission(16), memory);
        assert!(sql.contains("SELECT TOP(2)"));
        assert!(sql.contains("t.object_id=@P1 AND t.is_ms_shipped=0"));
        assert!(sql.contains("VIEW DATABASE PERFORMANCE STATE"));
        assert!(sql.contains("system_type_id=127"));
        assert!(sql.contains("@observed_at AS observed_at,@updateability AS updateability"));
        assert_eq!(sql.matches("sys.dm_db_xtp_table_memory_stats m").count(), usize::from(memory));
        for forbidden in [
            "hash_index_stats",
            "memory_consumers",
            "allocation_units",
            "SELECT *",
            "COUNT_BIG",
            "ORDER BY",
            "ALTER ",
            "GRANT ",
        ] {
            assert!(!sql.contains(forbidden), "{forbidden}");
        }
    }
    assert_eq!(permission(15), "VIEW DATABASE STATE");
    assert_eq!(permission(16), "VIEW DATABASE PERFORMANCE STATE");
}
#[test]
fn native_catalog_time_normalization_preserves_ticks_without_tolerance() {
    for (raw, canonical, changed) in [
        ("2020-01-01T00:00:00.123", "2020-01-01T00:00:00.1230000", "2020-01-01T00:00:00.1230001"),
        ("2020-01-01T00:00:00", "2020-01-01T00:00:00.0000000", "2020-01-01T00:00:00.0000001"),
    ] {
        let mut target = selection();
        target.created_without_offset = canonical.into();
        let row = replace(&target_row(), &[("created_without_offset", Val::Text(raw.into()))]);
        assert!(decode_target(&row, &target).is_ok());
        assert!(
            decode_target(&replace(&row, &[("created_without_offset", Val::Text(changed.into()))]), &target).is_err()
        );
        for malformed in ["unknown", "2020-01-01T00:00:00Z", "2020-01-01T00:00:00.12300001"] {
            assert!(
                decode_target(&replace(&row, &[("created_without_offset", Val::Text(malformed.into()))]), &target)
                    .is_err()
            );
        }
    }
}
#[tokio::test]
async fn native_wide_zero_and_each_null_are_independent_gauges_with_no_empty_row_count() {
    let original = decode_target(&target_row(), &selection()).unwrap();
    for column in [
        None,
        Some("memory_allocated_for_table_kb"),
        Some("memory_used_by_table_kb"),
        Some("memory_allocated_for_indexes_kb"),
        Some("memory_used_by_indexes_kb"),
    ] {
        let row = column.map(|column| replace(&row(), &[(column, Val::Null)])).unwrap_or_else(row);
        let mut reader = FakeRead::new(vec![Ok(vec![row])]);
        let result = read(&mut reader, &selection(), &original, permission(16)).await.unwrap();
        let point = result.1.unwrap();
        assert!(point.is_valid());
        if column.is_none() {
            assert_eq!(point.allocated_table_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
            assert_eq!(point.used_table_kibibytes, Some(Counter::new(0)));
            assert_eq!(point.allocated_indexes_kibibytes, None);
            assert_eq!(point.used_indexes_kibibytes, Some(Counter::new(4)));
        }
    }
}
#[tokio::test]
async fn missing_native_memory_row_is_unknown_and_inconsistent_or_negative_populations_refuse() {
    let original = decode_target(&target_row(), &selection()).unwrap();
    let absent = replace(
        &row(),
        &[
            ("row_present", Val::Int(0)),
            ("memory_allocated_for_table_kb", Val::Null),
            ("memory_used_by_table_kb", Val::Null),
            ("memory_allocated_for_indexes_kb", Val::Null),
            ("memory_used_by_indexes_kb", Val::Null),
        ],
    );
    let mut reader = FakeRead::new(vec![Ok(vec![absent.clone()])]);
    assert!(read(&mut reader, &selection(), &original, permission(16)).await.unwrap().1.is_none());
    for data in [
        vec![replace(&absent, &[("memory_used_by_table_kb", Val::Int(1))])],
        vec![replace(&row(), &[("row_present", Val::Null)])],
        vec![replace(&row(), &[("memory_used_by_table_kb", Val::Int(-1))])],
        vec![row(), row()],
        vec![],
    ] {
        let mut reader = FakeRead::new(vec![Ok(data)]);
        assert!(read(&mut reader, &selection(), &original, permission(16)).await.is_err());
    }
}
#[tokio::test]
async fn same_batch_recreated_object_role_permission_layout_or_clock_changes_cannot_gain_original_scope() {
    let original = decode_target(&target_row(), &selection()).unwrap();
    for (name, value) in [
        ("database_id", Val::Int(8)),
        ("object_id", Val::Int(101)),
        ("created_without_offset", Val::Text("2020-01-02T00:00:00.000".into())),
        ("modified_without_offset", Val::Text("2020-01-02T00:00:00.000".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("updateability", Val::Null),
        ("dmv_permission", Val::Int(0)),
        ("dmv_permission", Val::Null),
        ("table_visibility", Val::Int(0)),
        ("layout_available", Val::Int(0)),
        ("xtp_supported", Val::Null),
        ("is_memory_optimized", Val::Int(0)),
        ("observed_at", Val::Text("2020-01-01T06:00:00.1Z".into())),
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&row(), &[(name, value)])])]);
        assert!(read(&mut reader, &selection(), &original, permission(16)).await.is_err(), "{name}");
    }
}

#[tokio::test]
async fn a_table_is_looked_at_after_its_server_and_in_the_same_role() {
    let owner = crate::local_source::fixture::local_owner("2020-01-01T06:00:00Z").await;
    let target = selection();
    let asked = AskedAbout { target: &target, owner: &owner, limit: 1 };
    for (name, value) in [("updateability", "READ_ONLY"), ("observed_at", "2020-01-01T05:59:59.9Z")] {
        let mut io = FakeRead::new(vec![Ok(vec![replace(&target_row(), &[(name, Val::Text(value.into()))])])]);
        let Err(refused) = TableMemory::look(&mut io, &asked).await else { panic!("{name}") };
        assert_eq!(
            (CollectionStop::from_error(&refused), io.calls.len()),
            (CollectionStop::SourceChanged, 1),
            "{name}"
        );
    }
}

#[tokio::test]
async fn the_answer_counts_the_row_that_it_has() {
    let owner = crate::local_source::fixture::local_owner("2020-01-01T06:00:00Z").await;
    let target = selection();
    let asked = AskedAbout { target: &target, owner: &owner, limit: 1 };
    let context = owner.completed(&owner).unwrap();
    let looked = decode_target(&target_row(), &target).unwrap();
    let mut io = FakeRead::new(vec![Ok(vec![row()])]);
    let (selected, memory) = read(&mut io, &target, &looked, permission(16)).await.unwrap();
    for (memory, records, state) in [(memory, 1, SourceState::Collected), (None, 0, SourceState::Empty)] {
        let answer = TableMemory::answer(memory, &selected, &asked, &context).unwrap();
        assert_eq!((answer.coverage.records, answer.rows.len()), (records, records as usize));
        assert_eq!(answer.coverage.state, state);
    }
}

#[test]
fn a_table_that_could_not_be_measured_has_no_observed_answer() {
    let mut seen = Box::new(decode_target(&target_row(), &selection()).unwrap().metadata);
    seen.dmv_permission = Some(false);
    let (from, until) = ("2020-01-01T06:00:00Z", "2020-01-01T06:00:01Z");
    let fits = |seen: &<TableMemory as crate::reads::ListedAbout>::Seen, coverage: &StateSourceCoverage| {
        let bounds = ObservationBounds::new(from, until).unwrap();
        TableMemory::fits_capture(&Captured { target: &selection(), seen, coverage, bounds })
    };
    let refused = seen.coverage(0);
    assert!(fits(&seen, &refused));
    for state in [SourceState::Collected, SourceState::Empty] {
        assert!(!fits(&seen, &StateSourceCoverage { state, ..refused.clone() }), "{state:?}");
    }
    assert!(!fits(&seen, &StateSourceCoverage { records: 1, ..refused }));
}
