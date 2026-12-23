use super::*;
use crate::authority::fixture::{BOXED_2022, LOCAL, local, point};
use culprit_model::EngineId;
use culprit_protocol::CollectionTarget;

fn probe() -> ColumnstoreTargetProbe {
    ColumnstoreTargetProbe {
        target: ColumnstoreTarget {
            schema: SqlIdent::new("sales").unwrap(),
            table: MssqlObjectIdentity { database_id: 7, object_id: 12, created_without_offset: LOCAL.into() },
            table_modified_without_offset: LOCAL.into(),
            index_id: 4,
            partition_number: Some(2),
        },
        observed_at: point(2),
        index_type: 5,
        can_view_definition: Some(true),
        partition_present: true,
        layout_available: true,
        memory_optimized: false,
    }
}

fn row() -> ColumnstoreRowgroup {
    ColumnstoreRowgroup {
        database_id: 7,
        object_id: 12,
        index_id: 4,
        partition_number: 2,
        row_group_id: 0,
        index_type: 5,
        observed_at: point(3),
        delta_store_hobt_id: None,
        state: 3,
        total_rows: Some(Counter::new(0)),
        deleted_rows: None,
        size_bytes: None,
    }
}

#[test]
fn version_admission_selected_columnstore_requires_the_catalog_edition_and_grammar() {
    for (edition, major, selected) in [
        (1, 16, false),
        (2, 12, false),
        (2, 13, true),
        (3, 16, true),
        (4, 16, true),
        (5, 12, true),
        (6, 16, false),
        (8, 12, true),
        (11, 16, false),
        (73, 16, false),
    ] {
        let version = SqlServerVersion::from_native(edition, major).unwrap();
        assert!(!available(version, ReadRoute::Scan));
        assert!(!available(version, ReadRoute::OptInScan));
        assert_eq!(available(version, ReadRoute::Selected), selected, "{edition}/{major}");
        if !selected {
            let (owner, _) = local();
            let original = probe();
            assert!(ColumnstoreWitness::bind(version, owner, 7, &original.target, original.clone()).is_err());
        }
    }
}

#[test]
fn catalog_owner_and_selected_metadata_must_match_exactly() {
    assert!(!available(BOXED_2022, ReadRoute::Scan));
    assert!(!available(BOXED_2022, ReadRoute::OptInScan));
    assert!(available(BOXED_2022, ReadRoute::Selected));

    let (owner, _) = local();
    let original = probe();
    let verified = &original.target;
    assert!(ColumnstoreWitness::bind(BOXED_2022, owner.clone(), 7, verified, original.clone()).is_ok());
    assert!(ColumnstoreWitness::bind(BOXED_2022, owner.clone(), 8, verified, original.clone()).is_err());
    let mut renamed = original.clone();
    renamed.target.schema = SqlIdent::new("archive").unwrap();
    assert!(ColumnstoreWitness::bind(BOXED_2022, owner.clone(), 7, verified, renamed).is_err());
    let mut old = original.clone();
    old.target.table_modified_without_offset = "2026-10-01T11:00:00.001".into();
    assert!(ColumnstoreWitness::bind(BOXED_2022, owner.clone(), 7, verified, old).is_err());
    let mut foreign = owner;
    let CollectionTarget::Database(database) = &mut foreign.target else { unreachable!() };
    database.engine = EngineId::from_static("test-engine");
    assert!(ColumnstoreWitness::bind(BOXED_2022, foreign, 7, verified, original.clone()).is_err());
}

#[test]
fn exact_partition_and_clocks_are_checked_on_all_rows_including_lookahead() {
    let (owner, _) = local();
    let probe = probe();
    let witness = ColumnstoreWitness::bind(BOXED_2022, owner, 7, &probe.target, probe.clone()).unwrap();
    let a = row();
    let b = ColumnstoreRowgroup { row_group_id: 1, ..row() };
    let rows = [a.clone(), b.clone()];
    let retained = witness.retained_prefix(&rows, 1).unwrap();
    assert_eq!(retained[0].total_rows, Some(Counter::new(0)));
    assert_eq!(retained[0].deleted_rows, None);
    assert_eq!(retained.len(), 1);
    for changed in [
        ColumnstoreRowgroup { partition_number: 3, ..b.clone() },
        ColumnstoreRowgroup { object_id: 10, ..b.clone() },
        ColumnstoreRowgroup { index_id: 8, ..b.clone() },
        ColumnstoreRowgroup { observed_at: point(1), ..b.clone() },
        ColumnstoreRowgroup { observed_at: point(6), ..b },
        a.clone(),
    ] {
        assert!(witness.retained_prefix(&[a.clone(), changed], 1).is_err());
    }
}

#[test]
fn final_target_and_database_recheck_cannot_cross_the_read_clock() {
    let (owner, _) = local();
    let probe = probe();
    let witness = ColumnstoreWitness::bind(BOXED_2022, owner.clone(), 7, &probe.target, probe.clone()).unwrap();
    let after = NativeReadContext { observed_until: point(8).to_string(), ..owner };
    let new_probe = ColumnstoreTargetProbe { observed_at: point(7), ..probe };
    assert!(witness.recheck(&new_probe, &after, BOXED_2022).is_ok());
    let past = ColumnstoreTargetProbe { observed_at: point(4), ..new_probe.clone() };
    let future = ColumnstoreTargetProbe { observed_at: point(9), ..new_probe.clone() };
    for bad in [past, future] {
        assert!(witness.recheck(&bad, &after, BOXED_2022).is_err());
    }
    let different_index_kind = ColumnstoreTargetProbe { index_type: 6, ..new_probe };
    assert!(witness.recheck(&different_index_kind, &after, BOXED_2022).is_err());
}

#[test]
fn columnstore_index_types_and_frame_coverage_reflect_completion_and_type_bounds() {
    for index_type in [0u8, 1, 2, 3, 4, 7, u8::MAX] {
        assert!(!is_columnstore_index_type(index_type), "index_type={index_type}");
    }
    assert!(is_columnstore_index_type(5));
    assert!(is_columnstore_index_type(6));

    let complete = ColumnstoreFrame {
        context: local().0,
        target: MssqlColumnstoreTarget {
            table: probe().target.table,
            index_id: 2,
            table_modified_without_offset: LOCAL.into(),
            partition_number: None,
        },
        index_type: 5,
        rows: Vec::new(),
        complete: true,
    };
    let complete_coverage = complete.coverage(3);
    assert_eq!(complete_coverage.source, SOURCE);
    assert_eq!(complete_coverage.records, 3);
    assert!(complete_coverage.complete_scope);
    assert_eq!(complete_coverage.stopped, None);

    let limited = ColumnstoreFrame { complete: false, ..complete };
    let limited_coverage = limited.coverage(MAX_ROWS);
    assert_eq!(limited_coverage.source, SOURCE);
    assert_eq!(limited_coverage.records, MAX_ROWS);
    assert!(!limited_coverage.complete_scope);
    assert_eq!(limited_coverage.stopped, Some(CollectionStop::RowLimit));
}

#[test]
fn rowgroups_belong_to_a_database_on_an_instance_whose_role_is_known() {
    let (owner, _) = local();
    assert!(rowgroup_owner_is_qualified(&owner));
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &owner.partition else { unreachable!() };
    let instance = NativeReadContext { target: CollectionTarget::Shared(member.clone()), ..owner.clone() };
    assert!(!rowgroup_owner_is_qualified(&instance));
    let role_unknown = NativeReadContext { database_writable: None, ..owner };
    assert!(!rowgroup_owner_is_qualified(&role_unknown));
}
