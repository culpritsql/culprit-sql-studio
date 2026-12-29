use super::*;
use crate::authority::fixture::{LOCAL, local, point};
use culprit_model::EngineId;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{CollectionTarget, SourcePartition};

fn target() -> MssqlColumnstoreTarget {
    MssqlColumnstoreTarget {
        table: MssqlObjectIdentity { database_id: 7, object_id: 12, created_without_offset: LOCAL.into() },
        table_modified_without_offset: LOCAL.into(),
        index_id: 4,
        partition_number: Some(2),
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
        assert_eq!(available(version), selected, "{edition}/{major}");
    }
}

#[test]
fn columnstore_index_types_and_frame_coverage_reflect_completion_and_type_bounds() {
    for index_type in [0u8, 1, 2, 3, 4, 7, u8::MAX] {
        assert!(!is_columnstore_index_type(index_type), "index_type={index_type}");
    }
    assert!(is_columnstore_index_type(5));
    assert!(is_columnstore_index_type(6));

    let complete = coverage(3, true);
    assert_eq!(complete.source, SOURCE);
    assert_eq!(complete.records, 3);
    assert!(complete.complete_scope);
    assert_eq!(complete.stopped, None);

    let limited = coverage(MAX_ROWS, false);
    assert_eq!(limited.source, SOURCE);
    assert_eq!(limited.records, MAX_ROWS);
    assert!(!limited.complete_scope);
    assert_eq!(limited.stopped, Some(CollectionStop::RowLimit));
}

#[test]
fn rowgroups_belong_to_a_database_on_an_instance_whose_role_is_known() {
    let (owner, _) = local();
    let is_valid = |context: &NativeReadContext| row().in_capture(context, &target()).is_valid();
    assert!(is_valid(&owner));
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &owner.partition else { unreachable!() };
    let instance = NativeReadContext { target: CollectionTarget::Shared(member.clone()), ..owner.clone() };
    assert!(!is_valid(&instance));
    let role_unknown = NativeReadContext { database_writable: None, ..owner.clone() };
    assert!(!is_valid(&role_unknown));
    let mut foreign = owner;
    let CollectionTarget::Database(database) = &mut foreign.target else { unreachable!() };
    database.engine = EngineId::from_static("test-engine");
    assert!(!is_valid(&foreign));
}
