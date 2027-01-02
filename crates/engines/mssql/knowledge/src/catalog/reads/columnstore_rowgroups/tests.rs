use super::{
    fixture::{row, selection, target_row},
    *,
};
use crate::local_source::fixture::local_owner;
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::SourceState;

fn index() -> ObservedIndex {
    decode_index(&target_row(), &selection()).unwrap()
}

fn rowgroup() -> ColumnstoreRowgroup {
    decode_rowgroup(&row(), &selection(), 5).unwrap()
}

#[test]
fn catalog_query_selects_only_the_exact_target_with_lookahead_and_no_physical_or_user_data_work() {
    assert!(ROWGROUPS.contains("TOP(@P1)"));
    assert!(ROWGROUPS.contains("rg.object_id=@P2 AND rg.index_id=@P3"));
    assert!(ROWGROUPS.contains("rg.partition_number=@P4"));
    assert!(TARGET.contains("VIEW DEFINITION"));
    assert!(TARGET.contains("system_type_id=127"));
    assert!(!TARGET.contains("ORDER BY"));
    let (_, order) = ROWGROUPS.split_once("ORDER BY ").unwrap();
    assert!(order.starts_with("CASE WHEN rg.state IN(1,2) THEN rg.total_rows ELSE rg.deleted_rows END DESC,"));
    for sql in [TARGET, ROWGROUPS] {
        for forbidden in [
            "dm_db_column_store",
            "row_group_physical",
            "dictionaries",
            "segments",
            "COUNT_BIG",
            "SELECT *",
            "ALTER INDEX",
            "REORGANIZE",
        ] {
            assert!(!sql.contains(forbidden), "{forbidden}");
        }
    }
}
#[test]
fn target_signature_denial_unknown_layout_hidden_partition_and_memory_tables_fail_closed() {
    assert_eq!(index().index_type, 5);
    for (name, value) in [
        ("database_id", Val::Int(8)),
        ("object_id", Val::Int(101)),
        ("index_id", Val::Int(2)),
        ("modified_without_offset", Val::Text("2020-01-02T00:00:00.000".into())),
        ("can_view_definition", Val::Int(0)),
        ("can_view_definition", Val::Null),
        ("layout_available", Val::Int(0)),
        ("partition_present", Val::Int(0)),
        ("index_type", Val::Int(1)),
        ("is_memory_optimized", Val::Int(1)),
    ] {
        assert!(decode_index(&replace(&target_row(), &[(name, value)]), &selection()).is_err(), "{name}");
    }
}
#[test]
fn native_catalog_precision_preserves_exact_selected_table_creation_and_modification() {
    for (native, canonical, changed) in [
        ("2020-01-01T00:00:00.123", "2020-01-01T00:00:00.1230000", "2020-01-01T00:00:00.1230001"),
        ("2020-01-01T00:00:00", "2020-01-01T00:00:00.0000000", "2020-01-01T00:00:00.0000001"),
    ] {
        let mut target = selection();
        target.table.created_without_offset = canonical.into();
        target.table_modified_without_offset = canonical.into();
        let native_row = replace(
            &target_row(),
            &[
                ("created_without_offset", Val::Text(native.into())),
                ("modified_without_offset", Val::Text(native.into())),
            ],
        );
        let admitted = decode_index(&native_row, &target).unwrap();
        assert_eq!(admitted.index_type, 5);
        assert_eq!(admitted.observed_at.as_str(), canonical_time("2020-01-01T06:00:00.2Z").unwrap());
        for column in ["created_without_offset", "modified_without_offset"] {
            let changed_row = replace(&native_row, &[(column, Val::Text(changed.into()))]);
            let error = decode_index(&changed_row, &target).unwrap_err();
            assert_eq!(error.detail, CollectionStop::SourceChanged.error().detail, "{column}: {native}");
            for malformed in ["unknown", "2020-01-01T00:00:00Z", "2020-01-01T00:00:00.12300001"] {
                let malformed_row = replace(&native_row, &[(column, Val::Text(malformed.into()))]);
                assert!(decode_index(&malformed_row, &target).is_err(), "{column}: {malformed}");
            }
        }
    }
}
#[test]
fn native_bigint_null_and_zero_are_exact_and_foreign_or_negative_native_identifiers_refuse() {
    let point = rowgroup();
    assert_eq!(point.size_bytes.map(culprit_model::Counter::get), Some(9007199254740993));
    assert_eq!(point.delta_store_hobt_id, None);
    assert_eq!(point.deleted_rows.map(culprit_model::Counter::get), Some(0));
    for (name, value) in [
        ("database_id", Val::Int(8)),
        ("object_id", Val::Int(101)),
        ("index_type", Val::Int(6)),
        ("row_group_id", Val::Int(-1)),
        ("partition_number", Val::Int(-1)),
    ] {
        assert!(decode_rowgroup(&replace(&row(), &[(name, value)]), &selection(), 5).is_err(), "{name}");
    }
}

const UNTIL: &str = "2020-01-01T06:00:00.6Z";

#[test]
fn every_row_is_about_the_index_and_inside_the_read_also_the_one_that_only_shows_that_there_are_more() {
    let at = |text: &str| UtcInstant::parse(text).unwrap();
    let kept = |rows: &[ColumnstoreRowgroup], limit| {
        super::kept(rows, &index(), &selection(), UNTIL, limit).map(<[ColumnstoreRowgroup]>::to_vec)
    };
    let first = ColumnstoreRowgroup { total_rows: Some(Counter::new(0)), deleted_rows: None, ..rowgroup() };
    let next = ColumnstoreRowgroup { row_group_id: 1, ..rowgroup() };
    let one = kept(&[first.clone(), next.clone()], 1).unwrap();
    assert_eq!(one, std::slice::from_ref(&first));
    assert_eq!(kept(&[first.clone(), next.clone()], 2).unwrap().len(), 2);
    for changed in [
        ColumnstoreRowgroup { partition_number: 3, ..next.clone() },
        ColumnstoreRowgroup { object_id: 10, ..next.clone() },
        ColumnstoreRowgroup { index_id: 8, ..next.clone() },
        ColumnstoreRowgroup { index_type: 6, ..next.clone() },
        ColumnstoreRowgroup { observed_at: at("2020-01-01T06:00:00.1Z"), ..next.clone() },
        ColumnstoreRowgroup { observed_at: at("2020-01-01T06:00:00.7Z"), ..next.clone() },
        first.clone(),
    ] {
        assert!(kept(&[first.clone(), changed.clone()], 1).is_err(), "{changed:?}");
    }
    for limit in [0, MAX_ROWS + 1] {
        assert!(kept(std::slice::from_ref(&first), limit).is_err(), "{limit}");
    }
    let more = [first, next, ColumnstoreRowgroup { row_group_id: 2, ..rowgroup() }];
    assert!(kept(&more, 1).is_err(), "more than the server was asked for");
}

#[tokio::test]
async fn the_index_is_looked_at_after_its_server_and_a_second_look_finds_the_same_one() {
    let owner = local_owner("2020-01-01T06:00:00Z").await;
    let target = selection();
    let asked = AskedAbout { target: &target, owner: &owner, limit: 1 };
    let changed = |name: &'static str, value: &str| replace(&target_row(), &[(name, Val::Text(value.into()))]);

    let mut early = FakeRead::new(vec![Ok(vec![changed("observed_at", "2020-01-01T05:59:59.9Z")])]);
    let Err(refused) = ColumnstoreRowgroups::look(&mut early, &asked).await else {
        panic!("an index before its server")
    };
    assert_eq!((CollectionStop::from_error(&refused), early.calls.len()), (CollectionStop::SourceChanged, 1));

    let second = |row: NativeRow| {
        let (asked, index) = (&asked, index());
        async move { ColumnstoreRowgroups::look_again(&mut FakeRead::new(vec![Ok(vec![row])]), asked, &index).await }
    };
    assert_eq!(second(target_row()).await.unwrap().as_deref(), Some("2020-01-01T06:00:00.200000000Z"));
    assert_eq!(second(changed("schema_name", "archive")).await.unwrap(), None);
    assert_eq!(second(replace(&target_row(), &[("index_type", Val::Int(6))])).await.unwrap(), None);
}

#[tokio::test]
async fn an_answer_is_complete_only_with_every_row_group_that_the_server_returned() {
    let owner = local_owner("2020-01-01T06:00:00Z").await;
    let target = selection();
    let mut context = owner.completed(&owner).unwrap();
    context.observed_until = UNTIL.into();
    let state = |limit| {
        let asked = AskedAbout { target: &target, owner: &owner, limit };
        let found = vec![rowgroup(), ColumnstoreRowgroup { row_group_id: 1, ..rowgroup() }];
        let answer = ColumnstoreRowgroups::answer(found, &index(), &asked, &context).unwrap();
        (answer.coverage.state, answer.rows.len())
    };
    assert_eq!(state(2), (SourceState::Collected, 2));
    assert_eq!(state(1), (SourceState::Partial, 1));
}
