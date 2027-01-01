use super::fixture::{decode, row};
use super::*;
use crate::catalog::sql::{CatalogWindow, PartitionSelection as Selection, partitions as select_sql};
use crate::row::{Val, replace};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_protocol::CollectionStop;

#[test]
fn a_boundary_keeps_its_layout_and_direction_while_dates_and_tenant_values_stay_hidden() {
    let native = decode(&row(), MAX_CATALOG_EXPRESSION_BYTES).unwrap();
    assert!(native.definition.boundary_on_right);
    assert_eq!(native.definition.display_value.as_ref().unwrap().native_sha256, None);
    let DefinitionPayload::Available { text, .. } = &native.definition.display_value.as_ref().unwrap().payload else {
        panic!("date bound")
    };
    assert!(!text.contains("2026-11-10T00:00:00.1234567"));
    assert_eq!(text, "'?'");
    let raw = "N'tenant-secret'";
    let private = decode(
        &replace(&row(), &[("boundary_value", Val::Text("tenant-secret".into()))]),
        MAX_CATALOG_EXPRESSION_BYTES,
    )
    .unwrap();
    assert_eq!(private.raw_display_value.as_deref(), Some(raw));
    assert!(!serde_json::to_string(&private.definition).unwrap().contains("tenant-secret"));
    assert!(private.application_bound().unwrap().contains("tenant-secret"));
}
#[test]
fn native_null_is_a_boundary_and_does_not_mean_a_function_has_no_boundaries() {
    let null = decode(
        &replace(
            &row(),
            &[("value_is_null", Val::Int(1)), ("native_value_type", Val::Null), ("boundary_value", Val::Null)],
        ),
        MAX_CATALOG_EXPRESSION_BYTES,
    )
    .unwrap();
    assert_eq!(null.definition.boundary_id, Some(1));
    assert_eq!(null.definition.value_is_null, Some(true));
    assert_eq!(null.raw_display_value.as_deref(), Some("NULL"));
    let empty = decode(
        &replace(
            &row(),
            &[
                ("fanout", Val::Int(1)),
                ("boundary_id", Val::Null),
                ("value_is_null", Val::Null),
                ("native_value_type", Val::Null),
                ("boundary_value", Val::Null),
            ],
        ),
        MAX_CATALOG_EXPRESSION_BYTES,
    )
    .unwrap();
    assert!(empty.definition.boundary_id.is_none());
    assert!(empty.definition.display_value.is_none());
    assert!(empty.application_bound().is_none());
    let left =
        decode(&replace(&row(), &[("boundary_value_on_right", Val::Int(0))]), MAX_CATALOG_EXPRESSION_BYTES).unwrap();
    assert!(left.application_bound().unwrap().contains("LESS THAN OR EQUAL"));
}
/// The server sends the value once and without quotes, so the text is written here. It has to be the one that SQL Server
/// writes in a statement: a binary value has no quotes, and a quote in a text stands there twice.
#[test]
fn a_boundary_is_written_as_sql_server_writes_it() {
    let written = |kind: &str, number, value: &str| {
        let fields = [
            ("parameter_type", Val::Text(kind.into())),
            ("native_value_type", Val::Text(kind.into())),
            ("system_type_id", Val::Int(number)),
            ("boundary_value", Val::Text(value.into())),
        ];
        decode(&replace(&row(), &fields), 50).unwrap()
    };
    for (kind, number, value, literal) in [
        ("int", 56, "804512", "N'804512'"),
        ("nvarchar", 231, "O'Hara's", "N'O''Hara''s'"),
        ("varbinary", 165, "0x0A27", "0x0A27"),
        ("binary", 173, "0x0A27", "0x0A27"),
    ] {
        assert_eq!(written(kind, number, value).raw_display_value.as_deref(), Some(literal));
    }
    // 50 bytes are 25 characters with the three around the value, and a longer one has no text at all.
    assert!(written("varchar", 167, &"x".repeat(22)).raw_display_value.is_some());
    assert!(written("varchar", 167, &"x".repeat(23)).raw_display_value.is_none());
    let sql = select_sql(Selection::AllIndexes(CatalogWindow::Between));
    assert!(sql.contains("CASE WHEN pp.system_type_id IN(165,173) THEN"));
    assert_eq!(sql.matches("prv.value").count(), 4, "each place makes the value again");
}
/// The server reads every index for each scheme if it may start with the schemes.
#[test]
fn the_partitioned_indexes_are_set_aside_first_and_the_boundaries_come_in_their_order() {
    for selection in [Selection::BaseStorage, Selection::AllIndexes(CatalogWindow::Between)] {
        let sql = select_sql(selection);
        let (aside, rows) = sql.split_once("SELECT TOP (@P1)").unwrap();
        assert!(aside.contains("PRIMARY KEY(object_id,index_id)") && aside.contains("FORCE ORDER"), "{aside}");
        assert_eq!(aside.contains("i.index_id IN(0,1)"), matches!(selection, Selection::BaseStorage));
        assert_eq!(aside.contains(" AND i.object_id BETWEEN "), matches!(selection, Selection::AllIndexes(_)));
        assert!(
            rows.contains("FROM @partitioned k JOIN sys.indexes i") && rows.contains("ORDER BY k.object_id OPTION(")
        );
    }
}
/// A check looks at the last boundary of a table.
#[tokio::test]
async fn the_boundaries_of_a_table_come_in_order_however_the_server_gives_them() {
    let boundary = |table, id| {
        replace(&row(), &[("object_id", Val::Int(table)), ("fanout", Val::Int(4)), ("boundary_id", Val::Int(id))])
    };
    let rows = [(101, 3), (100, 2), (100, 1), (101, 1), (100, 3), (101, 2)].map(|(table, id)| boundary(table, id));
    let values = application(&mut FakeRead::new(vec![Ok(rows.to_vec())])).await.unwrap();
    let order = values.iter().map(|value| (value.definition.table.object_id, value.definition.boundary_id.unwrap()));
    assert_eq!(order.collect::<Vec<_>>(), [(100, 1), (100, 2), (100, 3), (101, 1), (101, 2), (101, 3)]);
    assert!(!select_sql(Selection::BaseStorage).contains("boundary_id OPTION("), "the server sorts no wide rows");
}
#[tokio::test]
async fn missing_or_oversized_values_remain_explicit_and_native_errors_never_retry() {
    let oversized = decode(&replace(&row(), &[("boundary_value", Val::Text("x".repeat(23)))]), 50).unwrap();
    assert!(oversized.raw_display_value.is_none());
    assert!(matches!(
        oversized.definition.display_value.unwrap().payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
    ));
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    assert!(application(&mut reader).await.is_err());
    assert_eq!(reader.calls.len(), 1);
    let all = select_sql(Selection::AllIndexes(CatalogWindow::Between));
    assert!(all.contains("LEFT JOIN sys.partition_range_values") && !all.contains("index_id IN(0,1)"));
    assert!(select_sql(Selection::BaseStorage).contains("MAXDOP 1"));
    assert!(decode(&replace(&row(), &[("boundary_id", Val::Int(2))]), MAX_CATALOG_EXPRESSION_BYTES).is_err());
}
