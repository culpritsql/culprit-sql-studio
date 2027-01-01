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
        &replace(
            &row(),
            &[("boundary_bytes", Val::Int(raw.len() as i64 * 2)), ("boundary_value", Val::Text(raw.into()))],
        ),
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
            &[
                ("value_is_null", Val::Int(1)),
                ("native_value_type", Val::Null),
                ("boundary_bytes", Val::Int(8)),
                ("boundary_value", Val::Text("NULL".into())),
            ],
        ),
        MAX_CATALOG_EXPRESSION_BYTES,
    )
    .unwrap();
    assert_eq!(null.definition.boundary_id, Some(1));
    assert_eq!(null.definition.value_is_null, Some(true));
    let empty = decode(
        &replace(
            &row(),
            &[
                ("fanout", Val::Int(1)),
                ("boundary_id", Val::Null),
                ("value_is_null", Val::Null),
                ("native_value_type", Val::Null),
                ("boundary_bytes", Val::Null),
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
    assert!(!select_sql(Selection::BaseStorage, 1024).contains("boundary_id OPTION("), "the server sorts no wide rows");
}
#[tokio::test]
async fn missing_or_oversized_values_remain_explicit_and_native_errors_never_retry() {
    let oversized =
        decode(&replace(&row(), &[("boundary_bytes", Val::Int(100)), ("boundary_value", Val::Null)]), 50).unwrap();
    assert!(matches!(
        oversized.definition.display_value.unwrap().payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
    ));
    let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    assert!(application(&mut reader).await.is_err());
    assert_eq!(reader.calls.len(), 1);
    let all = select_sql(Selection::AllIndexes(CatalogWindow::Between), 1024);
    assert!(all.contains("LEFT JOIN sys.partition_range_values") && !all.contains("index_id IN(0,1)"));
    assert!(select_sql(Selection::BaseStorage, 1024).contains("MAXDOP 1"));
    assert!(decode(&replace(&row(), &[("boundary_id", Val::Int(2))]), MAX_CATALOG_EXPRESSION_BYTES).is_err());
}
