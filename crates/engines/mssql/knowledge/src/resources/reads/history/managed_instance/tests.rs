use super::fixture::layout_rows;
use super::*;
use crate::catalog::MssqlCatalogAvailability;
use crate::row::{NativeRow, Val, replace, text};
use culprit_model::ErrorCode;

#[test]
fn native_layout_permissions_visibility_and_sql_types_do_not_turn_missing_into_zero() {
    for (change, status, code) in [
        ("denied", MssqlCatalogAvailability::PermissionDenied, ErrorCode::PermissionDenied),
        ("missing", MssqlCatalogAvailability::Unknown, ErrorCode::QueryFailed),
        ("unsupported", MssqlCatalogAvailability::Unsupported, ErrorCode::Unsupported),
    ] {
        let rows = match change {
            "denied" => layout_rows().iter().map(|row| replace(row, &[("server_state", Val::Int(0))])).collect(),
            "missing" => vec![NativeRow::of(&[
                ("server_state", Val::Int(1)),
                ("server_performance_state", Val::Int(1)),
                ("native_object_id", Val::Null),
                ("native_column", Val::Null),
            ])],
            _ => layout_rows()
                .iter()
                .map(|row| {
                    if text(row, "native_column").unwrap() == "end_time" {
                        replace(row, &[("native_type", Val::Int(42))])
                    } else {
                        row.clone()
                    }
                })
                .collect(),
        };
        let layout = decode_layout(&rows, 16).unwrap();
        assert!(!layout.available(), "{change}");
        assert_eq!(layout.native.interval, status, "{change}");
        assert_eq!(layout.unavailable_code(), code, "{change}");
    }
    let denied =
        layout_rows().iter().map(|row| replace(row, &[("server_performance_state", Val::Int(0))])).collect::<Vec<_>>();
    assert!(!decode_layout(&denied, 16).unwrap().available());
    assert!(
        decode_layout(&denied, 15).unwrap().available(),
        "the view requires server state, while the independent sys_info owner follows its versioned permission"
    );
}
#[test]
fn contradictory_or_duplicate_layout_rows_are_not_an_available_native_contract() {
    let mut duplicate = layout_rows();
    duplicate.push(duplicate[0].clone());
    assert!(decode_layout(&duplicate, 16).is_err());
    let mut changed = layout_rows();
    changed[1] = replace(&changed[1], &[("native_object_id", Val::Int(100))]);
    assert!(decode_layout(&changed, 16).is_err());
}
