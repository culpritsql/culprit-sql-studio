use super::*;
use crate::value::{Rec, Val};

fn field(name: &str, value: &str) -> Rec {
    Rec::of(&[("name", Val::Text(name.into())), ("value", Val::Text(value.into()))])
}

#[test]
fn changing_the_owned_filename_preserves_native_parameters_and_exact_original_state() {
    let original = OriginalTarget {
        options: TargetOptions::from_rows(vec![
            field("filename", r"C:\SQL logs\original's.xel"),
            field("max_file_size", "16"),
            field("max_rollover_files", "0"),
        ])
        .unwrap(),
        directory: r"C:\SQL logs\".into(),
        running: false,
    };
    let installed = original.install_sql("/native/nonce.xel");
    assert!(installed.contains("SET filename=N'/native/nonce.xel',max_file_size=(16),max_rollover_files=(0)"));
    let restored = original.restore_sql();
    assert!(
        restored.contains(r"SET filename=N'C:\SQL logs\original''s.xel',max_file_size=(16),max_rollover_files=(0)")
    );
    assert!(!restored.contains("STATE=START"));
    let running = OriginalTarget { running: true, ..original };
    assert!(running.restore_sql().contains("STATE=START"));
}

#[test]
fn omitted_and_zero_native_parameters_remain_distinct_and_unrestorable_fields_are_refused() {
    let absent = TargetOptions::from_rows(vec![field("filename", "original.xel")]).unwrap();
    assert_eq!(absent.with_filename("owned.xel"), "filename=N'owned.xel'");
    let zero = TargetOptions::from_rows(vec![field("filename", "original.xel"), field("max_file_size", "0")]).unwrap();
    assert_eq!(zero.with_filename("owned.xel"), "filename=N'owned.xel',max_file_size=(0)");
    for rows in [
        vec![],
        vec![field("filename", "a.xel"), field("filename", "b.xel")],
        vec![field("filename", "a.xel"), field("unknown_target_parameter", "4")],
        vec![field("filename", "a.xel"), field("max_rollover_files", "not-an-integer")],
    ] {
        assert!(TargetOptions::from_rows(rows).is_err());
    }
}
