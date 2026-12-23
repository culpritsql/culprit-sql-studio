use super::fixture::{TargetOptions, field};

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
