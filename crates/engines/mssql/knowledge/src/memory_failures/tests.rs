//! How the server's reports of failed memory requests are kept.
use crate::memory_failures::{
    MAX_MEMORY_FAILURE_JSON_UTF16, MemoryFailureJsonDocument, MemoryFailureJsonQualification,
    MssqlOutOfMemoryObservation,
};
use crate::test_support::memory_failures::observation;
use serde_json::json;

#[test]
fn signed_native_measurements_nulls_and_unknown_json_members_roundtrip_exactly() {
    let native = observation();
    assert!(native.is_valid());
    let restored: MssqlOutOfMemoryObservation = serde_json::from_value(serde_json::to_value(&native).unwrap()).unwrap();
    assert_eq!(restored, native);
    assert_eq!(restored.available_physical_memory_mb, -1);
    assert_eq!(restored.allocation_potential_memory_mb, i32::MIN);
    assert_eq!(restored.process_memory_usage_mb, i32::MAX);
    assert_eq!(restored.initial_job_object_memory_limit_mb, None);
    assert_eq!(restored.current_job_object_memory_limit_mb, Some(-1));
    assert_eq!(restored.possible_non_sos_leaked_memory_mb, Some(0));
    assert!(restored.top_memory_clerks.unwrap().raw.contains("future_member"));
}

#[test]
fn sql_null_json_null_and_empty_native_document_are_distinct() {
    let null = MemoryFailureJsonDocument::from_raw("null").unwrap();
    let empty = MemoryFailureJsonDocument::from_raw("").unwrap();
    assert_eq!(null.qualification, MemoryFailureJsonQualification::Parsed);
    assert_eq!(empty.qualification, MemoryFailureJsonQualification::Unparsed);
    assert_ne!(
        serde_json::to_value(Some(null)).unwrap(),
        serde_json::to_value(None::<MemoryFailureJsonDocument>).unwrap()
    );
    assert_ne!(serde_json::to_value(Some(empty)).unwrap(), json!(null));
}

#[test]
fn native_document_bounds_use_utf16_units_and_never_truncate() {
    for raw in [format!("\"{}\"", "界".repeat(3998)), format!("\"{}\"", "😀".repeat(1999))] {
        assert_eq!(raw.encode_utf16().count(), MAX_MEMORY_FAILURE_JSON_UTF16);
        let document = MemoryFailureJsonDocument::from_raw(raw.clone()).unwrap();
        assert!(document.is_valid());
        assert_eq!(document.raw, raw);
        assert_eq!(document.qualification, MemoryFailureJsonQualification::Parsed);
    }
    for raw in ["a".repeat(4001), "😀".repeat(2001), "界".repeat(4001)] {
        assert!(MemoryFailureJsonDocument::from_raw(raw.clone()).is_err());
        assert!(!MemoryFailureJsonDocument { raw, qualification: MemoryFailureJsonQualification::Unparsed }.is_valid());
    }
}

#[test]
fn document_qualification_cannot_be_forged_or_skip_trailing_input() {
    for (raw, qualification) in [
        ("{broken", MemoryFailureJsonQualification::Parsed),
        ("{}", MemoryFailureJsonQualification::Unparsed),
        ("{} []", MemoryFailureJsonQualification::Parsed),
    ] {
        assert!(!MemoryFailureJsonDocument { raw: raw.into(), qualification }.is_valid());
    }
}

#[test]
fn native_codes_preserve_unknown_values_and_enforce_sql_widths() {
    let mut native = observation();
    native.oom_cause = u8::MAX;
    native.oom_factor = u8::MAX;
    native.oom_cause_desc = "😀".repeat(15);
    assert!(native.is_valid());
    native.oom_cause_desc.push('x');
    assert!(!native.is_valid());
    for (field, value) in [
        ("oom_cause", json!(-1)),
        ("oom_factor", json!(256)),
        ("process_memory_usage_mb", json!(i64::from(i32::MAX) + 1)),
        ("available_physical_memory_mb", json!(i64::from(i32::MIN) - 1)),
    ] {
        let mut row = serde_json::to_value(observation()).unwrap();
        row[field] = value;
        assert!(serde_json::from_value::<MssqlOutOfMemoryObservation>(row).is_err(), "{field}");
    }
}
