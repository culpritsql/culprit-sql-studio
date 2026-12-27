use super::super::tests::{context, granted_policy, redacted_policy};
use super::*;
use crate::catalog::{
    MssqlCatalogAvailability::{Available, PermissionDenied},
    tables::{MssqlTableTemporalConfiguration, TableCatalogOriginal, temporal_report},
};
use culprit_model::{LocalizedText, SourceId, SourceOutcome, SourceState};

#[test]
fn an_answer_keeps_every_setting_and_limitation_and_no_key_of_a_row() {
    let configuration = MssqlTableTemporalConfiguration {
        temporal_type_availability: Available,
        temporal_type: Some(2),
        temporal_type_desc_availability: Available,
        temporal_type_desc: Some("SYSTEM_VERSIONED_TEMPORAL_TABLE".into()),
        history_table_id_availability: Available,
        history_table_id: Some(123),
        history_retention_period_availability: PermissionDenied,
        history_retention_period: None,
        history_retention_period_unit_availability: PermissionDenied,
        history_retention_period_unit: None,
        history_retention_period_unit_desc_availability: PermissionDenied,
        history_retention_period_unit_desc: None,
    };
    let key = Some("private-original-reference".into());
    let entry = temporal_report::entry("dbo", "Orders", key, &configuration).unwrap();
    let source = SourceOutcome {
        source: SourceId::parse(TABLES).unwrap(),
        state: SourceState::Partial,
        reason: Some(LocalizedText::engine("the words of the server")),
    };
    let original = TableCatalogOriginal { context: &context(), native_rows: 9, read_complete: false };
    let report = temporal_report::report(vec![entry; 9], Some(&source), Some(original));
    let value = shown(&report, redacted_policy());
    assert_eq!(value["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!((&value["entries_limited"], &value["read_complete"]), (&json!(true), &json!(false)));
    assert_eq!(value["entries"][0]["fields"], json!(report.entries[0].fields));
    assert_eq!(value["qualification"], report.qualification);
    assert_eq!(value["limitations"], json!(report.limitations));
    for hidden in ["private-original-reference", "observation_key", "private-host.invalid", "the words of the server"] {
        assert!(!value.to_string().contains(hidden), "{hidden}");
    }
    assert_eq!(shown(&report, granted_policy())["source_reason"], "the words of the server");
}
