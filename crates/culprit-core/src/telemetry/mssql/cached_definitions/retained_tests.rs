use crate::telemetry::{ObjectDefinitionFact, ObjectDefinitionRecord, TelemetryRecord};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable, REDACTION_VERSION};
use culprit_mssql::plan_cache::definitions::MssqlRetainedPlanDefinition;
use culprit_mssql::test_support::type_schema::retained;

#[test]
fn retained_module_metadata_must_match_its_own_original_database_and_sql_handle() {
    let value = retained();
    assert!(value.is_valid());
    for change in ["database", "sql-handle", "placeholder-plan", "invalid-statement"] {
        let mut changed = value.clone();
        match change {
            "database" => changed.module_parameters.as_mut().unwrap().database_id = 8,
            "sql-handle" => changed.module_parameters.as_mut().unwrap().sql_handle = "0x0301".into(),
            "placeholder-plan" => changed.context.identity.plan_handle = "0x0000".into(),
            _ => {
                let mut raw = serde_json::to_value(&changed).unwrap();
                raw["statement"]["payload"]["sha256"] = serde_json::json!("not-a-digest");
                assert!(serde_json::from_value::<MssqlRetainedPlanDefinition>(raw).is_err());
                changed.statement.payload = DefinitionPayload::Available {
                    text: "SELECT 1".into(),
                    sha256: culprit_model::Digest::sha256(b"other"),
                    redaction_version: REDACTION_VERSION,
                    recompile_on_execution: None,
                    cut_by_source: false,
                }
            }
        }
        assert!(!changed.is_valid(), "{change}");
    }
    let mut unavailable = value;
    unavailable.statement.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    assert!(unavailable.is_valid(), "known declarations and unreadable statement text stay separate facts");
}

#[test]
fn retained_statement_and_plan_redact_together_and_have_two_exact_payload_references() {
    let mut value = retained();
    let fingerprints = (value.statement.native_sha256.clone(), value.batch_plan.native_sha256.clone());
    value.redact();
    assert!(value.is_valid());
    assert_eq!((value.statement.native_sha256.clone(), value.batch_plan.native_sha256.clone()), fingerprints);
    let original = serde_json::to_value(&value).unwrap();
    assert!(!original.to_string().contains("9264"));
    let record = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(
            "retained-plan-source".into(),
            ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlRetainedPlan(
                Box::new(value),
            ))),
        )
        .unwrap(),
    );
    let fields = record.definition_payloads().collect::<Vec<_>>();
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].pointer, "/record/data/fact/data/fact/data/statement/payload");
    assert_eq!(fields[1].pointer, "/record/data/fact/data/fact/data/batch_plan/payload");
    let encoded = serde_json::json!({"record": &record});
    for field in fields {
        assert_eq!(encoded.pointer(field.pointer.as_ref()).unwrap(), &serde_json::to_value(field.payload).unwrap());
    }
}
