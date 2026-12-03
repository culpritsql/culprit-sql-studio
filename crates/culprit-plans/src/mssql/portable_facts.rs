//! Saved-wire presence of Showplan facts before their typed readers can normalize them away.

use crate::portable_shape::{FactScope, RawFact};

fn table_variable_or_parameter(input: &serde_json::Value) -> bool {
    matches!(
        input.get("kind").and_then(serde_json::Value::as_str),
        Some("table-valued-parameter" | "local-table-variable")
    )
}

pub(crate) const RAW_CLAIMS: &[RawFact] = &[
    RawFact::present(FactScope::Plan, "current_type_schema"),
    RawFact::present(FactScope::Plan, "memory_grant_feedback"),
    RawFact::present(FactScope::Runtime, "page_server_io"),
    RawFact::present(FactScope::Operator, "scan_completion"),
    RawFact::when(FactScope::Operator, "relational_input", table_variable_or_parameter),
    RawFact::present(FactScope::Plan, "parameter_context"),
    RawFact::present(FactScope::Plan, "compile_ms"),
    RawFact::present(FactScope::Plan, "compile_cpu_ms"),
    RawFact::present(FactScope::Plan, "compile_memory_kb"),
    RawFact::present(FactScope::Plan, "memory_desired_kb"),
    RawFact::present(FactScope::Plan, "memory_requested_kb"),
    RawFact::present(FactScope::Plan, "memory_granted_kb"),
    RawFact::present(FactScope::Plan, "memory_max_used_kb"),
    RawFact::present(FactScope::Plan, "memory_grant_wait_ms"),
    RawFact::present(FactScope::Plan, "udf_elapsed_ms"),
    RawFact::present(FactScope::Plan, "udf_cpu_ms"),
    RawFact::present(FactScope::Plan, "cost_threshold_for_parallelism"),
    RawFact::present(FactScope::Plan, "degree_of_parallelism"),
    RawFact::present(FactScope::Plan, "used_threads"),
    RawFact::present(FactScope::Plan, "cardinality_estimator"),
    RawFact::present(FactScope::Plan, "server_maxdop"),
    RawFact::present(FactScope::Plan, "database_maxdop"),
    RawFact::present(FactScope::Operator, "access_rows"),
    RawFact::present(FactScope::Operator, "serial_execution_count"),
    RawFact::present(FactScope::Operator, "parallel_threads"),
    RawFact::present(FactScope::Operator, "estimated_rows_without_goal"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PortablePlan,
        admission::{BUILTIN_PLAN_FORMATS, PlanReadError, PlanRoster},
    };
    use culprit_core::{Engine, EngineRefusal, Plan, Roster};
    use serde_json::json;

    #[test]
    fn raw_showplan_claims_match_the_typed_owners_before_normalization() {
        let baseline = crate::parse_plan(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#).unwrap();
        let mut baseline = serde_json::to_value(baseline).unwrap();
        baseline["root"]["runtime"] = json!({"thread_rows":[]});
        let oracle = Roster::new([Engine::Postgres]).unwrap();
        let full = culprit_core::builtin_roster();
        let reader = PlanRoster::new(&full, BUILTIN_PLAN_FORMATS);
        let schema = culprit_core::telemetry::MssqlCurrentTypeSchema::unavailable(
            "2026-11-19T12:00:00Z".into(),
            culprit_core::telemetry::MssqlCurrentTypeSchemaStatus::Restricted,
        );
        let cases = [
            ("/facts", "current_type_schema", serde_json::to_value(schema).unwrap(), json!({"observed_at":"invalid"})),
            (
                "/facts",
                "memory_grant_feedback",
                json!({
                    "state":"unrecognized", "previous_grant_kb":"1", "runtime_observed":false, "issues":[]
                }),
                json!({"state":"unrecognized", "previous_grant_kb":"invalid", "runtime_observed":false, "issues":[]}),
            ),
            (
                "/root/runtime",
                "page_server_io",
                json!({
                    "threads_observed":1, "reads":"2", "read_aheads":"0", "lob_reads":"0", "lob_read_aheads":"0", "issues":[]
                }),
                json!({"threads_observed":0, "reads":"invalid"}),
            ),
            (
                "/root/facts",
                "scan_completion",
                json!({"parallel":false,"threads":[{"thread":0,"executions":"1"}]}),
                json!({"threads":[]}),
            ),
            (
                "/root/facts",
                "relational_input",
                json!({"kind":"table-valued-parameter","provenance":"native-parameter-metadata"}),
                json!({"kind":"table-valued-parameter","provenance":"unresolved"}),
            ),
        ];
        let ordinary = baseline.to_string();
        let envelope = PortablePlan::from_wire(&ordinary).unwrap();
        assert!(RAW_CLAIMS.iter().all(|claim| !envelope.carries(*claim)));
        for (index, (at, field, valid, normalized_away)) in cases.into_iter().enumerate() {
            let mut document = baseline.clone();
            document.pointer_mut(at).unwrap()[field] = valid;
            let source = document.to_string();
            let typed: Plan = serde_json::from_str(&source).unwrap();
            assert!(oracle.admit_value(&typed).is_err(), "{field} lost its typed owner");
            let envelope = PortablePlan::from_wire(&source).unwrap();
            assert_eq!(RAW_CLAIMS.iter().position(|claim| envelope.carries(*claim)), Some(index), "{field}");
            assert_eq!(RAW_CLAIMS.iter().filter(|claim| envelope.carries(**claim)).count(), 1);
            document["engine"] = "mssql".into();
            let mut decoder_calls = 0;
            reader.decode_portable(&document.to_string(), |_, _| decoder_calls += 1).unwrap();
            assert_eq!(decoder_calls, 1, "{field}");
            document["engine"] = "postgres".into();
            for wrong in [source, {
                document.pointer_mut(at).unwrap()[field] = normalized_away;
                document.to_string()
            }] {
                assert!(matches!(
                    reader.decode_portable(&wrong, |step, _| panic!("{field} entered {step:?}")),
                    Err(PlanReadError::Refused(EngineRefusal::InvalidSource)),
                ));
            }
        }

        let mut portable = baseline;
        portable["root"]["facts"]["relational_input"] = json!({"kind":"temporary-table","provenance":"native-plan"});
        let typed: Plan = reader.decode_portable(&portable.to_string(), |_, _| {}).unwrap();
        assert!(oracle.admit_value(&typed).is_ok());
        portable["root"]["facts"]["relational_input"] =
            json!({"kind":"local-table-variable","provenance":"native-declaration"});
        let typed: Plan = serde_json::from_value(portable.clone()).unwrap();
        assert!(oracle.admit_value(&typed).is_err());
        let text = portable.to_string();
        assert!(matches!(
            reader.decode_portable(&text, |step, _| panic!("entered {step:?}")),
            Err(PlanReadError::Refused(EngineRefusal::InvalidSource)),
        ));
    }

    #[test]
    fn raw_showplan_reducers_cover_each_new_typed_claim() {
        use crate::portable_shape::raw_claim_tests::{NormalizationCase as Case, assert_normalization_claims};
        use FactScope::{Operator, Plan};

        let mut cases = vec![Case::new(
            Plan,
            "parameter_context",
            json!({"retrieved_from_cache":false,"parameters":[],"uses":[],"issues":[]}),
            json!({"retrieved_from_cache":false,"parameters":[],"uses":[],"issues":["unbound-statement"]}),
        )];
        cases.extend(
            [
                "compile_ms",
                "compile_cpu_ms",
                "compile_memory_kb",
                "memory_desired_kb",
                "memory_requested_kb",
                "memory_granted_kb",
                "memory_max_used_kb",
                "memory_grant_wait_ms",
                "udf_elapsed_ms",
                "udf_cpu_ms",
                "cost_threshold_for_parallelism",
                "degree_of_parallelism",
                "used_threads",
                "cardinality_estimator",
                "server_maxdop",
                "database_maxdop",
            ]
            .map(|field| Case::number(Plan, field)),
        );
        cases.extend([
            Case::new(
                Operator,
                "access_rows",
                json!({"estimated_per_execution":0}),
                json!({"estimated_per_execution":-1}),
            ),
            Case::new(Operator, "serial_execution_count", json!("1"), json!("0")),
            Case::number(Operator, "parallel_threads"),
            Case::number(Operator, "estimated_rows_without_goal"),
        ]);
        assert_normalization_claims(&RAW_CLAIMS[5..], cases, &[Engine::Mssql]);
    }
}
