#[cfg(test)]
mod tests {
    use crate::{resources::test_support::replace, value::Val};
    use culprit_core::{
        evidence::test_support::scalar_plan_diagnostics::{MAX_DIAGNOSTIC_BYTES, describe},
        telemetry::*,
    };

    fn source() -> CollectionDescription {
        crate::plan_fixture::test_source(SnapshotDataset::RetainedPlans)
    }
    fn limits() -> crate::retained_definitions::Layout {
        crate::retained_definitions::Layout {
            maximum_bytes: 128 * 1024,
            maximum_statement_bytes: crate::actual::retained::MAX_STATEMENT_BYTES,
            database_setting: Some(true),
        }
    }

    #[test]
    fn selected_original_diagnostics_keep_structural_states_without_values_sql_xml_or_names() {
        let row = crate::retained_definitions::tests::tvp_row();
        let xml=crate::read::text(&row,"query_plan").unwrap().replace("</QueryPlan>",r#"<ParameterList><ColumnReference Column="@private_parameter_name_canary" ParameterDataType="nvarchar(64)" ParameterCompiledValue="N'private-compiled-canary'" ParameterRuntimeValue="N'private-runtime-canary'"/></ParameterList></QueryPlan>"#);
        let row = replace(
            &row,
            &[("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)), ("query_plan", Val::Text(xml))],
        );
        let definition = crate::retained_definitions::decode(&row, &limits(), Some(&source())).unwrap();
        let diagnostic = describe(&source(), &definition);
        assert_eq!(diagnostic["source_supports_parameter_proof"], true);
        assert_eq!(diagnostic["original_plan_available"], true);
        assert_eq!(diagnostic["redacted_payload_structure"]["parameter_list_count_capped_at_two"], 1);
        let encoded = serde_json::to_string(&diagnostic).unwrap();
        assert!(encoded.len() <= MAX_DIAGNOSTIC_BYTES);
        for secret in [
            "private-compiled-canary",
            "private-runtime-canary",
            "@private_parameter_name_canary",
            "SELECT id FROM",
            "<ShowPlanXML",
        ] {
            assert!(!encoded.contains(secret));
        }
    }

    #[test]
    fn diagnostics_distinguish_missing_parameter_list_unmatched_native_hash_and_unavailable_payload() {
        let row = crate::retained_definitions::tests::tvp_row();
        let definition = crate::retained_definitions::decode(&row, &limits(), Some(&source())).unwrap();
        let diagnostic = describe(&source(), &definition);
        assert_eq!(diagnostic["redacted_payload_structure"]["native_selection_succeeded"], true);
        assert_eq!(diagnostic["redacted_payload_structure"]["parameter_list_count_capped_at_two"], 0);
        let different = replace(&row, &[("query_hash", Val::Text("0xFEDCBA9876543210".into()))]);
        let different = crate::retained_definitions::decode(&different, &limits(), Some(&source())).unwrap();
        let diagnostic = describe(&source(), &different);
        assert_eq!(diagnostic["redacted_payload_structure"]["native_selection_succeeded"], false);
        assert_eq!(diagnostic["redacted_payload_structure"]["matching_statement_count_capped_at_two"], 0);
        let mut missing = definition;
        missing.relational_input_proof = None;
        missing.parameter_context_proof = None;
        missing.batch_plan.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SourceUnavailable };
        missing.batch_plan.native_sha256 = None;
        assert!(missing.is_valid());
        let diagnostic = describe(&source(), &missing);
        assert_eq!(diagnostic["original_plan_available"], false);
        assert_eq!(diagnostic["redacted_payload_structure"]["payload_available"], false);
    }
    #[test]
    fn root_only_showplan_without_query_plan_does_not_become_parameter_proof() {
        let row = crate::retained_definitions::tests::tvp_row();
        let xml = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementType="SELECT" StatementText="SELECT id FROM @Rows" QueryHash="0x0123456789ABCDEF"/></Statements></Batch></BatchSequence></ShowPlanXML>"#;
        let row = replace(
            &row,
            &[("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)), ("query_plan", Val::Text(xml.into()))],
        );
        let definition = crate::retained_definitions::decode(&row, &limits(), Some(&source())).unwrap();
        assert!(definition.parameter_context_proof.is_none());
        let diagnostic = describe(&source(), &definition);
        assert_eq!(diagnostic["original_plan_available"], true);
        assert_eq!(diagnostic["redacted_payload_structure"]["candidate_statement_count_capped_at_two"], 0);
        assert_eq!(diagnostic["redacted_payload_structure"]["relop_count_capped_at_two"], 0);
        assert_eq!(diagnostic["redacted_payload_structure"]["has_runtime_information"], false);
        assert_eq!(diagnostic["parsed_parameter_context_present"], false);
    }
}
