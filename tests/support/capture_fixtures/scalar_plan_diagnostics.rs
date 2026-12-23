//! One selected sealed original supplies structural diagnostics after native shutdown. Values, SQL, XML and
//! native attribute text never enter this output; comparison of redacted text supplies no original binding.

use culprit_mssql::plan_cache::definitions::MssqlRetainedPlanDefinition;
use culprit_mssql::plan_cache::definitions::scope::{
    source_supports_parameter_context, source_supports_relational_inputs,
};

use culprit_core::telemetry::*;
use culprit_model::plan::DefinitionPayload;
use serde_json::{Value, json};

pub const MAX_DIAGNOSTIC_BYTES: usize = 4096;

#[cfg(feature = "mssql-native-tests")]
pub fn report(source: &CollectionDescription, definition: &MssqlRetainedPlanDefinition) {
    let diagnostic = describe(source, definition);
    let encoded = serde_json::to_string(&diagnostic).unwrap();
    assert!(encoded.len() <= MAX_DIAGNOSTIC_BYTES);
    eprintln!("owned retained scalar proof diagnostic: {encoded}");
}

pub fn describe(source: &CollectionDescription, definition: &MssqlRetainedPlanDefinition) -> Value {
    let parsed = culprit_core::analysis::mssql_plan_capture::parse_retained_definition(definition, source);
    let parameters = parsed.as_ref().ok().and_then(|plan| plan.facts().parameter_context.as_ref());
    json!({
        "source_supports_relational_proof":source_supports_relational_inputs(source),
        "source_supports_parameter_proof":source_supports_parameter_context(source),
        "original_scope_qualified":source.is_partition_qualified(),
        "original_plan_available":definition.batch_plan.payload.is_available(),
        "original_sql_available":definition.statement.payload.is_available(),
        "source_text_complete":definition.context.source_text_complete,
        "source_text_length_present":definition.context.source_text_bytes.is_some(),
        "plan_source_utf16_bytes":definition.batch_plan.source_utf16_bytes,
        "native_query_hash_present":definition.context.query_hash.is_some(),
        "native_plan_handle_present":definition.context.identity.has_plan_handle(),
        "native_sql_handle_present":definition.context.identity.has_sql_handle(),
        "relational_proof_present":definition.relational_input_proof.is_some(),
        "parameter_proof_present":definition.parameter_context_proof.is_some(),
        "module_parameters_present":definition.module_parameters.is_some(),
        "retained_parse_succeeded":parsed.is_ok(),
        "retained_parse_error_code":parsed.as_ref().err().map(|error|error.code),
        "parsed_parameter_context_present":parameters.is_some(),
        "parsed_parameter_count":parameters.map(|context|context.parameters.len()),
        "parsed_parameter_issues":parameters.map(|context|&context.issues),
        "redacted_payload_structure":payload_structure(definition),
        "redacted_text_comparison_is_original_authority":false,
    })
}

fn payload_structure(definition: &MssqlRetainedPlanDefinition) -> Value {
    let DefinitionPayload::Available { text: xml, .. } = &definition.batch_plan.payload else {
        return json!({"payload_available":false});
    };
    culprit_mssql_portable::plan::xml::read(xml, |document| {
        let Ok(document) = document else {
            return json!({"xml_readable":false});
        };
        let candidates =
            || document.descendants().filter(|node| culprit_mssql_portable::plan::query_plan_of(*node).is_some());
        let candidate_count = candidates().take(2).count();
        let relop_count = document
            .descendants()
            .filter(|node| node.is_element() && node.tag_name().name() == "RelOp")
            .take(2)
            .count();
        let has_runtime =
            document.descendants().any(|node| node.is_element() && node.tag_name().name() == "RunTimeInformation");
        let matching = candidates()
            .filter(|node| {
                definition.context.query_hash.as_deref().is_none_or(|hash| {
                    node.attribute("QueryHash").is_some_and(|native| native.eq_ignore_ascii_case(hash.trim()))
                })
            })
            .take(2)
            .count();
        let Ok(statement) =
            culprit_mssql_portable::plan::select_native_statement(&document, definition.context.query_hash.as_deref())
        else {
            return json!({"xml_readable":true,"candidate_statement_count_capped_at_two":candidate_count,"matching_statement_count_capped_at_two":matching,"native_selection_succeeded":false,"relop_count_capped_at_two":relop_count,"has_runtime_information":has_runtime});
        };
        let plan = culprit_mssql_portable::plan::query_plan_of(statement).unwrap();
        let sql = match &definition.statement.payload {
            DefinitionPayload::Available { text, .. } => Some(text.as_str()),
            _ => None,
        };
        json!({
            "xml_readable":true,"candidate_statement_count_capped_at_two":candidate_count,"matching_statement_count_capped_at_two":matching,"native_selection_succeeded":true,
            "relop_count_capped_at_two":relop_count,
            "contains_data_access_operator":plan.descendants().any(|node|node.is_element()&&matches!(node.attribute("PhysicalOp"),Some("Table Scan"|"Index Scan"|"Clustered Index Scan"|"Index Seek"|"Clustered Index Seek"))),
            "selected_statement_is_simple":statement.tag_name().name()=="StmtSimple",
            "query_plan_count_capped_at_two":statement.children().filter(|node|node.is_element()&&node.tag_name().name()=="QueryPlan").take(2).count(),
            "parameter_list_count_capped_at_two":plan.children().filter(|node|node.is_element()&&node.tag_name().name()=="ParameterList").take(2).count(),
            "has_runtime_information":plan.descendants().any(|node|node.is_element()&&node.tag_name().name()=="RunTimeInformation"),
            "statement_text_matches_redacted_sql":sql.is_some()&&statement.attribute("StatementText").map(str::trim)==sql.map(str::trim),
        })
    })
}
