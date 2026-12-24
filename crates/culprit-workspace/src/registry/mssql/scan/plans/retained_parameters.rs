use super::{bind_retained_row, insights_for, mssql_owner, retained_base_row, roster};
use culprit_core::{analysis::mssql_plan_capture::parse_retained_definition, telemetry::*};
use culprit_model::Counter;
use culprit_model::{CaptureIdentity, error_detail::DeliveryProblem};
use culprit_model::{
    error::ErrorDetail,
    plan::facts::{PlanParameterComparison as Comparison, PlanParameterIssue as Issue},
};
use culprit_mssql::plan_cache::definitions::MssqlRetainedPlanDefinition;
use culprit_mssql::plan_cache::definitions::scope::{
    bind_retained_parameter_context, parameter_context_matches_source,
};
use culprit_mssql::plan_capture::{
    CachedInputContext, PlanInputOrigin, original_statement_evidence, parse_cached_statement,
};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::replace;
use culprit_protocol::{CollectionBudget, SourcePartition};

const SQL: &str = "SELECT customer FROM dbo.orders WHERE customer=@customer";
const XML: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT customer FROM dbo.orders WHERE customer=@customer" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan>
<ParameterList><ColumnReference Column="@customer" ParameterDataType="nvarchar(4000)" ParameterCompiledValue="N'private-compiled-canary'" ParameterRuntimeValue="N'private-runtime-canary'"/></ParameterList>
<RelOp NodeId="7" PhysicalOp="Index Seek" LogicalOp="Index Seek" Parallel="false" EstimateRows="100" EstimatedRowsRead="100" EstimatedTotalSubtreeCost="1">
<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10000" ActualRowsRead="10000" ActualExecutions="1"/></RunTimeInformation>
<IndexScan><Object Database="[app]" Schema="[dbo]" Table="[orders]" Index="[ix_customer]"/>
<SeekPredicates><SeekPredicateNew><SeekKeys><Prefix ScanType="EQ"><RangeColumns><ColumnReference Table="[orders]" Column="customer"/></RangeColumns>
<RangeExpressions><ScalarOperator ScalarString="[@customer]"><Identifier><ColumnReference Column="@customer"/></Identifier></ScalarOperator></RangeExpressions>
</Prefix></SeekKeys></SeekPredicateNew></SeekPredicates></IndexScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

fn parameter_row(sql: Option<&str>, xml: &str, start_offset: i64, end_offset: i64) -> NativeRow {
    replace(
        &retained_base_row(),
        &[
            ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
            ("statement_start_offset", Val::Int(start_offset)),
            ("statement_end_offset", Val::Int(end_offset)),
            ("source_text_bytes", sql.map_or(Val::Null, |sql| Val::Int((sql.encode_utf16().count() * 2) as i64))),
            ("text_prefix", sql.map_or(Val::Null, |sql| Val::Text(sql.into()))),
            ("text_complete", Val::Int(i64::from(sql.is_some()))),
            ("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)),
            ("query_plan", Val::Text(xml.into())),
            ("execution_count", Val::Int(9_007_199_254_740_993)),
        ],
    )
}

async fn decode(sql: Option<&str>, xml: &str) -> (CollectionDescription, MssqlRetainedPlanDefinition) {
    bind_retained_row(parameter_row(sql, xml, 0, -1), CollectionBudget::default()).await.unwrap()
}

#[tokio::test]
async fn original_scalar_facts_and_node_access_are_identical_interactive_and_offline_without_literal_or_counter_borrowing()
 {
    let (source, definition) = decode(Some(SQL), XML).await;
    let proof = definition.parameter_context_proof.as_ref().unwrap();
    assert!(parameter_context_matches_source(proof, &source, &definition));
    assert_eq!(proof.context.parameters[0].comparison, Comparison::DifferentRepresentation);
    assert_eq!(proof.context.uses[0].node_id, 7);
    let original = parse_cached_statement(
        XML,
        CachedInputContext {
            statement: &definition.context,
            module_parameters: None,
            text: Some(SQL),
            origin: PlanInputOrigin::OriginalCapture { target: &source.target, partition: &source.partition },
        },
    )
    .unwrap();
    let offline = parse_retained_definition(&definition, &source).unwrap();
    assert_eq!(offline.facts().parameter_context, original.facts().parameter_context);
    assert_eq!(offline.root.facts().access_rows, original.root.facts().access_rows);
    assert_eq!(offline.root.facts().serial_execution_count.as_deref(), Some("1"));
    assert!(offline.facts().last_run_at.is_none());
    assert_eq!(definition.statement_executions, Some(Counter::new(9_007_199_254_740_993)));
    let insights = insights_for(&offline);
    let context = insights.iter().find(|insight| insight.rule.as_str() == "parameter-context").unwrap();
    assert_eq!(context.nodes, vec![7]);
    assert_eq!(context.impact, 0.0);
    assert!(context.fix_sql.is_none());
    assert!(insights.iter().filter(|insight| insight.rule.as_str() == "misestimate").all(|i| i.fix_sql.is_none()));
    let encoded = serde_json::to_string(&definition).unwrap();
    assert!(!encoded.contains("private-compiled-canary") && !encoded.contains("private-runtime-canary"));
}

#[tokio::test]
async fn missing_or_different_original_statement_never_gets_scalar_proof_from_a_matching_query_hash() {
    for sql in [None, Some("SELECT customer FROM dbo.other_orders WHERE customer=@customer")] {
        let (source, definition) = decode(sql, XML).await;
        assert!(definition.parameter_context_proof.is_none());
        let original = parse_cached_statement(
            XML,
            CachedInputContext {
                statement: &definition.context,
                module_parameters: None,
                text: sql,
                origin: PlanInputOrigin::OriginalCapture { target: &source.target, partition: &source.partition },
            },
        )
        .unwrap();
        let context = original.facts().parameter_context.as_ref().unwrap();
        assert!(context.issues.contains(&Issue::UnboundStatement));
        assert!(context.uses.is_empty());
        assert!(context.parameters.iter().all(|parameter| parameter.comparison == Comparison::Unavailable));
        let offline = parse_retained_definition(&definition, &source).unwrap();
        assert!(insights_for(&offline).iter().all(|insight| insight.rule.as_str() != "parameter-context"));
    }
}

#[tokio::test]
async fn native_statement_ambiguity_and_changed_source_never_choose_a_representative_parameter_context() {
    let statement = XML.split("<Statements>").nth(1).unwrap().split("</Statements>").next().unwrap();
    let duplicate = format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements>{statement}{statement}</Statements></Batch></BatchSequence></ShowPlanXML>"
    );
    let (source, definition) = decode(Some(SQL), &duplicate).await;
    assert!(definition.parameter_context_proof.is_none());
    assert!(parse_retained_definition(&definition, &source).is_err());
    let (source, definition) = decode(Some(SQL), XML).await;
    let mut changed = source;
    let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition else { panic!() };
    *epoch = Some("different-native-process".into());
    let error = parse_retained_definition(&definition, &changed).unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}

#[tokio::test]
async fn content_binding_cannot_replace_the_native_access_relationship_even_with_a_recomputed_digest() {
    let (source, mut definition) = decode(Some(SQL), XML).await;
    let mut facts = definition.parameter_context_proof.take().unwrap().context;
    facts.uses[0].node_id = 8;
    definition.parameter_context_proof = Some(bind_retained_parameter_context(&source, &definition, facts).unwrap());
    assert!(definition.is_valid(), "structural content binding is separate from native parser qualification");
    let error = parse_retained_definition(&definition, &source).unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}

#[tokio::test]
async fn native_xml_attribute_whitespace_keeps_original_parameter_proof_through_canonical_export_and_restore() {
    let roster = roster();
    let sql = SQL.replacen("SELECT ", "SELECT\r\n\t", 1);
    let xml = XML.replacen("StatementText=\"SELECT ", "StatementText=\"SELECT&#xD;&#xA;&#x9;", 1);
    let (source, definition) = decode(Some(&sql), &xml).await;
    let original_proof =
        definition.parameter_context_proof.clone().expect("original native statement is exactly bound");
    assert!(parameter_context_matches_source(&original_proof, &source, &definition));
    let original_native_sha = definition.batch_plan.native_sha256.clone();
    let record = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(
            source.observation.snapshot().unwrap().sources[0].source.clone(),
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlRetainedPlan(Box::new(definition)),
            )),
        )
        .unwrap(),
    );
    // This is the canonical structural boundary, not a claim of durable capture authentication.
    let capture = CaptureIdentity { observation_id: "controlled-original-parameter-proof".into(), revision: None };
    let first =
        ExportedRecord::new_in(&source, &capture, record, roster.require(&source.target.engine()).unwrap()).unwrap();
    let second = ExportedRecord::new_in(
        &source,
        &capture,
        first.record.clone(),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    assert_eq!(first, second, "canonical export may not change the content-bound original proof");
    let TelemetryRecord::ObjectDefinition(record) = &first.record else { panic!() };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlRetainedPlan(retained),
    )) = &record.fact
    else {
        panic!()
    };
    assert_eq!(retained.parameter_context_proof.as_ref(), Some(&original_proof));
    assert_eq!(retained.batch_plan.native_sha256, original_native_sha);
    assert!(parameter_context_matches_source(&original_proof, &source, retained));
    let restored = parse_retained_definition(retained, &source).unwrap();
    assert_eq!(restored.facts().parameter_context.as_ref(), Some(&original_proof.context));
    assert_eq!(restored.root.facts().access_rows.unwrap().actual_total, Some(10000.0));
    let encoded = serde_json::to_string(&first).unwrap();
    for private in ["private-compiled-canary", "private-runtime-canary"] {
        assert!(!encoded.contains(private));
    }

    let mut changed = (**retained).clone();
    changed.batch_plan.payload =
        culprit_plans::redact::plan_in(&xml.replace("NodeId=\"7\"", "NodeId=\"8\""), mssql_owner().plan_policy());
    assert!(!changed.is_valid(), "a canonical body change must still invalidate the original proof");
}

#[tokio::test]
async fn full_batch_scalar_proof_survives_redaction_and_original_payload_restore_without_inventing_operator_uses() {
    const PREFIX: &str = "CREATE PROCEDURE dbo.scalar_probe @bucket int AS ";
    const FRAGMENT: &str =
        "SELECT SUM(CONVERT(bigint,LEN(r.pad))) AS scalar_original_probe FROM dbo.scalar_rows r WHERE r.bucket=@bucket";
    let full = format!("{PREFIX}{FRAGMENT}");
    let escaped = full.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;");
    let native_xml = format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementType="SELECT" StatementText="{escaped}" QueryHash="0x0123456789ABCDEF" RetrievedFromCache="true" StatementSubTreeCost="1"><QueryPlan>
<ParameterList><ColumnReference Column="@bucket" ParameterDataType="int" ParameterCompiledValue="(1)" ParameterRuntimeValue="(2)"/></ParameterList>
<RelOp NodeId="7" PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan" Parallel="false" EstimateRows="100" EstimatedRowsRead="100" EstimatedTotalSubtreeCost="1">
<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1000" ActualRowsRead="1000" ActualExecutions="1"/></RunTimeInformation>
<IndexScan><Object Database="[app]" Schema="[dbo]" Table="[scalar_rows]" Alias="[r]" Index="[ix_bucket]"/><Predicate><ScalarOperator><Identifier><ColumnReference Column="@bucket"/></Identifier></ScalarOperator></Predicate></IndexScan>
</RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    );
    let row = parameter_row(
        Some(&full),
        &native_xml,
        (PREFIX.encode_utf16().count() * 2) as i64,
        (full.encode_utf16().count() * 2 - 2) as i64,
    );
    let (source, definition) = bind_retained_row(row, CollectionBudget::default()).await.unwrap();
    let proof = definition.parameter_context_proof.as_ref().unwrap();
    assert!(parameter_context_matches_source(proof, &source, &definition));
    assert_eq!(proof.context.parameters[0].integer_values_equal, Some(false));
    assert!(proof.context.issues.contains(&Issue::UnsupportedUse));
    assert!(proof.context.uses.is_empty());
    let native = original_statement_evidence(
        &native_xml,
        CachedInputContext {
            statement: &definition.context,
            module_parameters: definition.module_parameters.as_ref(),
            text: Some(FRAGMENT),
            origin: PlanInputOrigin::OriginalCapture { target: &source.target, partition: &source.partition },
        },
    )
    .unwrap()
    .parameter_context
    .unwrap();
    let restored = parse_retained_definition(&definition, &source).unwrap();
    assert_eq!(restored.facts().parameter_context.as_ref(), Some(&native));
    assert!(restored.facts().parameter_context.as_ref().unwrap().issues.contains(&Issue::UnsupportedUse));
    let encoded = serde_json::to_string(&definition).unwrap();
    // Native XML keeps its schema attributes so it remains usable in native viewers; their values are redacted.
    assert!(encoded.contains("ParameterCompiledValue") && encoded.contains("ParameterRuntimeValue"));
    assert!(!encoded.contains("(1)") && !encoded.contains("(2)"));
    let safe_facts = serde_json::to_string(&proof.context).unwrap();
    assert!(!safe_facts.contains("ParameterCompiledValue") && !safe_facts.contains("ParameterRuntimeValue"));
    let mut changed = definition.clone();
    changed.context.identity.plan_generation = "9".into();
    assert!(!parameter_context_matches_source(changed.parameter_context_proof.as_ref().unwrap(), &source, &changed));
    assert!(parse_retained_definition(&changed, &source).is_err());
}
