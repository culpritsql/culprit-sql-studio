use super::{mssql_owner, test_source};
use culprit_core::{
    analysis::mssql_plan_capture::{
        CachedInputContext, PlanInputOrigin, parse_cached_definition, parse_cached_statement,
    },
    plan_facts::RelationalInputKind,
    telemetry::*,
};
use culprit_mssql_provider::native_test_support::plan_inspection;

const SQL: &str = "SELECT COUNT_BIG(*) AS completed FROM @Rows AS r INNER HASH JOIN dbo.Items AS s WITH(READCOMMITTEDLOCK) ON s.id=r.id OPTION(FORCE ORDER,MAXDOP 1,USE HINT('QUERY_PLAN_PROFILE'))";
const PREFIX: &str = "CREATE PROC dbo.consume @Rows dbo.RowsType READONLY AS ";

fn context(sql: &str) -> CachedStatementContext {
    CachedStatementContext {
        identity: CachedStatementIdentity {
            plan_handle: "0x0102".into(),
            sql_handle: "0x0304".into(),
            statement_start_bytes: (PREFIX.encode_utf16().count() * 2).try_into().unwrap(),
            statement_end_bytes: -1,
            created_without_offset: "2026-11-22T10:00:00.003".into(),
            plan_generation: "1".into(),
        },
        database_id: 5,
        query_hash: Some("0x0123456789ABCDEF".into()),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        source_text_bytes: Some(((PREFIX.encode_utf16().count() + sql.encode_utf16().count()) * 2).to_string()),
        source_text_complete: true,
    }
}

fn xml(sql: &str, database: &str, alias: &str) -> String {
    format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="{sql}" QueryHash="0x0123456789ABCDEF"><QueryPlan><RelOp NodeId="1" PhysicalOp="Hash Match" LogicalOp="Inner Join" Parallel="false" EstimateRows="1" EstimatedTotalSubtreeCost="1"><Hash><RelOp NodeId="2" PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan" Parallel="false" EstimateRows="1" EstimatedTotalSubtreeCost="1"><IndexScan><Object Table="[@Rows]" Alias="[{alias}]"/></IndexScan></RelOp><RelOp NodeId="3" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="false" EstimateRows="100" EstimatedTotalSubtreeCost="1"><TableScan><Object Database="[{database}]" Schema="[dbo]" Table="[Items]" Alias="[s]"/></TableScan></RelOp></Hash></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    )
}

fn parameters(context: &CachedStatementContext, sql: &str) -> MssqlModuleParameters {
    MssqlModuleParameters {
        database_id: 5,
        object_id: 42,
        module_number: 1,
        sql_handle: context.identity.sql_handle.clone(),
        table_parameters: culprit_core::sql::mssql_procedure_table_parameters(&format!("{PREFIX}{sql}")).unwrap(),
    }
}

fn stored_payload(text: &str, redact: fn(&str, culprit_core::PlanPolicy) -> DefinitionPayload) -> MssqlCachedPayload {
    MssqlCachedPayload {
        source_utf16_bytes: Some((text.encode_utf16().count() * 2).to_string()),
        native_sha256: Some(digest(text.as_bytes())),
        payload: redact(text, mssql_owner().plan_policy()),
    }
}

fn stored_definition(source: &CollectionDescription) -> MssqlCachedDefinition {
    let context = context(SQL);
    let parameters = parameters(&context, SQL);
    let read = plan_inspection::test_read_context("app");
    let original = parse_cached_statement(
        &xml(SQL, "app", "r"),
        CachedInputContext {
            statement: &context,
            module_parameters: Some(&parameters),
            text: Some(SQL),
            origin: PlanInputOrigin::OriginalNative { read: Some(&read) },
        },
    )
    .unwrap();
    let binding =
        MssqlRelationalInputBinding { node_id: 2, input: original.root.children[0].facts().relational_input.unwrap() };
    let mut definition = MssqlCachedDefinition {
        module_parameters: Some(parameters),
        context,
        query_plan_hash: None,
        statement: stored_payload(SQL, |text, policy| DefinitionPayload::sql_with_grammar(text, policy.grammar())),
        estimated_plan: stored_payload(&xml(SQL, "app", "r"), culprit_core::telemetry::plan_in),
        current_type_schema: None,
        relational_input_proof: None,
    };
    definition.relational_input_proof =
        Some(culprit_core::telemetry::bind_cached_relational_inputs(source, &definition, vec![binding]).unwrap());
    definition
}

#[test]
fn exported_redacted_definition_reuses_exact_original_proof_and_missing_or_tampered_proof_cannot_rebind() {
    let source = test_source(SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions));
    let definition = stored_definition(&source);
    assert!(definition.is_valid());
    let DefinitionPayload::Available { text, .. } = &definition.estimated_plan.payload else { panic!() };
    assert!(text.contains("USE HINT(&apos;?&apos;)") || text.contains("USE HINT('?')"));
    let [native_source] = source.observation.snapshot().unwrap().sources.as_slice() else {
        panic!("one original native definition source")
    };
    let row = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(
            native_source.source.clone(),
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlCachedDefinition(Box::new(definition)),
            )),
        )
        .unwrap(),
    );
    let capture = CaptureIdentity {
        observation_id: "controlled-original-hinted-cache".into(),
        revision: Some(CaptureRevision {
            outbox_id: "controlled-original-cache-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    // The collection owner is not a substitute for the declared native row-source roster.
    let mut undeclared = row.clone();
    let TelemetryRecord::ObjectDefinition(other) = &mut undeclared else { panic!() };
    other.source = source.source.clone();
    assert!(ExportedRecord::new(&source, &capture, undeclared).is_err());
    let exported = ExportedRecord::new(&source, &capture, row).unwrap();
    let restored: ExportedRecord = serde_json::from_slice(&serde_json::to_vec(&exported).unwrap()).unwrap();
    let TelemetryRecord::ObjectDefinition(row) = restored.record else { panic!() };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlCachedDefinition(definition),
    )) = row.fact
    else {
        panic!()
    };
    let parsed = parse_cached_definition(&definition, &source).unwrap();
    assert_eq!(
        parsed.root.children[0].facts().relational_input.unwrap().qualified_kind(),
        RelationalInputKind::TableValuedParameter
    );

    let mut absent = definition.clone();
    absent.relational_input_proof = None;
    let parsed = parse_cached_definition(&absent, &source).unwrap();
    assert_eq!(
        parsed.root.children[0].facts().relational_input.unwrap().qualified_kind(),
        RelationalInputKind::Unknown
    );
    for defect in ["binding", "scope", "body"] {
        let mut changed = definition.clone();
        match defect {
            "binding" => changed.relational_input_proof.as_mut().unwrap().bindings[0].node_id = 3,
            "scope" => changed.relational_input_proof.as_mut().unwrap().source_scope = digest(b"another-owner"),
            _ => {
                changed.statement = stored_payload("SELECT * FROM @Rows", |text, policy| {
                    DefinitionPayload::sql_with_grammar(text, policy.grammar())
                })
            }
        }
        assert!(parse_cached_definition(&changed, &source).is_err(), "{defect}");
    }
}
