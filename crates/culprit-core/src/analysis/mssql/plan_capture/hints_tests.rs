use crate::telemetry::NativeDataset;
use crate::{
    analysis::mssql_plan_capture::parse_cached_definition,
    facts::{EngineFact, MssqlFact},
    telemetry::{
        CollectionDescription, ExportedRecord, ObjectDefinitionFact, ObjectDefinitionRecord, SnapshotDataset,
        SourceObservation, StateSnapshotDescription, TelemetryRecord, plan_in,
    },
};
use culprit_model::Counter;
use culprit_model::{
    CaptureIdentity, CaptureRevision, Engine, PlanPolicy,
    coverage::StateSourceCoverage,
    identity::DatabaseIdentity,
    plan::{DefinitionPayload, digest, facts::RelationalInputKind},
    time::SourceContinuity,
    workload::StatementOrigin,
};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql::plan_cache::definitions::scope::bind_cached_relational_inputs;
use culprit_mssql::plan_cache::{
    definitions::{MssqlCachedDefinition, MssqlCachedPayload, MssqlModuleParameters, MssqlRelationalInputBinding},
    runtime::CachedStatementContext,
};
use culprit_mssql::plan_capture::{CachedInputContext, PlanInputOrigin, parse_cached_statement};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::plan::sql::mssql_procedure_table_parameters;
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{NativeReadContext, SourcePartition};

fn mssql_owner() -> Engine {
    culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap()
}

fn test_read_context(database: &str) -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(engine_ids::MSSQL, database, "controlled-fixture.invalid", 1433, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("controlled-test"),
                native: NativeIdentity::new("instance"),
            }),
            epoch: Some("controlled-native-epoch".into()),
        },
        observed_from: "2026-11-14T12:00:00Z".into(),
        observed_until: "2026-11-14T12:00:01Z".into(),
        database_writable: None,
    }
}

fn test_source(dataset: SnapshotDataset) -> CollectionDescription {
    let read = test_read_context("app");
    CollectionDescription {
        target: read.target,
        partition: read.partition,
        source: "controlled-cache-source".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: read.observed_from,
            observed_until: read.observed_until,
            records: 1,
            sources: vec![StateSourceCoverage::observed("controlled-native".into(), 1, true)],
        }),
    }
}

const SQL: &str = "SELECT COUNT_BIG(*) AS completed FROM @Rows AS r INNER HASH JOIN dbo.Items AS s WITH(READCOMMITTEDLOCK) ON s.id=r.id AND s.kind=7 OPTION(FORCE ORDER,MAXDOP 1,USE HINT('QUERY_PLAN_PROFILE'))";
const PREFIX: &str = "CREATE PROC dbo.consume @Rows dbo.RowsType READONLY AS ";

fn context(sql: &str) -> CachedStatementContext {
    CachedStatementContext {
        identity: CachedStatementIdentity {
            twin: 0,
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
        source_text_bytes: Some(Counter::new((PREFIX.encode_utf16().count() + sql.encode_utf16().count()) as u64 * 2)),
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
        table_parameters: mssql_procedure_table_parameters(&format!("{PREFIX}{sql}")).unwrap(),
    }
}

fn stored_payload(text: &str, redact: fn(&str, PlanPolicy) -> DefinitionPayload) -> MssqlCachedPayload {
    MssqlCachedPayload {
        source_utf16_bytes: Some(Counter::new(text.encode_utf16().count() as u64 * 2)),
        native_sha256: Some(digest(text.as_bytes()).into()),
        payload: redact(text, mssql_owner().plan_policy()),
    }
}

fn stored_definition(source: &CollectionDescription) -> MssqlCachedDefinition {
    let context = context(SQL);
    let parameters = parameters(&context, SQL);
    let read = test_read_context("app");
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
        estimated_plan: stored_payload(&xml(SQL, "app", "r"), plan_in),
        current_type_schema: None,
        relational_input_proof: None,
    };
    definition.relational_input_proof =
        Some(bind_cached_relational_inputs(source, &definition, vec![binding]).unwrap());
    definition
}

#[test]
fn exported_redacted_definition_reuses_exact_original_proof_and_missing_or_tampered_proof_cannot_rebind() {
    let source = test_source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)));
    let definition = stored_definition(&source);
    assert!(definition.is_valid());
    // The value is hidden and the hints are shown, as in the statement that the proof belongs to.
    let shown = "AND s.kind=? OPTION(FORCE ORDER,MAXDOP 1,USE HINT('QUERY_PLAN_PROFILE'))";
    let DefinitionPayload::Available { text: plan, .. } = &definition.estimated_plan.payload else { panic!() };
    let DefinitionPayload::Available { text: statement, .. } = &definition.statement.payload else { panic!() };
    assert!(statement.ends_with(shown), "{statement}");
    assert!(plan.replace("&apos;", "'").contains(statement.as_str()), "{plan}");
    let [native_source] = source.observation.snapshot().unwrap().sources.as_slice() else {
        panic!("one original native definition source")
    };
    let row = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(
            native_source.source.clone(),
            ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlCachedDefinition(Box::new(definition)))),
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
    let ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlCachedDefinition(definition))) = row.fact else {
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
    let other_hints = SQL.replace("MAXDOP 1", "MAXDOP 2");
    for defect in ["binding", "scope", "body", "hints"] {
        let mut changed = definition.clone();
        match defect {
            "binding" => changed.relational_input_proof.as_mut().unwrap().bindings[0].node_id = 3,
            "scope" => changed.relational_input_proof.as_mut().unwrap().source_scope = digest(b"another-owner"),
            another_text => {
                let text = if another_text == "body" { "SELECT * FROM @Rows" } else { &other_hints };
                changed.statement =
                    stored_payload(text, |text, policy| DefinitionPayload::sql_with_grammar(text, policy.grammar()))
            }
        }
        assert!(parse_cached_definition(&changed, &source).is_err(), "{defect}");
    }
}
