use crate::telemetry::NativeDataset;
use crate::{
    analysis::plan_presentation::{PlanInput, insights_in},
    engines::PlanView,
    facts::{
        EngineFact, MssqlFact,
        mssql::plan_capture::{parse as parse_plan, parse_cached_definition, parse_retained_definition},
    },
    telemetry::{
        CollectionDescription, ObjectDefinitionFact, SnapshotCaptureHeader, SnapshotDataset, SourceObservation,
        StateSnapshotDescription, TelemetryRecord, plan_in,
    },
};
use culprit_model::Counter;
use culprit_model::{
    Engine,
    coverage::StateSourceCoverage,
    identity::DatabaseIdentity,
    plan::{DefinitionPayload, PayloadUnavailable, PlanKind, digest, facts::RelationalInputKind},
    time::SourceContinuity,
    workload::StatementOrigin,
};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::plan_cache::definitions::scope::retained_plan_proofs_match;
use culprit_mssql::plan_cache::{
    definitions::{MssqlCachedDefinition, MssqlCachedPayload, MssqlModuleParameters, MssqlRetainedPlanDefinition},
    runtime::CachedStatementContext,
};
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
use culprit_plans::insights::PlanInsight;
use culprit_portable_roster::{BuiltinPlan as Plan, engine_ids};
use culprit_protocol::{NativeReadContext, SourcePartition, SourceReadHeader};

fn mssql_owner() -> Engine {
    culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap()
}

fn test_source(dataset: SnapshotDataset) -> CollectionDescription {
    let read = NativeReadContext {
        target: DatabaseIdentity::server(engine_ids::MSSQL, "app", "controlled-fixture.invalid", 1433, None).into(),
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
    };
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

fn insights_for(plan: &Plan) -> Vec<PlanInsight> {
    let roster = culprit_portable_roster::builtin_roster();
    insights_in(PlanInput::from_view(PlanView::resolve(plan, &roster).unwrap())).unwrap().items
}

const HASH: &str = "0x0123456789ABCDEF";
const SQL: &str = "SELECT * FROM @Rows";

fn context() -> CachedStatementContext {
    CachedStatementContext {
        identity: CachedStatementIdentity {
            twin: 0,
            plan_handle: "0x0102".into(),
            sql_handle: "0x0304".into(),
            statement_start_bytes: 0,
            statement_end_bytes: -1,
            created_without_offset: "2026-11-14T12:00:00.003".into(),
            plan_generation: "2".into(),
        },
        database_id: 7,
        query_hash: Some(HASH.into()),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        source_text_bytes: Some(Counter::new(SQL.len() as u64 * 2)),
        source_text_complete: true,
    }
}

fn statement(hash: &str, cost: u32, actual: bool) -> String {
    let runtime = if actual {
        r#"<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10000" ActualExecutions="1" /></RunTimeInformation>"#
    } else {
        ""
    };
    format!(
        r#"<StmtSimple StatementText="{SQL}" QueryHash="{hash}" StatementSubTreeCost="{cost}"><QueryPlan>
        <RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100" EstimatedTotalSubtreeCost="{cost}">
        {runtime}<TableScan><Object Table="[@Rows]" /></TableScan></RelOp>
        <QueryTimeStats ElapsedTime="0" CpuTime="0" /></QueryPlan></StmtSimple>"#
    )
}

fn document(statements: &str) -> String {
    format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements>{statements}</Statements></Batch></BatchSequence></ShowPlanXML>"
    )
}

fn sql_payload(raw: &str) -> MssqlCachedPayload {
    payload(raw, DefinitionPayload::sql_with_grammar(raw, mssql_owner().grammar()))
}

fn plan_payload(raw: &str) -> MssqlCachedPayload {
    payload(raw, plan_in(raw, mssql_owner().plan_policy()))
}

fn payload(raw: &str, payload: DefinitionPayload) -> MssqlCachedPayload {
    let value = MssqlCachedPayload {
        source_utf16_bytes: Some(Counter::new(raw.encode_utf16().count() as u64 * 2)),
        native_sha256: Some(digest(raw.as_bytes()).into()),
        payload,
    };
    assert!(value.is_valid());
    value
}

fn cached(xml: &str) -> MssqlCachedDefinition {
    let context = context();
    MssqlCachedDefinition {
        current_type_schema: None,
        relational_input_proof: None,
        query_plan_hash: None,
        statement: sql_payload(SQL),
        estimated_plan: plan_payload(xml),
        module_parameters: Some(MssqlModuleParameters {
            database_id: context.database_id,
            object_id: 1001,
            module_number: 1,
            sql_handle: context.identity.sql_handle.clone(),
            table_parameters: [("@Rows".into(), vec!["dbo".into(), "RowsType".into()])].into(),
        }),
        context,
    }
}

#[test]
fn native_statement_selection_does_not_substitute_the_heaviest_plan() {
    let xml = document(&format!("{}{}", statement(HASH, 1, false), statement("0xFEDCBA9876543210", 99, false)));
    let selected = parse_cached_definition(
        &cached(&xml),
        &test_source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions))),
    )
    .unwrap();
    assert_eq!(selected.total_cost, 1.0);
    assert_eq!(selected.facts().query_hash.as_deref(), Some(HASH));
    assert_eq!(parse_plan(&xml).unwrap().total_cost, 99.0, "pasted-plan behavior is independent");
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let scope = crate::analysis::plan_presentation::scope(&roster);
    assert!(
        scope.read_cache_definition(&xml, &engine_ids::MSSQL).unwrap().is_none(),
        "a generic cached definition has no statement selector for either plan"
    );
    let excluded = culprit_portable_roster::builtin_subset(&[]).unwrap();
    let scope = crate::analysis::plan_presentation::scope(&excluded);
    assert!(scope.read_cache_definition(&xml, &engine_ids::MSSQL).is_err(), "admission precedes availability");
}

#[test]
fn missing_and_duplicate_native_hash_matches_cannot_become_another_statement() {
    for statements in [
        statement("0xFEDCBA9876543210", 99, false),
        format!("{}{}", statement(HASH, 1, false), statement(HASH, 99, false)),
    ] {
        let xml = document(&statements);
        assert!(
            parse_cached_definition(
                &cached(&xml),
                &test_source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)))
            )
            .is_err()
        );
        assert!(parse_plan(&xml).is_ok(), "a pasted batch remains independently inspectable");
    }
}

#[test]
fn a_missing_hash_requires_one_statement_and_nonzero_native_tokens() {
    let mut definition = cached(&document(&statement(HASH, 1, false)));
    definition.context.query_hash = None;
    assert!(
        parse_cached_definition(
            &definition,
            &test_source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)))
        )
        .is_ok()
    );
    definition.estimated_plan = plan_payload(&document(&format!(
        "{}{}",
        statement(HASH, 1, false),
        statement("0xFEDCBA9876543210", 99, false)
    )));
    assert!(
        parse_cached_definition(
            &definition,
            &test_source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)))
        )
        .is_err()
    );
    for zero in ["plan", "sql"] {
        let mut definition = cached(&document(&statement(HASH, 1, false)));
        if zero == "plan" {
            definition.context.identity.plan_handle = "0x0000".into();
        } else {
            definition.context.identity.sql_handle = "0x0000".into();
            definition.module_parameters = None;
        }
        assert!(
            parse_cached_definition(
                &definition,
                &test_source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)))
            )
            .is_err()
        );
    }
}

#[test]
fn cached_module_classification_does_not_manufacture_actual_rows_or_a_tvp_problem() {
    let definition = cached(&document(&statement(HASH, 1, false)));
    let plan = parse_cached_definition(
        &definition,
        &test_source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions))),
    )
    .unwrap();
    assert_eq!(plan.root.facts().relational_input.unwrap().qualified_kind(), RelationalInputKind::TableValuedParameter);
    assert_eq!(plan.kind, PlanKind::Estimated);
    assert_eq!(plan.root.est_rows, 100.0);
    assert_eq!(plan.root.act_rows, None);
    assert!(!insights_for(&plan).iter().any(|insight| insight.rule.as_str() == "misestimate"));
    let mut foreign = definition;
    foreign.module_parameters.as_mut().unwrap().sql_handle = "0x0506".into();
    assert!(
        parse_cached_definition(
            &foreign,
            &test_source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)))
        )
        .is_err()
    );
}

#[test]
fn retained_actual_rows_have_no_borrowed_module_kind_cache_population_or_placeholder_time() {
    let definition = MssqlRetainedPlanDefinition {
        current_type_schema: None,
        relational_input_proof: None,
        parameter_context_proof: None,
        context: context(),
        statement_executions: Some(Counter::new(u64::MAX)),
        last_start_without_offset: Some("2026-11-14T11:59:59.997".into()),
        database_last_query_plan_stats: Some(false),
        statement: MssqlCachedPayload {
            source_utf16_bytes: None,
            native_sha256: None,
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        },
        module_parameters: None,
        batch_plan: plan_payload(&document(&statement(HASH, 1, true))),
    };
    let plan = parse_retained_definition(&definition, &test_source(SnapshotDataset::RetainedPlans)).unwrap();
    assert_eq!(plan.kind, PlanKind::Actual);
    assert_eq!(plan.root.act_rows, Some(10000.0));
    assert_eq!(plan.root.act_executions, Some(1.0));
    assert_eq!(plan.root.facts().relational_input.unwrap().qualified_kind(), RelationalInputKind::Unknown);
    assert_eq!(plan.facts().elapsed_ms, None);
    assert_eq!(plan.facts().cpu_ms, None);
    assert_eq!(plan.facts().last_run_at, None);
    assert!(!plan.props.contains_key("CachedExecutions"));
}

#[test]
fn unavailable_and_malformed_native_plans_remain_unusable() {
    let mut definition = cached(&document(&statement(HASH, 1, false)));
    definition.estimated_plan.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    assert!(
        parse_cached_definition(
            &definition,
            &test_source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)))
        )
        .is_err()
    );
    let malformed = "<ShowPlanXML><broken>";
    definition.estimated_plan = plan_payload(malformed);
    assert_eq!(
        definition.estimated_plan.payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::RedactionFailed }
    );
    assert!(
        parse_cached_definition(
            &definition,
            &test_source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)))
        )
        .is_err()
    );
    let retained = MssqlRetainedPlanDefinition {
        current_type_schema: None,
        relational_input_proof: None,
        parameter_context_proof: None,
        context: context(),
        statement_executions: Some(Counter::new(0)),
        last_start_without_offset: None,
        database_last_query_plan_stats: None,
        statement: MssqlCachedPayload {
            source_utf16_bytes: None,
            native_sha256: None,
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        },
        module_parameters: None,
        batch_plan: definition.estimated_plan,
    };
    assert!(parse_retained_definition(&retained, &test_source(SnapshotDataset::RetainedPlans)).is_err());
}

#[test]
fn selected_retained_source_read_uses_the_existing_native_parser_and_original_binding_proof() {
    let (source, records) = crate::test_support::captures::relational_input();
    let [TelemetryRecord::ObjectDefinition(record)] = records.as_slice() else { panic!() };
    let ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlRetainedPlan(definition))) = &record.fact else {
        panic!()
    };
    assert!(retained_plan_proofs_match(definition, &source));
    let parsed = parse_retained_definition(definition, &source).unwrap();
    assert!(parsed.nodes().iter().any(|node| {
        node.facts()
            .relational_input
            .is_some_and(|input| input.qualified_kind() == RelationalInputKind::TableValuedParameter)
    }));
    assert_eq!(parsed.facts().query_hash, definition.context.query_hash);
    // The source-read envelope does not change the separately retained execution into its adverse parent.
    assert_eq!(parsed.facts().elapsed_ms, None);
    assert_eq!(parsed.facts().last_run_at, None);
}

#[test]
fn selected_retained_parser_refuses_changed_focus_or_unknown_native_context_and_never_widens_cached_definitions() {
    let (source, records) = crate::test_support::captures::relational_input();
    let [TelemetryRecord::ObjectDefinition(record)] = records.as_slice() else { panic!() };
    let ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlRetainedPlan(definition))) = &record.fact else {
        panic!()
    };
    for defect in ["focus", "epoch", "role", "dataset"] {
        let mut source = source.clone();
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { focus_key, execution, .. })),
            ..
        } = &mut source.observation
        else {
            panic!()
        };
        match defect {
            "focus" => *focus_key = digest(b"another-valid-focused-original"),
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut execution.partition else { panic!() };
                *epoch = None;
            }
            "role" => execution.database_writable = None,
            "dataset" => {
                snapshot.dataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions))
            }
            _ => unreachable!(),
        }
        assert!(parse_retained_definition(definition, &source).is_err(), "{defect}");
    }
    let mut hidden = source.clone();
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { execution, .. })),
        ..
    } = &mut hidden.observation
    else {
        panic!()
    };
    let SourcePartition::InstanceLocal { epoch, .. } = &mut execution.partition else { panic!() };
    *epoch = None;
    let answer =
        culprit_model::coverage::UnplacedAnswer::new("sqlserver_start_time", Some("GeneralPurpose")).needs("the right");
    snapshot.sources[0].hidden_start = Some(Box::new(culprit_model::coverage::HiddenStart { answer, ran_since: None }));
    assert!(parse_retained_definition(definition, &hidden).is_ok(), "the server says that it hides its start");
    let definition = cached(&document(&statement(HASH, 1, false)));
    assert!(parse_cached_definition(&definition, &source).is_err());
}
