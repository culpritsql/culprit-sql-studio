use culprit_core::analysis::mssql_plan_capture::{parse_cached_definition, parse_retained_definition};
use culprit_core::engine_ids;
use culprit_core::telemetry::*;
use culprit_core::{PlanKind, plan_facts::RelationalInputKind};

const HASH: &str = "0x0123456789ABCDEF";
const SQL: &str = "SELECT * FROM @Rows";

fn context() -> CachedStatementContext {
    CachedStatementContext {
        identity: CachedStatementIdentity {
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
        source_text_bytes: Some((SQL.len() * 2).to_string()),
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
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    payload(raw, DefinitionPayload::sql_with_grammar(raw, owner.grammar()))
}

fn plan_payload(raw: &str) -> MssqlCachedPayload {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    payload(raw, culprit_core::telemetry::plan_in(raw, owner.plan_policy()))
}

fn payload(raw: &str, payload: DefinitionPayload) -> MssqlCachedPayload {
    let value = MssqlCachedPayload {
        source_utf16_bytes: Some((raw.encode_utf16().count() * 2).to_string()),
        native_sha256: Some(digest(raw.as_bytes())),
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
        &crate::plan_fixture::test_source(culprit_core::telemetry::SnapshotDataset::Mssql(
            MssqlDataset::CachedDefinitions,
        )),
    )
    .unwrap();
    assert_eq!(selected.total_cost, 1.0);
    assert_eq!(selected.facts().query_hash.as_deref(), Some(HASH));
    assert_eq!(
        culprit_core::analysis::mssql_plan_capture::parse(&xml).unwrap().total_cost,
        99.0,
        "pasted-plan behavior is independent"
    );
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
                &crate::plan_fixture::test_source(culprit_core::telemetry::SnapshotDataset::Mssql(
                    MssqlDataset::CachedDefinitions
                ))
            )
            .is_err()
        );
        assert!(
            culprit_core::analysis::mssql_plan_capture::parse(&xml).is_ok(),
            "a pasted batch remains independently inspectable"
        );
    }
}

#[test]
fn a_missing_hash_requires_one_statement_and_nonzero_native_tokens() {
    let mut definition = cached(&document(&statement(HASH, 1, false)));
    definition.context.query_hash = None;
    assert!(
        parse_cached_definition(
            &definition,
            &crate::plan_fixture::test_source(culprit_core::telemetry::SnapshotDataset::Mssql(
                MssqlDataset::CachedDefinitions
            ))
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
            &crate::plan_fixture::test_source(culprit_core::telemetry::SnapshotDataset::Mssql(
                MssqlDataset::CachedDefinitions
            ))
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
                &crate::plan_fixture::test_source(culprit_core::telemetry::SnapshotDataset::Mssql(
                    MssqlDataset::CachedDefinitions
                ))
            )
            .is_err()
        );
    }
}

#[test]
fn cached_module_classification_does_not_manufacture_actual_rows_or_a_tvp_problem() {
    let roster = culprit_portable_roster::builtin_roster();
    let definition = cached(&document(&statement(HASH, 1, false)));
    let plan = parse_cached_definition(
        &definition,
        &crate::plan_fixture::test_source(culprit_core::telemetry::SnapshotDataset::Mssql(
            MssqlDataset::CachedDefinitions,
        )),
    )
    .unwrap();
    assert_eq!(plan.root.facts().relational_input.unwrap().qualified_kind(), RelationalInputKind::TableValuedParameter);
    assert_eq!(plan.kind, PlanKind::Estimated);
    assert_eq!(plan.root.est_rows, 100.0);
    assert_eq!(plan.root.act_rows, None);
    assert!(
        !culprit_core::analysis::plan_presentation::insights_in(
            culprit_core::analysis::plan_presentation::PlanInput::from_view(
                culprit_core::engines::PlanView::resolve(&plan, &roster).unwrap()
            )
        )
        .unwrap()
        .items
        .iter()
        .any(|insight| insight.rule.as_str() == "misestimate")
    );
    let mut foreign = definition;
    foreign.module_parameters.as_mut().unwrap().sql_handle = "0x0506".into();
    assert!(
        parse_cached_definition(
            &foreign,
            &crate::plan_fixture::test_source(culprit_core::telemetry::SnapshotDataset::Mssql(
                MssqlDataset::CachedDefinitions
            ))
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
        statement_executions: Some(u64::MAX.to_string()),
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
    let plan = parse_retained_definition(
        &definition,
        &crate::plan_fixture::test_source(culprit_core::telemetry::SnapshotDataset::RetainedPlans),
    )
    .unwrap();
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
            &crate::plan_fixture::test_source(culprit_core::telemetry::SnapshotDataset::Mssql(
                MssqlDataset::CachedDefinitions
            ))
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
            &crate::plan_fixture::test_source(culprit_core::telemetry::SnapshotDataset::Mssql(
                MssqlDataset::CachedDefinitions
            ))
        )
        .is_err()
    );
    let retained = MssqlRetainedPlanDefinition {
        current_type_schema: None,
        relational_input_proof: None,
        parameter_context_proof: None,
        context: context(),
        statement_executions: Some("0".into()),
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
    assert!(
        parse_retained_definition(
            &retained,
            &crate::plan_fixture::test_source(culprit_core::telemetry::SnapshotDataset::RetainedPlans)
        )
        .is_err()
    );
}

#[test]
fn cached_statement_parser_refuses_malformed_xml_independently_of_redaction() {
    use culprit_core::analysis::mssql_plan_capture::{CachedInputContext, PlanInputOrigin, parse_cached_statement};
    let good = document(&statement(HASH, 1, false));
    let definition = cached(&good);
    let inputs = || CachedInputContext {
        statement: &definition.context,
        module_parameters: definition.module_parameters.as_ref(),
        text: Some(SQL),
        origin: PlanInputOrigin::StoredRedacted { proof: None },
    };
    assert!(parse_cached_statement(&good, inputs()).is_ok());
    let refused = parse_cached_statement("<ShowPlanXML><broken>", inputs()).unwrap_err();
    assert_eq!(refused.code, culprit_core::ErrorCode::Internal);
    assert_eq!(refused.message, "Could not read the SQL Server plan XML: unexpected end of input");
}

#[test]
fn raw_native_namespace_requires_valid_database_read_context() {
    let definition = cached(&document(&statement(HASH, 1, false)));
    let mut reversed = crate::plan_fixture::test_read_context("app");
    reversed.observed_until = "2026-11-14T11:59:59Z".into();
    let mut shared = crate::plan_fixture::test_read_context("app");
    shared.target = CollectionTarget::Shared(SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("controlled-fixture"),
        native: NativeIdentity::new("instance"),
    });
    shared.partition = SourcePartition::Target;
    assert!(shared.is_valid());
    let mut foreign = crate::plan_fixture::test_read_context("app");
    let CollectionTarget::Database(database) = &mut foreign.target else { panic!() };
    database.engine = engine_ids::POSTGRES;
    let DefinitionPayload::Available { text, .. } = &definition.estimated_plan.payload else { panic!() };
    for read in [reversed, shared, foreign] {
        assert!(
            culprit_core::analysis::mssql_plan_capture::parse_cached_statement(
                text,
                culprit_core::analysis::mssql_plan_capture::CachedInputContext {
                    statement: &definition.context,
                    module_parameters: definition.module_parameters.as_ref(),
                    text: Some(SQL),
                    origin: culprit_core::analysis::mssql_plan_capture::PlanInputOrigin::OriginalNative {
                        read: Some(&read)
                    },
                },
            )
            .is_err()
        );
    }
}

#[test]
fn selected_retained_source_read_uses_the_existing_native_parser_and_original_binding_proof() {
    use culprit_core::evidence::test_support::TvpLoopCase;
    use culprit_core::evidence::test_support::relational_input_question_fixture;
    let fixture = relational_input_question_fixture(TvpLoopCase::RepeatedAccess);
    let [TelemetryRecord::ObjectDefinition(record)] = fixture.records.as_slice() else { panic!() };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlRetainedPlan(definition),
    )) = &record.fact
    else {
        panic!()
    };
    assert!(culprit_core::telemetry::retained_plan_proofs_match(definition, &fixture.source));
    let parsed = parse_retained_definition(definition, &fixture.source).unwrap();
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
    use culprit_core::evidence::test_support::TvpLoopCase;
    use culprit_core::evidence::test_support::relational_input_question_fixture;
    let fixture = relational_input_question_fixture(TvpLoopCase::RepeatedAccess);
    let [TelemetryRecord::ObjectDefinition(record)] = fixture.records.as_slice() else { panic!() };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlRetainedPlan(definition),
    )) = &record.fact
    else {
        panic!()
    };
    for defect in ["focus", "epoch", "role", "dataset"] {
        let mut source = fixture.source.clone();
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
            "dataset" => snapshot.dataset = SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions),
            _ => unreachable!(),
        }
        assert!(parse_retained_definition(definition, &source).is_err(), "{defect}");
    }
    let source = fixture.source;
    let definition = cached(&document(&statement(HASH, 1, false)));
    assert!(parse_cached_definition(&definition, &source).is_err());
}
