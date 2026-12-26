use super::*;
use CacheRead::{Definitions as CachedDefinitions, RetainedPlans, Runtime as CachedRuntime};
use culprit_model::Counter;
use culprit_model::{
    CaptureIdentity,
    error_detail::CollectionStop,
    plan::{DefinitionPayload, PayloadUnavailable},
    time::canonical_time,
};
use culprit_mssql::plan_cache::definitions::scope::cached_relational_inputs_match;
use culprit_mssql::plan_cache::runtime::CachedRuntimeMetric;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};

struct CatalogReplies {
    layout: Replies,
    final_proof: Replies,
}
fn cache_source(
    read: CacheRead,
    row: NativeRow,
    budget: CollectionBudget,
    reads: CatalogReplies,
) -> (Source, Arc<ReadTrace>) {
    let mut replies = vec![
        Ok(vec![native::grant_platform()]),
        Ok(vec![native::grant_authority("2020-01-01T06:02:00Z")]),
        Ok(vec![native::pressure()]),
    ];
    replies.extend(reads.layout);
    replies.push(Ok(vec![native::pressure()]));
    replies.extend(reads.final_proof);
    replies.push(Ok(vec![native::grant_authority("2020-01-01T06:02:01Z")]));
    let script = StreamScript {
        replies,
        batches: vec![Ok(ReadBatch { rows: vec![native::with_role(&row, true)], complete: true })],
        ..Default::default()
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(cache_dataset(read)),
        budget,
    };
    bind(read, &request, script)
}

fn cached_definitions(row: NativeRow) -> (Source, Arc<ReadTrace>) {
    let layout = vec![Ok(native::ranking(&row))];
    cache_source(CachedDefinitions, row, Default::default(), CatalogReplies { layout, final_proof: vec![] })
}

#[tokio::test]
async fn cached_runtime_uses_the_shared_identity_and_exports_only_qualified_native_counters() {
    let roster = culprit_portable_roster::builtin_roster();
    for measured in [true, false] {
        let row = if measured {
            native::frame(CachedRuntime, None)
        } else {
            replace(&native::frame(CachedRuntime, None), &[("plan_handle", Val::Bytes(vec![0; 64]))])
        };
        let (mut source, trace) = cache_source(
            CachedRuntime,
            row,
            Default::default(),
            CatalogReplies { layout: vec![Ok(native::spill_columns())], final_proof: vec![] },
        );
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
        else {
            panic!("runtime page")
        };
        assert!(next_cursor.is_none());
        let TelemetryRecord::Operational(record) = &records[0] else { panic!("runtime observation") };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlCachedRuntime(runtime),
        )) = &record.body
        else {
            panic!("cache runtime")
        };
        assert_eq!(runtime.measured(), measured);
        assert_eq!(runtime.counters.contains_key(&CachedRuntimeMetric::SpilledPages), measured);
        assert_eq!(record.key, runtime.context.identity.row_name().unwrap().into_text());
        ExportedRecord::new_in(
            &initial,
            &CaptureIdentity { observation_id: "fixture".into(), revision: None },
            records[0].clone(),
            roster.require(&initial.target.engine()).unwrap(),
        )
        .unwrap();
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        let coverage = &completed.observation.snapshot().unwrap().sources[0];
        assert_eq!(coverage.complete_scope, measured);
        assert_eq!(coverage.records, 1);
        assert_eq!(trace.stream_count(), 1);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn cached_definitions_export_two_bounded_payloads_without_duplicating_the_native_read() {
    let roster = culprit_portable_roster::builtin_roster();
    let row = native::frame(CachedDefinitions, None);
    let (mut source, trace) = cached_definitions(row);
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
    else {
        panic!("cached definitions")
    };
    assert!(next_cursor.is_none());
    assert_eq!(records.len(), 1);
    assert_eq!(trace.stream_count(), 1);
    let exported = ExportedRecord::new_in(
        &initial,
        &CaptureIdentity { observation_id: "fixture".into(), revision: None },
        records[0].clone(),
        roster.require(&initial.target.engine()).unwrap(),
    )
    .unwrap();
    assert!(!serde_json::to_string(&exported).unwrap().contains("private-value"));
    let TelemetryRecord::ObjectDefinition(record) = &exported.record else { panic!("definition") };
    assert_eq!(record.fact.definition_payloads().count(), 2);
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let native = completed.observation.snapshot().unwrap();
    assert!(native.sources[0].complete_scope);
    assert_eq!(canonical_time(&native.observed_from).unwrap(), canonical_time("2020-01-01T06:02:00Z").unwrap());
    assert_eq!(canonical_time(&native.observed_until).unwrap(), canonical_time("2020-01-01T06:02:01Z").unwrap());
    assert_eq!(
        source.query_count(),
        7,
        "local authority reads include both native clocks; no separate state-clock reads are needed"
    );
    let calls = &trace.calls();
    let [platform, before, describe_pressure, ranking, stream_pressure, payload, after] = calls.as_slice() else {
        panic!("platform, initial authority, two pressure checks, the ranking, one payload and final authority")
    };
    assert!(platform.sql.contains("SERVERPROPERTY('EngineEdition')"));
    for column in ["AS observed_at", "AS physical_incarnation", "AS replica_id", "AS local_started_ticks"] {
        assert!(before.sql.contains(column), "the authority read must retain {column}");
    }
    assert_eq!(before.sql, after.sql, "an independent final read repeats the complete native owner projection");
    assert!(matches!(before.parameters.as_slice(), [Parameter::Integer(1)]));
    assert!(matches!(after.parameters.as_slice(), [Parameter::Integer(1)]));
    assert!(describe_pressure.sql.contains("FROM sys.dm_db_resource_stats"));
    assert_eq!(describe_pressure.sql, stream_pressure.sql, "pressure is checked again before native payload work");
    assert!(ranking.sql.contains("ORDER BY qs.total_worker_time DESC") && !ranking.sql.contains("sql_text"));
    assert!(payload.sql.contains("AS [statement_bytes]") && payload.sql.contains("AS [plan_bytes]"));
    assert!(
        matches!(payload.parameters.as_slice(), [Parameter::Text(list)] if list.matches("<statement ").count() == 1)
    );
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_input_is_bound_to_the_original_stream_and_only_to_a_plan_of_its_own_text() {
    let sql = "SELECT r.id FROM @Rows r JOIN dbo.Items i ON r.id=i.id";
    let xml = format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="{sql}" QueryHash="0x0123456789ABCDEF"><QueryPlan><RelOp NodeId="0" PhysicalOp="Nested Loops"><NestedLoops><RelOp NodeId="1" PhysicalOp="Table Scan"><TableScan><Object Table="[@Rows]" Alias="[r]" /></TableScan></RelOp><RelOp NodeId="2" PhysicalOp="Index Seek"><IndexScan><Object Database="[sample]" Schema="[dbo]" Table="[Items]" Alias="[i]" /></IndexScan></RelOp></NestedLoops></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    );
    let row = native::module_row(sql, &xml);
    for other_text in [None, Some(Val::Text("0x9999".into())), Some(Val::Null)] {
        let changed = other_text.is_some();
        let row = other_text.map_or_else(|| row.clone(), |text| replace(&row, &[("plan_sql_handle", text)]));
        let (mut source, trace) = cached_definitions(row);
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, .. } =
            source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
        else {
            panic!()
        };
        let TelemetryRecord::ObjectDefinition(record) = &records[0] else { panic!() };
        let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlCachedDefinition(definition),
        )) = &record.fact
        else {
            panic!()
        };
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(completed.observation.snapshot().unwrap().sources[0].complete_scope, !changed);
        assert!(definition.statement.payload.is_available(), "the text is its own");
        assert_eq!(definition.estimated_plan.payload.is_available(), !changed);
        assert_eq!(definition.relational_input_proof.is_some(), !changed);
        if let Some(proof) = &definition.relational_input_proof {
            assert!(cached_relational_inputs_match(proof, &initial, definition));
            assert!(
                cached_relational_inputs_match(proof, &completed, definition),
                "final clocks and row counts do not replace the original native scope"
            );
            let plan =
                culprit_core::analysis::mssql_plan_capture::parse_cached_definition(definition, &completed).unwrap();
            assert_eq!(
                plan.root.children[0].facts().relational_input.unwrap().qualified_kind(),
                culprit_model::plan::facts::RelationalInputKind::TableValuedParameter
            );
        }
        assert_eq!(source.query_count(), 7, "retained classification adds no source SQL");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn an_uncertain_post_stream_proof_fails_closed_before_identity_and_close_stays_owned() {
    for stop in [CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed, CollectionStop::ByteLimit] {
        let (mut source, trace) = cache_source(
            RetainedPlans,
            native::frame(RetainedPlans, None),
            Default::default(),
            CatalogReplies {
                layout: vec![Ok(vec![native::feature(1, 1)]), Ok(vec![NativeRow::of(&[("value", Val::Int(1))])])],
                final_proof: vec![Err(ScriptError::Stopped(stop))],
            },
        );
        source.describe().await.unwrap();
        source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap();
        let error = source.finish().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(trace.close_count(), 0, "the common owner must still close the session");
        let reads = source.query_count();
        assert!(source.read_page(TelemetryStream::ObjectDefinitions, None).await.is_err());
        assert_eq!(source.query_count(), reads);
        assert!(trace.calls().last().unwrap().sql.contains("sys.dm_exec_plan_attributes(selected.plan_handle)"));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn retained_plan_payloads_require_the_same_independent_post_stream_module_binding() {
    for unchanged in [true, false] {
        let row = native::frame(CachedDefinitions, None);
        let context = native::statement_context(row.clone());
        let binding = native::binding_row(row.clone());
        let proof = if unchanged { binding } else { replace(&binding, &[("sql_handle", Val::Text("0x9999".into()))]) };
        let (mut source, trace) = cache_source(
            RetainedPlans,
            row,
            Default::default(),
            CatalogReplies {
                layout: vec![Ok(vec![native::feature(1, 1)]), Ok(vec![NativeRow::of(&[("value", Val::Int(0))])])],
                final_proof: vec![Ok(vec![proof])],
            },
        );
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
        else {
            panic!("retained plan page")
        };
        assert_eq!(records.len(), 1);
        assert!(next_cursor.is_none());
        let TelemetryRecord::ObjectDefinition(record) = &records[0] else { panic!("definition") };
        let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlRetainedPlan(plan),
        )) = &record.fact
        else {
            panic!("retained plan")
        };
        assert_eq!(plan.context, context);
        assert_eq!(plan.statement_executions, Some(Counter::new(2)));
        assert_eq!(
            plan.database_last_query_plan_stats,
            Some(false),
            "retained data is possible independently of this setting"
        );
        if unchanged {
            let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
            assert!(completed.observation.snapshot().unwrap().sources[0].complete_scope);
            assert_eq!(source.query_count(), 9, "local authority replaces duplicate legacy target/clock phases");
        } else {
            let error = source.finish().await.err().unwrap();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
            assert_eq!(source.query_count(), 8, "failed module proof must stop before the native owner recheck");
        }
        assert_eq!(trace.stream_count(), 1);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn unqualified_retained_plan_tokens_keep_raw_counters_with_partial_scope_and_no_extra_proof_sql() {
    let row = replace(&native::frame(CachedDefinitions, None), &[("sql_handle", Val::Text("0x0000".into()))]);
    let (mut source, trace) = cache_source(
        RetainedPlans,
        row,
        Default::default(),
        CatalogReplies {
            layout: vec![Ok(vec![native::feature(1, 1)]), Ok(vec![NativeRow::of(&[("value", Val::Int(1))])])],
            final_proof: vec![],
        },
    );
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
    else {
        panic!("retained plan page")
    };
    let TelemetryRecord::ObjectDefinition(record) = &records[0] else { panic!("definition") };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlRetainedPlan(plan),
    )) = &record.fact
    else {
        panic!("retained plan")
    };
    assert_eq!(plan.statement_executions, Some(Counter::new(2)));
    assert!(matches!(
        plan.batch_plan.payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
    ));
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let coverage = &completed.observation.snapshot().unwrap().sources[0];
    assert_eq!(coverage.state, culprit_model::SourceState::Partial);
    assert!(!coverage.complete_scope);
    assert!(
        !trace.calls().iter().any(|call| { call.sql.contains("sys.dm_exec_plan_attributes(selected.plan_handle)") })
    );
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

fn joined_parameter_plan(count: usize) -> (String, String) {
    let mut sql = "SELECT p0.id FROM @Rows p0".to_owned();
    for at in 1..count {
        sql.push_str(&format!(" CROSS JOIN @Rows p{at}"));
    }
    let mut operators = (0..count)
        .map(|at| {
            let id = u32::MAX - u32::try_from(at).unwrap();
            format!(
                r#"<RelOp NodeId="{id}" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="1" EstimatedTotalSubtreeCost="1"><TableScan><Object Table="[@Rows]" Alias="[p{at}]" /></TableScan></RelOp>"#
            )
        })
        .collect::<Vec<_>>();
    let mut join_id = 0;
    while operators.len() > 1 {
        operators = operators
            .chunks(2)
            .map(|children| {
                if children.len() == 1 {
                    return children[0].clone();
                }
                let id = join_id;
                join_id += 1;
                format!(
                    r#"<RelOp NodeId="{id}" PhysicalOp="Nested Loops" LogicalOp="Inner Join" EstimateRows="1" EstimatedTotalSubtreeCost="1"><NestedLoops>{}{}</NestedLoops></RelOp>"#,
                    children[0], children[1]
                )
            })
            .collect();
    }
    let xml = format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="{sql}" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan>{}</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#,
        operators.pop().unwrap()
    );
    (sql, xml)
}

#[tokio::test]
async fn cached_definitions_keep_relational_input_binding_limit_and_literal_versions() {
    use culprit_mssql::plan_cache::definitions::MAX_MSSQL_RELATIONAL_INPUT_BINDINGS;

    for count in [MAX_MSSQL_RELATIONAL_INPUT_BINDINGS, MAX_MSSQL_RELATIONAL_INPUT_BINDINGS + 1] {
        let (sql, xml) = joined_parameter_plan(count);
        let (mut source, _) = cached_definitions(native::module_row(&sql, &xml));
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
        else {
            panic!("cached definitions page")
        };
        assert!(next_cursor.is_none());
        assert_eq!(records.len(), 1);
        let TelemetryRecord::ObjectDefinition(record) = &records[0] else { panic!("definition record") };
        let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlCachedDefinition(definition),
        )) = &record.fact
        else {
            panic!("cached definition fact")
        };
        assert!(definition.statement.payload.is_available());
        assert!(definition.estimated_plan.payload.is_available());
        assert!(definition.module_parameters.is_some());
        if count == MAX_MSSQL_RELATIONAL_INPUT_BINDINGS {
            let proof = definition.relational_input_proof.as_ref().expect("the largest supported native roster");
            assert_eq!(proof.bindings.len(), count);
            assert_eq!(serde_json::to_vec(proof).unwrap().len(), 6_962);
            assert!(cached_relational_inputs_match(proof, &initial, definition));
        } else {
            assert!(definition.relational_input_proof.is_none(), "unavailable proof must not discard native bodies");
        }
        assert!(initial.completed(source.finish().await.unwrap()).unwrap().is_some());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let xml = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT 'private-value' AS canary" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan><RelOp NodeId="0" PhysicalOp="Constant Scan" LogicalOp="Constant Scan" EstimateRows="1" EstimatedTotalSubtreeCost="1"/></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let mut captured = Vec::new();
    for sql in ["SELECT 'private-value' AS canary", "SELECT 'another-value' AS canary"] {
        let (mut source, _) = cached_definitions(native::module_row(sql, xml));
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::ObjectDefinitions, None).await.unwrap()
        else {
            panic!("cached definitions page")
        };
        assert!(next_cursor.is_none());
        let TelemetryRecord::ObjectDefinition(record) = records[0].clone() else { panic!("definition record") };
        assert!(!serde_json::to_string(&record).unwrap().contains("private-value"));
        assert!(!serde_json::to_string(&record).unwrap().contains("another-value"));
        assert!(initial.completed(source.finish().await.unwrap()).unwrap().is_some());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        captured.push(record);
    }
    assert_eq!(captured[0].key, captured[1].key);
    assert_ne!(captured[0].version, captured[1].version);
}
