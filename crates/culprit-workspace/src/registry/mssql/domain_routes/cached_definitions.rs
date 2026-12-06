use culprit_core::{
    facts::{
        EngineFact, MssqlFact,
        mssql::{bind_cached_definition, cache_input_origin},
    },
    telemetry::{
        CollectionDescription, MssqlDataset, ObjectDefinitionFact, ObjectDefinitionRecord, SnapshotDataset,
        SourceContinuity, SourceObservation, StateSnapshotDescription, cached_relational_inputs_match,
    },
};
use culprit_model::StateSourceCoverage;
use culprit_mssql::{plan_cache::definitions::MAX_MSSQL_RELATIONAL_INPUT_BINDINGS, read_sources};
use culprit_mssql_provider::native_test_support::plan_inspection;

fn test_source(dataset: SnapshotDataset) -> CollectionDescription {
    let read = plan_inspection::test_read_context("app");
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

#[test]
fn cached_definition_binding_limit_retains_payloads_and_matches_original_envelope() {
    let source = test_source(SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions));
    for count in [MAX_MSSQL_RELATIONAL_INPUT_BINDINGS, MAX_MSSQL_RELATIONAL_INPUT_BINDINGS + 1] {
        let (sql, xml) = joined_parameter_plan(count);
        let read =
            plan_inspection::cached_original_from_module_row(&sql, &xml, false, cache_input_origin(&source)).unwrap();
        let mut definition = bind_cached_definition(read, Some(&source)).unwrap();
        assert!(definition.statement.payload.is_available());
        assert!(definition.estimated_plan.payload.is_available());
        assert!(definition.module_parameters.is_some());
        if count == MAX_MSSQL_RELATIONAL_INPUT_BINDINGS {
            let proof = definition.relational_input_proof.as_ref().expect("the largest supported native roster");
            assert_eq!(proof.bindings.len(), count);
            assert_eq!(serde_json::to_vec(proof).unwrap().len(), 6_962);
            assert!(cached_relational_inputs_match(proof, &source, &definition));
        } else {
            assert!(definition.relational_input_proof.is_none(), "unavailable proof must not discard native bodies");
        }
        definition.relational_input_proof = None;
        let unbound = bind_cached_definition(
            plan_inspection::cached_original_from_module_row(&sql, &xml, false, None).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(definition, unbound);
    }
}

#[test]
fn cached_definition_object_record_tracks_literal_version_changes_without_raw_literals() {
    let xml = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT 'private-value' AS canary" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan><RelOp NodeId="0" PhysicalOp="Constant Scan" LogicalOp="Constant Scan" EstimateRows="1" EstimatedTotalSubtreeCost="1"/></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let first_def = bind_cached_definition(
        plan_inspection::cached_original_from_module_row("SELECT 'private-value' AS canary", xml, false, None).unwrap(),
        None,
    )
    .unwrap();
    assert!(!serde_json::to_string(&first_def).unwrap().contains("private-value"));
    assert!(first_def.statement.native_sha256.is_some());
    assert!(first_def.estimated_plan.payload.is_available());
    let first = ObjectDefinitionRecord::new(
        read_sources::query_store::PLAN_CACHE_USE.id.into(),
        ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlCachedDefinition(Box::new(first_def)))),
    )
    .unwrap();
    let second_def = bind_cached_definition(
        plan_inspection::cached_original_from_module_row("SELECT 'another-value' AS canary", xml, false, None).unwrap(),
        None,
    )
    .unwrap();
    let second = ObjectDefinitionRecord::new(
        first.source.clone(),
        ObjectDefinitionFact::Engine(EngineFact::Mssql(MssqlFact::MssqlCachedDefinition(Box::new(second_def)))),
    )
    .unwrap();
    assert_eq!(first.key, second.key);
    assert_ne!(first.version, second.version);
}
