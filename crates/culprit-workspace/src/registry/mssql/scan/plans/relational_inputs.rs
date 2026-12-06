use super::{decode_cached_module, decode_retained_module, insights_for, test_source};
use culprit_core::{
    ErrorDetail, Plan, PlanKind,
    analysis::mssql_plan_capture::{parse_cached_definition, parse_retained_definition},
    plan_facts::{RelationalInput, RelationalInputKind as Kind, RelationalInputProvenance as Provenance},
    t,
    telemetry::*,
};
use culprit_plans::insights::PlanInsight;

const SQL: &str = "SELECT r.id FROM @Rows r JOIN dbo.Items i ON r.id=i.id";
const DERIVED_SQL: &str = "SELECT d.id FROM (SELECT * FROM @Rows AS r) AS d JOIN dbo.Items AS i ON d.id=i.id";
const CTE_SQL: &str =
    "WITH input AS (SELECT * FROM @Rows AS r) SELECT d.id FROM input AS d JOIN dbo.Items AS i ON d.id=i.id";
const CHAIN_SQL: &str = "WITH seed AS (SELECT r.id FROM @Rows AS r), input AS (SELECT p.id FROM seed AS p) SELECT d.id FROM input AS d JOIN dbo.Items AS i ON d.id=i.id";
const PROJECTION_DERIVED_SQL: &str =
    "SELECT d.id FROM (SELECT r.id,r.Code FROM @Rows AS r) AS d JOIN dbo.Items AS i ON d.id=i.id";
const PROJECTION_CTE_SQL: &str =
    "WITH input AS (SELECT r.id,r.Code FROM @Rows AS r) SELECT d.id FROM input AS d JOIN dbo.Items AS i ON d.id=i.id";
const APPLY_SQL: &str = "SELECT d.input_id FROM @Rows AS r CROSS APPLY (SELECT r.id AS input_id) AS d";
const COUNTED: &str = "SELECT COUNT_BIG(*) FROM @Rows r WHERE (r.id > 9264)";
const ROWS: &str = r#"Table="[@Rows]" Alias="[r]""#;
const ITEMS: &str = r#"Database="[app]" Schema="[dbo]" Table="[Items]" Alias="[i]""#;

fn document(statements: &str) -> String {
    format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements>{statements}</Statements></Batch></BatchSequence></ShowPlanXML>"
    )
}

fn scan(id: u32, object: &str) -> String {
    format!(
        r#"<RelOp NodeId="{id}" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="0" EstimateRows="100" EstimatedRowsRead="100" EstimatedTotalSubtreeCost="1">
<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10000" ActualRowsRead="20000" ActualExecutions="1" ActualEndOfScans="1" /></RunTimeInformation>
<TableScan><Object {object} /></TableScan></RelOp>"#
    )
}

fn join(sql: &str, left: &str, right: &str, declarations: &str) -> String {
    document(&format!(
        r#"{declarations}<StmtSimple StatementText="{sql}" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="3"><QueryPlan>
<RelOp NodeId="0" PhysicalOp="Nested Loops" LogicalOp="Inner Join" Parallel="0" EstimateRows="100" EstimatedTotalSubtreeCost="3">
<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="100" ActualExecutions="1" /></RunTimeInformation>
<NestedLoops>{left}{right}</NestedLoops></RelOp></QueryPlan></StmtSimple>"#
    ))
}

fn kinds(plan: &Plan) -> Vec<Kind> {
    plan.root
        .children
        .iter()
        .filter_map(|node| node.facts.relational_input.map(|input| input.qualified_kind()))
        .collect()
}

fn completed_counts() -> String {
    t!("insight.relational_input.completed_input_counts", estimated = "100", actual = "20K")
}

fn loop_concern(plan: &Plan) -> Option<PlanInsight> {
    insights_for(plan).into_iter().find(|insight| insight.rule.as_str() == "nested-loops")
}

fn loop_xml() -> String {
    let inner = scan(2, ITEMS)
        .replace(
            "PhysicalOp=\"Table Scan\" LogicalOp=\"Table Scan\"",
            "PhysicalOp=\"Index Seek\" LogicalOp=\"Index Seek\"",
        )
        .replace("<TableScan>", "<IndexScan>")
        .replace("</TableScan>", "</IndexScan>")
        .replace("ActualRowsRead=\"20000\"", "ActualRowsRead=\"2000000\"")
        .replace("ActualExecutions=\"1\"", "ActualExecutions=\"10000\"");
    join(SQL, &scan(1, ROWS), &inner, "")
        .replace("ActualRows=\"100\" ActualExecutions=\"1\"", "ActualRows=\"10000\" ActualExecutions=\"1\"")
}

fn wrapped_loop_xml() -> String {
    let scan = scan(1, ROWS);
    let wrapper = format!(
        r#"<RelOp NodeId="3" PhysicalOp="Compute Scalar" LogicalOp="Compute Scalar" Parallel="0" EstimateRows="100" EstimatedTotalSubtreeCost="1">
<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10000" ActualExecutions="1" /></RunTimeInformation>
<ComputeScalar>{scan}</ComputeScalar></RelOp>"#
    );
    loop_xml().replacen(&scan, &wrapper, 1)
}

#[test]
fn pre_redaction_bindings_restore_cached_and_retained_named_joins_without_current_namespace_inference() {
    for sql in [
        "SELECT r.id FROM @Rows r CROSS JOIN dbo.Items i",
        "SELECT d.id FROM (SELECT * FROM @Rows AS r) AS d CROSS JOIN dbo.Items AS i",
        "WITH input AS (SELECT * FROM @Rows AS r) SELECT d.id FROM input AS d CROSS JOIN dbo.Items AS i",
        "WITH [入力] AS (SELECT * FROM @Rows AS r) SELECT [外].id FROM [入力] AS [外] CROSS JOIN dbo.Items AS i",
        "SELECT d.id FROM (SELECT r.id,r.Code FROM @Rows AS r) AS d CROSS JOIN dbo.Items AS i",
        "WITH input AS (SELECT r.id,r.Code FROM @Rows AS r) SELECT d.id FROM input AS d CROSS JOIN dbo.Items AS i",
    ] {
        let raw = join(sql, &scan(1, ROWS), &scan(2, ITEMS), "")
            .replace("<NestedLoops>", "<Warnings NoJoinPredicate=\"true\" /><NestedLoops>");
        for retained in [false, true] {
            let xml = if retained {
                raw.clone()
            } else {
                raw.lines().filter(|line| !line.contains("<RunTimeInformation>")).collect::<Vec<_>>().join("\n")
            };
            let source = test_source(if retained {
                SnapshotDataset::RetainedPlans
            } else {
                SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions)
            });
            let (plan, proof, without) = if retained {
                let native = decode_retained_module(sql, &xml, Some(&source)).unwrap();
                let proof =
                    native.relational_input_proof.clone().expect("original namespace is retained before redaction");
                let plan = parse_retained_definition(&native, &source).unwrap();
                let mut missing = native.clone();
                missing.relational_input_proof = None;
                (plan, proof, parse_retained_definition(&missing, &source).unwrap())
            } else {
                let native = decode_cached_module(sql, &xml, false, Some(&source)).unwrap();
                let proof =
                    native.relational_input_proof.clone().expect("original namespace is retained before redaction");
                let plan = parse_cached_definition(&native, &source).unwrap();
                let mut missing = native.clone();
                missing.relational_input_proof = None;
                (plan, proof, parse_cached_definition(&missing, &source).unwrap())
            };
            assert_eq!(proof.bindings.len(), 1);
            assert_eq!(proof.bindings[0].node_id, 1);
            assert_eq!(kinds(&plan), vec![Kind::TableValuedParameter]);
            assert_eq!(kinds(&without), vec![Kind::Unknown]);
            assert_eq!(plan.kind, if retained { PlanKind::Actual } else { PlanKind::Estimated });
            let insights = insights_for(&plan);
            assert!(insights.iter().any(|insight| insight.rule.as_str() == "no-join-predicate"));
            assert!(insights.iter().all(|insight| !insight.detail.contains(&completed_counts())));
            let encoded = serde_json::to_string(&proof).unwrap();
            assert!(!encoded.contains("app") && !encoded.contains("Items") && !encoded.contains("RowsType"));
        }
    }
}

#[test]
fn present_binding_for_a_different_source_or_native_node_is_an_integrity_failure() {
    for sql in [SQL, DERIVED_SQL, CTE_SQL, PROJECTION_DERIVED_SQL, PROJECTION_CTE_SQL] {
        let source = test_source(SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions));
        let xml = join(sql, &scan(1, ROWS), &scan(2, ITEMS), "");
        let original = decode_cached_module(sql, &xml, false, Some(&source)).unwrap();
        assert!(original.relational_input_proof.is_some());
        let mut other = source.clone();
        other.source = "another-capture-source".into();
        for (value, scope) in [(&original, &other), (&original, &source)] {
            let mut value = value.clone();
            if scope == &source {
                value.relational_input_proof = None;
                value.relational_input_proof = Some(
                    culprit_core::telemetry::bind_cached_relational_inputs(
                        scope,
                        &value,
                        vec![MssqlRelationalInputBinding {
                            node_id: 999,
                            input: RelationalInput {
                                kind: Kind::TableValuedParameter,
                                provenance: Provenance::NativeParameterMetadata,
                            },
                        }],
                    )
                    .unwrap(),
                );
                assert!(value.is_valid(), "the native parser must reject a self-consistent but false NodeId claim");
            }
            let error = parse_cached_definition(&value, scope).unwrap_err();
            assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
        }
    }
}

#[test]
fn unsupported_namespace_scope_keeps_payloads_and_does_not_mint_a_retained_binding() {
    for sql in [SQL, DERIVED_SQL, CTE_SQL, PROJECTION_DERIVED_SQL, PROJECTION_CTE_SQL] {
        for scenario in ["foreign-object", "missing-member", "missing-epoch", "nested-function", "missing-module"] {
            let mut source = test_source(SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions));
            let mut xml = join(sql, &scan(1, ROWS), &scan(2, ITEMS), "");
            if scenario == "foreign-object" {
                xml = xml.replace("Database=\"[app]\"", "Database=\"[other]\"");
            }
            if scenario == "nested-function" {
                xml = xml.replace("<QueryPlan>", "<QueryPlan ContainsInlineScalarTsqlUdfs=\"true\">");
            }
            if scenario == "missing-member" {
                let SourcePartition::InstanceLocal { member, .. } = &mut source.partition else { panic!() };
                *member = None;
            }
            if scenario == "missing-epoch" {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!() };
                *epoch = None;
            }
            let value = decode_cached_module(sql, &xml, scenario == "missing-module", Some(&source)).unwrap();
            assert!(value.relational_input_proof.is_none(), "{scenario}");
            assert!(value.statement.payload.is_available() && value.estimated_plan.payload.is_available());
        }
    }
}

#[test]
fn cached_and_retained_apply_originals_replay_the_same_exact_binding_and_reject_a_foreign_source_or_false_node() {
    let sql = format!("{APPLY_SQL} WHERE d.input_id > 9264");
    let raw = document(&format!(
        r#"<StmtSimple StatementText="{sql}" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan>{}</QueryPlan></StmtSimple>"#,
        scan(1, ROWS)
    ));
    for retained in [false, true] {
        let xml = if retained {
            raw.clone()
        } else {
            raw.lines().filter(|line| !line.contains("<RunTimeInformation>")).collect::<Vec<_>>().join("\n")
        };
        let source = test_source(if retained {
            SnapshotDataset::RetainedPlans
        } else {
            SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions)
        });
        let mut foreign = source.clone();
        foreign.source = "another-original-source".into();
        let (plan, proof, statement, foreign_error, false_error) = if retained {
            let original = decode_retained_module(&sql, &xml, Some(&source)).unwrap();
            let plan = parse_retained_definition(&original, &source).unwrap();
            let foreign_error = parse_retained_definition(&original, &foreign).unwrap_err();
            let mut changed = original.clone();
            changed.relational_input_proof.as_mut().unwrap().bindings[0].node_id = 999;
            let false_error = parse_retained_definition(&changed, &source).unwrap_err();
            (plan, original.relational_input_proof.unwrap(), original.statement, foreign_error, false_error)
        } else {
            let original = decode_cached_module(&sql, &xml, false, Some(&source)).unwrap();
            let plan = parse_cached_definition(&original, &source).unwrap();
            let foreign_error = parse_cached_definition(&original, &foreign).unwrap_err();
            let mut changed = original.clone();
            changed.relational_input_proof.as_mut().unwrap().bindings[0].node_id = 999;
            let false_error = parse_cached_definition(&changed, &source).unwrap_err();
            (plan, original.relational_input_proof.unwrap(), original.statement, foreign_error, false_error)
        };
        assert_eq!(plan.root.facts().relational_input.unwrap().qualified_kind(), Kind::TableValuedParameter);
        assert_eq!(plan.root.facts().table_alias.as_deref(), Some("r"));
        assert_eq!(proof.bindings.len(), 1);
        assert_eq!(proof.bindings[0].node_id, 1);
        assert_eq!(plan.kind, if retained { PlanKind::Actual } else { PlanKind::Estimated });
        for error in [foreign_error, false_error] {
            assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
        }
        let DefinitionPayload::Available { text, .. } = statement.payload else { panic!("original body") };
        assert!(text.contains("CROSS APPLY"));
        assert!(!text.contains("9264"), "retained SQL literals remain redacted independently of native proof hashes");
    }
}

#[test]
fn original_cached_and_retained_chain_bindings_replay_without_current_namespace_or_module_inference() {
    for retained in [false, true] {
        let raw = join(CHAIN_SQL, &scan(1, ROWS), &scan(2, ITEMS), "");
        let xml = if retained {
            raw
        } else {
            raw.lines().filter(|line| !line.contains("<RunTimeInformation>")).collect::<Vec<_>>().join("\n")
        };
        let source = test_source(if retained {
            SnapshotDataset::RetainedPlans
        } else {
            SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions)
        });
        let (plan, missing) = if retained {
            let original = decode_retained_module(CHAIN_SQL, &xml, Some(&source)).unwrap();
            assert_eq!(original.relational_input_proof.as_ref().unwrap().bindings[0].node_id, 1);
            let plan = parse_retained_definition(&original, &source).unwrap();
            let mut wrong = original.clone();
            wrong.module_parameters = None;
            assert!(
                parse_retained_definition(&wrong, &source).is_err(),
                "a retained proof cannot replace the original module declaration"
            );
            let mut other = source.clone();
            other.source = "foreign-original-capture".into();
            assert!(parse_retained_definition(&original, &other).is_err());
            let mut missing = original;
            missing.relational_input_proof = None;
            (plan, parse_retained_definition(&missing, &source).unwrap())
        } else {
            let original = decode_cached_module(CHAIN_SQL, &xml, false, Some(&source)).unwrap();
            assert_eq!(original.relational_input_proof.as_ref().unwrap().bindings[0].node_id, 1);
            let plan = parse_cached_definition(&original, &source).unwrap();
            let mut wrong = original.clone();
            wrong.module_parameters = None;
            assert!(
                parse_cached_definition(&wrong, &source).is_err(),
                "a retained proof cannot replace the original module declaration"
            );
            let mut other = source.clone();
            other.source = "foreign-original-capture".into();
            assert!(parse_cached_definition(&original, &other).is_err());
            let mut missing = original;
            missing.relational_input_proof = None;
            (plan, parse_cached_definition(&missing, &source).unwrap())
        };
        assert_eq!(kinds(&plan), vec![Kind::TableValuedParameter]);
        assert_eq!(plan.root.children[0].facts().table_alias.as_deref(), Some("r"));
        assert_eq!(kinds(&missing), vec![Kind::Unknown]);
    }
}

#[test]
fn original_native_count_binding_survives_bounded_definition_redaction_and_refuses_module_substitution() {
    let filtered = scan(1, ROWS).replace("</TableScan>", r#"<Predicate><ScalarOperator ScalarString="[r].[id]&gt;(9264)"><Compare CompareOp="GT"><ScalarOperator><Identifier><ColumnReference Table="[@Rows]" Alias="[r]" Column="id" /></Identifier></ScalarOperator><ScalarOperator><Const ConstValue="(9264)" /></ScalarOperator></Compare></ScalarOperator></Predicate></TableScan>"#);
    let xml = document(&format!(
        r#"<StmtSimple StatementText="{COUNTED}" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="2"><QueryPlan>
<RelOp NodeId="0" PhysicalOp="Stream Aggregate" LogicalOp="Aggregate" Parallel="0" EstimateRows="1" EstimatedTotalSubtreeCost="2">
<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="1" ActualExecutions="1" /></RunTimeInformation>
<StreamAggregate><DefinedValues><DefinedValue><ColumnReference Column="Expr1000" /><ScalarOperator ScalarString="COUNT_BIG(*)"><Aggregate AggType="countstar" Distinct="false" /></ScalarOperator></DefinedValue></DefinedValues>{filtered}</StreamAggregate>
</RelOp></QueryPlan></StmtSimple>"#
    ));
    let source = test_source(SnapshotDataset::RetainedPlans);
    let native = decode_retained_module(COUNTED, &xml, Some(&source)).unwrap();
    assert!(native.relational_input_proof.is_some());
    let plan = parse_retained_definition(&native, &source).unwrap();
    assert!(insights_for(&plan).iter().any(|insight| insight.detail.contains(&completed_counts())));
    let mut changed = native;
    changed.module_parameters.as_mut().unwrap().sql_handle.replace_range(2..4, "99");
    assert!(parse_retained_definition(&changed, &source).is_err());
}

#[test]
fn original_hash_build_role_replays_from_cached_and_retained_payloads_without_current_schema_authority() {
    let raw = join(SQL, &scan(1, ROWS), &scan(2, ITEMS), "")
        .replace("PhysicalOp=\"Nested Loops\"", "PhysicalOp=\"Hash Match\"")
        .replace("<NestedLoops>", r#"<Hash><HashKeysBuild><ColumnReference Table="[@Rows]" Alias="[r]" Column="id" /></HashKeysBuild><HashKeysProbe><ColumnReference Database="[app]" Schema="[dbo]" Table="[Items]" Alias="[i]" Column="id" /></HashKeysProbe>"#)
        .replace("</NestedLoops>", "</Hash>");
    for retained in [false, true] {
        let xml = if retained {
            raw.clone()
        } else {
            raw.lines().filter(|line| !line.contains("<RunTimeInformation>")).collect::<Vec<_>>().join("\n")
        };
        let source = test_source(if retained {
            SnapshotDataset::RetainedPlans
        } else {
            SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions)
        });
        let plan = if retained {
            let original = decode_retained_module(SQL, &xml, Some(&source)).unwrap();
            assert_eq!(original.relational_input_proof.as_ref().unwrap().bindings[0].node_id, 1);
            parse_retained_definition(&original, &source).unwrap()
        } else {
            let original = decode_cached_module(SQL, &xml, false, Some(&source)).unwrap();
            assert_eq!(original.relational_input_proof.as_ref().unwrap().bindings[0].node_id, 1);
            parse_cached_definition(&original, &source).unwrap()
        };
        assert_eq!(plan.root.facts().hash_build_input, Some(1));
        assert_eq!(kinds(&plan), vec![Kind::TableValuedParameter]);
        assert_eq!(insights_for(&plan).iter().any(|insight| insight.detail.contains(&completed_counts())), retained);
    }
}

#[test]
fn the_same_wrapped_loop_requires_retained_binding_proof() {
    let xml = wrapped_loop_xml();
    let source = test_source(SnapshotDataset::RetainedPlans);
    let original = decode_retained_module(SQL, &xml, Some(&source)).unwrap();
    assert!(loop_concern(&parse_retained_definition(&original, &source).unwrap()).is_some());
    let mut missing = original;
    missing.relational_input_proof = None;
    assert!(loop_concern(&parse_retained_definition(&missing, &source).unwrap()).is_none());
}

#[test]
fn retained_native_module_proof_survives_redaction_without_borrowing_todays_module() {
    let xml = loop_xml();
    let source = test_source(SnapshotDataset::RetainedPlans);
    let native = decode_retained_module(SQL, &xml, Some(&source)).unwrap();
    assert!(native.relational_input_proof.is_some());
    let plan = parse_retained_definition(&native, &source).unwrap();
    assert!(loop_concern(&plan).is_some());
    let mut missing = native.clone();
    missing.relational_input_proof = None;
    let plan = parse_retained_definition(&missing, &source).unwrap();
    assert!(loop_concern(&plan).is_none());
    let mut changed = native;
    changed.module_parameters.as_mut().unwrap().sql_handle.replace_range(2..4, "99");
    assert!(parse_retained_definition(&changed, &source).is_err());
}

#[test]
fn original_cached_and_retained_alias_bindings_replay_without_reconstructing_current_names() {
    let aliased = [PROJECTION_DERIVED_SQL, PROJECTION_CTE_SQL]
        .map(|sql| sql.replace("r.id,r.Code", "r.id AS input_id,r.Code AS input_code").replace("d.id", "d.input_id"));
    for sql in aliased {
        for retained in [false, true] {
            let raw = join(&sql, &scan(1, ROWS), &scan(2, ITEMS), "");
            let xml = if retained {
                raw
            } else {
                raw.lines().filter(|line| !line.contains("<RunTimeInformation>")).collect::<Vec<_>>().join("\n")
            };
            let source = test_source(if retained {
                SnapshotDataset::RetainedPlans
            } else {
                SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions)
            });
            let (plan, missing) = if retained {
                let original = decode_retained_module(&sql, &xml, Some(&source)).unwrap();
                assert_eq!(original.relational_input_proof.as_ref().unwrap().bindings[0].node_id, 1);
                let plan = parse_retained_definition(&original, &source).unwrap();
                let mut missing = original;
                missing.relational_input_proof = None;
                (plan, parse_retained_definition(&missing, &source).unwrap())
            } else {
                let original = decode_cached_module(&sql, &xml, false, Some(&source)).unwrap();
                assert_eq!(original.relational_input_proof.as_ref().unwrap().bindings[0].node_id, 1);
                let plan = parse_cached_definition(&original, &source).unwrap();
                let mut missing = original;
                missing.relational_input_proof = None;
                (plan, parse_cached_definition(&missing, &source).unwrap())
            };
            assert_eq!(kinds(&plan), vec![Kind::TableValuedParameter]);
            assert_eq!(plan.root.children[0].facts().table_alias.as_deref(), Some("r"));
            assert_eq!(kinds(&missing), vec![Kind::Unknown]);
        }
    }
}
