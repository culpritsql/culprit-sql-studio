use super::*;

use culprit_model::{ErrorCode, Result, plan::PlanWarning, t};
use culprit_mssql_knowledge::{
    plan_cache::definitions::MssqlModuleParameters,
    plan_capture::{CachedInputContext, PlanInputOrigin, parse_cached_statement},
};
use culprit_protocol::NativeReadContext;

mod apply;
mod cte;
mod derived;
mod expressions;
mod hash_build;
mod loops;
mod projection;

const SQL: &str = "SELECT r.id FROM @Rows r JOIN dbo.Items i ON r.id=i.id";
const ROWS: &str = r#"Table="[@Rows]" Alias="[r]""#;
const ITEMS: &str = r#"Database="[app]" Schema="[dbo]" Table="[Items]" Alias="[i]""#;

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

fn parse(sql: &str, xml: &str, read: Option<&NativeReadContext>) -> MssqlPlan {
    parse_result(sql, xml, read).unwrap()
}

fn parse_result(sql: &str, xml: &str, read: Option<&NativeReadContext>) -> Result<MssqlPlan> {
    let mut statement = crate::cached_statements::context(&crate::grants::tests::row()).unwrap();
    statement.query_hash = Some("0x0123456789ABCDEF".into());
    let parameters = MssqlModuleParameters {
        database_id: statement.database_id,
        object_id: 1001,
        module_number: 1,
        sql_handle: statement.identity.sql_handle.clone(),
        table_parameters: [("@Rows".into(), vec!["dbo".into(), "RowsType".into()])].into(),
    };
    parse_cached_statement(
        xml,
        CachedInputContext {
            statement: &statement,
            module_parameters: Some(&parameters),
            text: Some(sql),
            origin: PlanInputOrigin::OriginalNative { read },
        },
    )
}

const DUPLICATE_CHILD_NODE_ID: (&str, &str) = ("duplicate child NodeId", r#"NodeId="1""#);
const MISSING_CHILD_NODE_ID: (&str, &str) = ("missing child NodeId collides with root 0", "");

fn assert_child_node_id_refusals(sql: &str, xml: &str, read: &NativeReadContext, cases: &[(&str, &str)]) {
    for (case, replacement) in cases {
        let changed = xml.replacen(r#"NodeId="2""#, replacement, 1);
        assert_ne!(changed, xml, "{case}");
        let error = parse_result(sql, &changed, Some(read))
            .err()
            .unwrap_or_else(|| panic!("{case}: capture accepted an ambiguous operator ID"));
        assert_eq!(error.code, ErrorCode::InvalidInput, "{case}");
        assert_eq!(error.message, t!("collection.invalid_source"), "{case}");
    }
}

fn kinds(plan: &MssqlPlan) -> Vec<Kind> {
    plan.root
        .children
        .iter()
        .filter_map(|node| node.facts.relational_input.map(|input| input.qualified_kind()))
        .collect()
}

#[test]
fn original_module_and_captured_database_bind_a_tvp_beside_an_exact_named_join_input() {
    let xml = join(SQL, &scan(1, ROWS), &scan(2, ITEMS), "");
    let read = crate::plan_fixture::test_read_context("app");
    let plan = parse(SQL, &xml, Some(&read));
    assert_eq!(kinds(&plan), vec![Kind::TableValuedParameter]);
    let input = &plan.root.children[0];
    assert_eq!(input.facts.relational_input.unwrap().provenance, Provenance::NativeParameterMetadata);
    assert_eq!(input.facts.access_rows.unwrap().actual_total, Some(20000.0));
    assert_eq!(input.act_rows, Some(10000.0));
    assert!(input.facts.scan_completion.as_ref().unwrap().is_single_completed_serial_scan());
    let insights = insights(&plan);
    assert!(insights.iter().any(|insight| insight.rule.as_str() == "misestimate"));
    assert!(
        insights.iter().all(|insight| !insight.detail.contains(&t!(
            "insight.relational_input.completed_input_counts",
            estimated = "100",
            actual = "20K"
        ))),
        "a completed scan under JOIN does not establish the entire TVP input population"
    );
    assert_eq!(kinds(&parse(SQL, &xml, None)), vec![Kind::Unknown]);
    assert_eq!(kinds(&parse(SQL, &xml, Some(&crate::plan_fixture::test_read_context("other")))), vec![Kind::Unknown]);
}

#[test]
fn closed_all_variable_join_preserves_module_and_local_proofs_without_a_reader_namespace() {
    let sql = "SELECT r.id FROM @Rows r JOIN @Local l ON r.id=l.id";
    let local = r#"<StmtSimple StatementText="DECLARE @Local TABLE(id int)" />"#;
    let xml = join(sql, &scan(1, ROWS), &scan(2, r#"Table="[@Local]" Alias="[l]""#), local);
    assert_eq!(kinds(&parse(sql, &xml, None)), vec![Kind::TableValuedParameter, Kind::LocalTableVariable]);
    let unknown = xml.replace("DECLARE @Local TABLE(id int)", "DECLARE @Local dbo.RowsType");
    assert_eq!(kinds(&parse(sql, &unknown, None)), vec![Kind::TableValuedParameter, Kind::Unknown]);
    let ambiguous = join(sql, &scan(1, ROWS), &scan(2, r#"Table="[@Local]" Alias="[l]""#), &local.repeat(2));
    assert_eq!(kinds(&parse(sql, &ambiguous, None)), vec![Kind::TableValuedParameter, Kind::Unknown]);
}

#[test]
fn explicit_cross_database_names_match_native_objects_without_guessing_default_schema() {
    let read = crate::plan_fixture::test_read_context("app");
    let sql = SQL.replace("dbo.Items", "[History].[archive].[Items]");
    let object = ITEMS.replace("[app]", "[History]").replace("[dbo]", "[archive]");
    let xml = join(&sql, &scan(1, ROWS), &scan(2, &object), "");
    assert_eq!(kinds(&parse(&sql, &xml, Some(&read))), vec![Kind::TableValuedParameter]);
    assert_eq!(kinds(&parse(&sql, &xml, None)), vec![Kind::Unknown]);
    let wrong = xml.replace("Database=\"[History]\"", "Database=\"[Other]\"");
    assert_eq!(kinds(&parse(&sql, &wrong, Some(&read))), vec![Kind::Unknown]);
    for unresolved in ["Items", "app..Items"] {
        let sql = SQL.replace("dbo.Items", unresolved);
        let xml = join(&sql, &scan(1, ROWS), &scan(2, ITEMS), "");
        assert_eq!(kinds(&parse(&sql, &xml, Some(&read))), vec![Kind::Unknown], "{unresolved}");
    }
}

#[test]
fn exact_quoted_table_and_alias_spelling_is_shared_with_native_object_decoding() {
    let sql = "SELECT r.id FROM @Rows r JOIN [s]]chema].[I.tems] [i]]tem] ON r.id=[i]]tem].id";
    let object = r#"Database="[app]" Schema="[s]]chema]" Table="[I.tems]" Alias="[i]]tem]""#;
    let read = crate::plan_fixture::test_read_context("app");
    let xml = join(sql, &scan(1, ROWS), &scan(2, object), "");
    assert_eq!(kinds(&parse(sql, &xml, Some(&read))), vec![Kind::TableValuedParameter]);
    let wrong_case = xml.replace("Alias=\"[r]\"", "Alias=\"[R]\"");
    assert_eq!(kinds(&parse(sql, &wrong_case, Some(&read))), vec![Kind::Unknown]);
}

#[test]
fn expanded_missing_extra_or_ambiguous_objects_cannot_borrow_an_outer_parameter_kind() {
    let read = crate::plan_fixture::test_read_context("app");
    let base = join(SQL, &scan(1, ROWS), &scan(2, ITEMS), "");
    for xml in [
        base.replace("Table=\"[Items]\"", "Table=\"[ExpandedBase]\""),
        base.replace("Alias=\"[i]\"", "Alias=\"[expanded]\""),
        base.replace("Schema=\"[dbo]\"", "Schema=\"[other]\""),
        base.replace("Database=\"[app]\"", ""),
        base.replace("</NestedLoops>", &format!("{}</NestedLoops>", scan(3, ROWS))),
        base.replace("</NestedLoops>", &format!("{}</NestedLoops>", scan(3, r#"Table="[@Other]" Alias="[x]""#))),
        join(SQL, &scan(1, ROWS), "", ""),
        base.replace("<Object Database=", "<Object Server=\"[linked]\" Database="),
    ] {
        let plan = parse(SQL, &xml, Some(&read));
        assert_eq!(plan.root.children[0].facts.relational_input.unwrap().qualified_kind(), Kind::Unknown, "{xml}");
    }
    assert_child_node_id_refusals(SQL, &base, &read, &[DUPLICATE_CHILD_NODE_ID, MISSING_CHILD_NODE_ID]);
}

#[test]
fn healthy_cardinality_and_competing_native_tvf_keep_their_own_evidence() {
    let read = crate::plan_fixture::test_read_context("app");
    let base = join(SQL, &scan(1, ROWS), &scan(2, ITEMS), "");
    let healthy = base
        .replace("ActualRows=\"10000\"", "ActualRows=\"100\"")
        .replace("ActualRowsRead=\"20000\"", "ActualRowsRead=\"100\"");
    let plan = parse(SQL, &healthy, Some(&read));
    assert_eq!(kinds(&plan), vec![Kind::TableValuedParameter]);
    assert!(!insights(&plan).iter().any(|insight| insight.rule.as_str() == "misestimate"));
    let sql = SQL.replace("dbo.Items i", "dbo.Items(r.id) i");
    let tvf = scan(2, ITEMS)
        .replace("<TableScan>", "<TableValuedFunction>")
        .replace("</TableScan>", "</TableValuedFunction>");
    let plan = parse(&sql, &join(&sql, &scan(1, ROWS), &tvf, ""), Some(&read));
    assert_eq!(kinds(&plan), vec![Kind::Unknown, Kind::TableValuedFunction]);
}

#[test]
fn a_proven_tvp_does_not_suppress_native_cartesian_evidence_or_establish_full_input_size() {
    let read = crate::plan_fixture::test_read_context("app");
    let sql = "SELECT r.id FROM @Rows r CROSS JOIN dbo.Items i";
    let xml = join(sql, &scan(1, ROWS), &scan(2, ITEMS), "")
        .replace("<NestedLoops>", "<Warnings NoJoinPredicate=\"true\" /><NestedLoops>");
    let plan = parse(sql, &xml, Some(&read));
    assert_eq!(kinds(&plan), vec![Kind::TableValuedParameter]);
    assert!(plan.root.warnings.contains(&PlanWarning::NoJoinPredicate));
    let insights = insights(&plan);
    assert!(insights.iter().any(|insight| insight.rule.as_str() == "no-join-predicate"));
    let full_input = t!("insight.relational_input.completed_input_counts", estimated = "100", actual = "20K");
    assert!(insights.iter().all(|insight| !insight.detail.contains(&full_input)));
}

fn native_conversion_join(expression: &str) -> String {
    let left = scan(1, ROWS).replace(
        "</TableScan>",
        &format!(r#"<Predicate><ScalarOperator ScalarString="{expression}" /></Predicate></TableScan>"#),
    );
    join(SQL, &left, &scan(2, ITEMS), "").replace(
        "<QueryPlan>",
        &format!(r#"<QueryPlan><Warnings><PlanAffectingConvert ConvertIssue="Cardinality Estimate" Expression="{expression}" /></Warnings>"#),
    )
}

#[test]
fn native_conversion_of_a_bound_tvp_column_uses_its_structured_type_contract() {
    let read = crate::plan_fixture::test_read_context("app");
    let expression = "CONVERT_IMPLICIT(nvarchar(64),[r].[id],0)=[i].[id]";
    let plan = parse(SQL, &native_conversion_join(expression), Some(&read));
    let input = &plan.root.children[0];
    assert_eq!(input.facts().relational_input.unwrap().qualified_kind(), Kind::TableValuedParameter);
    assert_eq!(input.facts().access_rows.unwrap().actual_total, Some(20_000.0));
    assert_eq!(plan.facts().conversions[0].expression, expression);
    let insight = insights(&plan)
        .into_iter()
        .find(|insight| insight.rule.as_str() == "implicit-conversion")
        .expect("the native input column is converted");
    assert_eq!(insight.fix, t!("insight.implicit_conversion.fix_tvp", input = "@Rows", column = "r.id"));
    assert_eq!(insight.verify, t!("insight.implicit_conversion.verify_tvp"));
    assert!(insight.fix_sql.is_none());
}

#[test]
fn native_missing_or_foreign_input_proof_keeps_generic_conversion_advice() {
    let expression = "CONVERT_IMPLICIT(nvarchar(64),[r].[id],0)=[i].[id]";
    for read in [None, Some(crate::plan_fixture::test_read_context("other"))] {
        let plan = parse(SQL, &native_conversion_join(expression), read.as_ref());
        assert_eq!(plan.root.children[0].facts().relational_input.unwrap().qualified_kind(), Kind::Unknown);
        let insight =
            insights(&plan).into_iter().find(|insight| insight.rule.as_str() == "implicit-conversion").unwrap();
        assert_eq!(insight.fix, culprit_plans::insights::mismatch_fix(Some("r.id"), Some("nvarchar(64)")));
    }
    let read = crate::plan_fixture::test_read_context("app");
    let healthy = "[r].[id]=CONVERT_IMPLICIT(nvarchar(64),[@needle],0)";
    let plan = parse(SQL, &native_conversion_join(healthy), Some(&read));
    assert!(!insights(&plan).iter().any(|insight| insight.rule.as_str() == "implicit-conversion"));
}

#[test]
fn native_tvp_conversion_as_format_keeps_only_a_complete_plain_same_input_reference() {
    let read = crate::plan_fixture::test_read_context("app");
    for (suffix, qualified) in [
        ("[r].[id]", true),
        ("[r].[id] COLLATE Latin1_General_100_CI_AS", false),
        ("[r].[id] + 1", false),
        ("[i].[id]", false),
    ] {
        let expression = format!("CONVERT_IMPLICIT(nvarchar(64),[@Rows].[id] AS {suffix},0)=[i].[id]");
        let plan = parse(SQL, &native_conversion_join(&expression), Some(&read));
        assert_eq!(
            plan.root.children[0].facts().relational_input.unwrap().qualified_kind(),
            Kind::TableValuedParameter
        );
        let insight =
            insights(&plan).into_iter().find(|insight| insight.rule.as_str() == "implicit-conversion").unwrap();
        let expected = if qualified {
            t!("insight.implicit_conversion.fix_tvp", input = "@Rows", column = "@Rows.id")
        } else {
            culprit_plans::insights::mismatch_fix(Some("@Rows.id"), Some("nvarchar(64)"))
        };
        assert_eq!(insight.fix, expected, "{suffix}");
    }
}

fn native_counterpart_join(expression: &str, warning: &str) -> String {
    let right = scan(2, ITEMS).replace(
        "</TableScan>",
        &format!(r#"<Predicate><ScalarOperator ScalarString="{expression}" /></Predicate></TableScan>"#),
    );
    join(SQL, &scan(1, ROWS), &right, "").replace(
        "<QueryPlan>",
        &format!(r#"<QueryPlan><Warnings><PlanAffectingConvert ConvertIssue="Cardinality Estimate" Expression="{warning}" /></Warnings>"#),
    )
}

#[test]
fn native_named_column_conversion_uses_only_the_originally_bound_tvp_counterpart() {
    let comparison = "CONVERT_IMPLICIT(nvarchar(64),[i].[id],0)=[r].[id]";
    let read = crate::plan_fixture::test_read_context("app");
    for warning in [comparison, "CONVERT_IMPLICIT(nvarchar(64),[i].[id],0)"] {
        let plan = parse(SQL, &native_counterpart_join(comparison, warning), Some(&read));
        assert_eq!(
            plan.root.children[0].facts().relational_input.unwrap().qualified_kind(),
            Kind::TableValuedParameter
        );
        let evidence = culprit_plans::insights::conversion_evidence_in(culprit_plans::insights::PlanInput::for_policy(
            &plan,
            culprit_mssql_portable::PLAN_POLICY,
        ))
        .unwrap();
        assert_eq!(evidence.node().unwrap().id, 2);
        let advice = culprit_plans::insights::MismatchAdvice::from_evidence(&evidence);
        assert_eq!(
            advice.fix(Some(evidence.column()), Some(evidence.target())),
            t!("insight.implicit_conversion.fix_tvp", input = "@Rows", column = "r.id")
        );
        assert_eq!(
            advice.summary(),
            Some(t!(
                "insight.implicit_conversion.summary_tvp_counterpart",
                input = "@Rows",
                input_column = "r.id",
                column = "i.id",
                target = "nvarchar(64)"
            ))
        );
    }
}

#[test]
fn native_counterpart_missing_foreign_or_scalar_proof_cannot_select_structured_tvp_advice() {
    let comparison = "CONVERT_IMPLICIT(nvarchar(64),[i].[id],0)=[r].[id]";
    for read in [None, Some(crate::plan_fixture::test_read_context("other"))] {
        let plan = parse(SQL, &native_counterpart_join(comparison, comparison), read.as_ref());
        let evidence = culprit_plans::insights::conversion_evidence_in(culprit_plans::insights::PlanInput::for_policy(
            &plan,
            culprit_mssql_portable::PLAN_POLICY,
        ))
        .unwrap();
        assert!(!matches!(
            culprit_plans::insights::MismatchAdvice::from_evidence(&evidence),
            culprit_plans::insights::MismatchAdvice::TableValuedParameterCounterpart { .. }
        ));
    }
    let read = crate::plan_fixture::test_read_context("app");
    let scalar = "CONVERT_IMPLICIT(nvarchar(64),[i].[id],0)=[@needle]";
    let plan = parse(SQL, &native_counterpart_join(scalar, scalar), Some(&read));
    let evidence = culprit_plans::insights::conversion_evidence_in(culprit_plans::insights::PlanInput::for_policy(
        &plan,
        culprit_mssql_portable::PLAN_POLICY,
    ))
    .unwrap();
    assert_eq!(
        culprit_plans::insights::MismatchAdvice::from_evidence(&evidence).fix(Some("i.id"), Some("nvarchar(64)")),
        culprit_plans::insights::mismatch_fix(Some("i.id"), Some("nvarchar(64)"))
    );
}
