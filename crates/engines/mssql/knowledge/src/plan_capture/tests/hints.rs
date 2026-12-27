//! Exercise the one cached-statement parser under real SQL hint syntax; syntax supplies no input-kind authority.
use crate::plan_cache::definitions::{MssqlModuleParameters, MssqlRelationalInputProof};
use crate::plan_cache::runtime::{CachedStatementContext, CachedStatementIdentity};
use crate::plan_capture::fixture::test_read_context;
use crate::plan_capture::{CachedInputContext, MssqlPlan, PlanInputOrigin, parse_cached_statement};
use culprit_model::Counter;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::plan::facts::RelationalInputKind;
use culprit_model::workload::StatementOrigin;
use culprit_mssql_portable::plan::sql::mssql_procedure_table_parameters;

const SQL: &str = "SELECT COUNT_BIG(*) AS completed FROM @Rows AS r INNER HASH JOIN dbo.Items AS s WITH(READCOMMITTEDLOCK) ON s.id=r.id OPTION(FORCE ORDER,MAXDOP 1,USE HINT('QUERY_PLAN_PROFILE'))";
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

fn input_kind(sql: &str, database: &str, alias: &str, readonly: bool) -> RelationalInputKind {
    original_plan(sql, database, alias, readonly).root.children[0].facts().relational_input.unwrap().qualified_kind()
}

fn parameters(context: &CachedStatementContext, sql: &str, readonly: bool) -> MssqlModuleParameters {
    MssqlModuleParameters {
        database_id: 5,
        object_id: 42,
        module_number: 1,
        sql_handle: context.identity.sql_handle.clone(),
        table_parameters: if readonly {
            mssql_procedure_table_parameters(&format!("{PREFIX}{sql}")).unwrap()
        } else {
            Default::default()
        },
    }
}

fn original_plan(sql: &str, database: &str, alias: &str, readonly: bool) -> MssqlPlan {
    let context = context(sql);
    let parameters = parameters(&context, sql, readonly);
    let read = test_read_context("app");
    parse_cached_statement(
        &xml(sql, database, alias),
        CachedInputContext {
            statement: &context,
            module_parameters: Some(&parameters),
            text: Some(sql),
            origin: PlanInputOrigin::OriginalNative { read: Some(&read) },
        },
    )
    .unwrap()
}

#[test]
fn original_readonly_module_exact_native_objects_and_all_real_hints_qualify_only_the_selected_tvp_node() {
    assert_eq!(input_kind(SQL, "app", "r", true), RelationalInputKind::TableValuedParameter);
}

#[test]
fn accepted_hint_syntax_cannot_replace_native_readonly_namespace_alias_or_complete_closed_scope_proof() {
    for (sql, database, alias, readonly) in [
        (SQL, "app", "r", false),
        (SQL, "foreign", "r", true),
        (SQL, "app", "other", true),
        (&SQL.replace("QUERY_PLAN_PROFILE", "DISABLE_PARAMETER_SNIFFING"), "app", "r", true),
        (&SQL.replace("READCOMMITTEDLOCK", "INDEX(ix)"), "app", "r", true),
    ] {
        assert_eq!(input_kind(sql, database, alias, readonly), RelationalInputKind::Unknown);
    }
}

#[test]
fn malformed_plan_text_takes_precedence_over_an_invalid_relational_proof() {
    let statement = context(SQL);
    let invalid =
        MssqlRelationalInputProof { source_scope: String::new(), input_sha256: Default::default(), bindings: vec![] };
    let parse = |plan, proof| {
        parse_cached_statement(
            plan,
            CachedInputContext {
                statement: &statement,
                module_parameters: None,
                text: Some(SQL),
                origin: PlanInputOrigin::StoredRedacted { proof },
            },
        )
        .unwrap_err()
    };
    let expected = parse("<ShowPlanXML", None);
    let actual = parse("<ShowPlanXML", Some(&invalid));
    assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(expected).unwrap());

    let plan = xml(SQL, "app", "r");
    let actual = parse(&plan, Some(&invalid));
    let expected = DeliveryProblem::Integrity.error();
    assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(expected).unwrap());
}
