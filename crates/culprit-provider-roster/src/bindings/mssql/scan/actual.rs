//! Installed SQL Server actual-plan and query-progress binding tests through `MssqlBinding`.
use super::super::MssqlBinding;
use crate::ProviderReads;
use culprit_core::SnapshotDraft;
use culprit_model::{actual::NodeRuntime, error_detail::CollectionStop, plan::PlanKind};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::{
    CacheRead,
    native_test_support::scripted::{self, cache as native, replace},
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::PlanView;
use culprit_protocol::RetainedActualPlanRequest;

const PROGRESS_XML: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM orders" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100" EstimatedTotalSubtreeCost="1"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10" ActualExecutions="1" /></RunTimeInformation><TableScan><Object Table="[orders]"/></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

const RETAINED_XML: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM @Rows" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100" EstimatedTotalSubtreeCost="1"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10000" ActualExecutions="1" /></RunTimeInformation><TableScan><Object Table="[@Rows]" /></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

fn progress_layout(live: bool, profiles: bool) -> NativeRow {
    NativeRow::of(&[
        ("metadata_visibility", Val::Int(1)),
        ("last_actual", Val::Int(1)),
        ("live_xml", Val::Int(i64::from(live))),
        ("profiles", Val::Int(i64::from(profiles))),
    ])
}

fn progress_request() -> NativeRow {
    NativeRow::of(&[
        ("request_count", Val::Int(1)),
        ("session_established", Val::Bool(true)),
        ("ordinal", Val::Int(0)),
        ("observed_at", Val::Text("2020-01-01T12:00:00Z".into())),
        ("checked_session_id", Val::Int(42)),
        ("checked_session_generation", Val::Text("2020-01-01T10:00:00.000".into())),
        ("checked_request_id", Val::Int(0)),
        ("checked_request_generation", Val::Text("2020-01-01T11:00:00.000".into())),
        ("checked_sql_handle", Val::Text("AB".repeat(64))),
        ("checked_begin", Val::Int(0)),
        ("checked_end", Val::Int(-1)),
        ("checked_database_id", Val::Int(7)),
        ("checked_wait_type", Val::Null),
        ("checked_wait_resource", Val::Null),
        ("checked_plan_handle", Val::Text("CD".repeat(64))),
        ("checked_query_hash", Val::Text("0123456789ABCDEF".into())),
        ("checked_plan_hash", Val::Text("EF".repeat(8))),
        ("being_changed", Val::Bool(false)),
        ("selected_database_id", Val::Int(7)),
        ("selected_database_name", Val::Text("app".into())),
        ("reader_session_id", Val::Int(90)),
        ("reader_session_generation", Val::Text("2020-01-01T09:00:00.000".into())),
        ("database_updateability", Val::Text("READ_WRITE".into())),
        ("status", Val::Text("running".into())),
        ("command", Val::Text("SELECT".into())),
        ("wait_type", Val::Null),
        ("wait_time", Val::Int(0)),
        ("elapsed_ms", Val::Int(500)),
        ("cpu_ms", Val::Int(20)),
        ("logical_reads", Val::Int(100)),
        ("percent_complete", Val::Float(0.0)),
        ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
        ("statement_text", Val::Text("SELECT id FROM orders".into())),
        ("live_plan", Val::Text(PROGRESS_XML.into())),
        ("cached_plan", Val::Text(PROGRESS_XML.into())),
    ])
}

fn progress_guard() -> NativeRow {
    let row = progress_request();
    let mut values = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    values.push(("row_kind", Val::Text("guard".into())));
    replace(&NativeRow::of(&values), &[("observed_at", Val::Text("2020-01-01T12:00:00.500Z".into()))])
}

fn progress_profile(node: i64) -> NativeRow {
    NativeRow::of(&[
        ("row_kind", Val::Text("profile".into())),
        ("node_id", Val::Int(node)),
        ("row_count", Val::Int(10)),
        ("estimate_row_count", Val::Int(100)),
        ("elapsed_ms", Val::Int(500)),
        ("cpu_ms", Val::Int(20)),
        ("logical_reads", Val::Int(100)),
        ("end_of_scans", Val::Int(0)),
        ("replays", Val::Int(0)),
        ("closed", Val::Int(0)),
    ])
}

fn with_page_counter(row: &NativeRow, capability: i64, value: Val) -> NativeRow {
    let mut fields = row
        .columns()
        .filter(|(name, _)| {
            !matches!(
                *name,
                "request_page_server_read_capability"
                    | "request_page_server_read_availability"
                    | "request_page_server_reads"
            )
        })
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    fields.extend([
        ("request_page_server_read_capability", Val::Int(capability)),
        ("request_page_server_read_availability", Val::Int(capability)),
        ("request_page_server_reads", value),
    ]);
    NativeRow::of(&fields)
}

#[tokio::test]
async fn the_summary_of_a_kept_plan_says_when_it_last_ran() {
    let roster = culprit_portable_roster::builtin_roster();
    let authority = |at: &str| {
        replace(
            &native::grant_authority(at),
            &[("database_name", Val::Text("app".into())), ("catalog_database_name", Val::Text("app".into()))],
        )
    };
    let base = replace(
        &native::frame(CacheRead::RetainedPlans, None),
        &[
            ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
            ("statement_start_offset", Val::Int(0)),
            ("statement_end_offset", Val::Int(-1)),
            ("source_text_bytes", Val::Null),
            ("text_prefix", Val::Null),
            ("text_complete", Val::Int(0)),
            ("plan_bytes", Val::Int((RETAINED_XML.encode_utf16().count() * 2) as i64)),
            ("query_plan", Val::Text(RETAINED_XML.into())),
            ("execution_count", Val::Int(9_007_199_254_740_993)),
            ("last_start_without_offset", Val::Text("2020-01-01T10:01:00.0070000".into())),
        ],
    );
    let binding_proof = native::binding_row(base.clone());
    let mut cols = base.columns().map(|(k, v)| (k, v.clone())).collect::<Vec<_>>();
    cols.extend([
        ("last_start_at", Val::Text("2020-01-01T08:01:00Z".into())),
        ("query_store_query_id", Val::Int(3)),
        ("query_store_context_settings_id", Val::Int(5)),
        ("query_store_object_id", Val::Int(0)),
        ("query_store_query_hash", Val::Text("0123456789ABCDEF".into())),
        ("query_store_query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("query_store_definition_plan_id", Val::Int(4)),
        ("query_store_plan_hash", Val::Text("0011223344556677".into())),
        ("query_store_plan_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ]);
    let plan_row = NativeRow::of(&cols);
    let replies = vec![
        Ok(vec![native::grant_platform()]),
        Ok(vec![authority("2026-11-14T12:00:00Z")]),
        Ok(vec![progress_layout(true, true)]),
        Ok(vec![NativeRow::of(&[("value", Val::Int(0))])]),
        Ok(vec![plan_row]),
        Ok(vec![binding_proof]),
        Ok(vec![authority("2026-11-14T12:00:01Z")]),
    ];
    let (driver, trace) = scripted::provider("controlled-fixture.invalid", 1433, Some(1), replies).unwrap();
    let request = RetainedActualPlanRequest {
        query_id: "3".into(),
        plan_id: Some("4".into()),
        expected_target: None,
        expected_query: None,
        expected_plan: None,
    };
    let retained = MssqlBinding::bind(driver).last_actual_plan(&request).await.unwrap();
    assert_eq!(retained.plan.kind, PlanKind::Actual);
    assert_eq!(retained.plan.root.act_rows, Some(10000.0));
    let summary = culprit_model::actual::actual_summary_in(PlanView::resolve(&retained.plan, &roster).unwrap());
    assert_eq!(summary.unwrap().last_run_at.as_deref(), Some("2020-01-01T08:01:00Z"));
    assert_eq!(trace.calls().len(), 7);
    assert_eq!(trace.close_count(), 1);
}

#[test]
fn lightweight_profile_zero_times_withdraw_typed_placeholders_and_keep_measured_fallbacks() {
    let roster = culprit_portable_roster::builtin_roster();
    let snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut portable = snapshot.queries()[0].plan.as_ref().unwrap().portable().clone();
    portable.kind = PlanKind::Actual;
    portable.root.children.clear();
    portable.root.act_time_ms = Some(10.0);
    portable.root.runtime = Some(NodeRuntime { cpu_ms: Some(2.0), ..Default::default() });
    portable.facts.elapsed_ms = Some(0.0);
    portable.facts.cpu_ms = Some(0.0);
    portable.props.insert("ElapsedMs".into(), "0".into());
    portable.props.insert("CpuMs".into(), "0".into());
    let mut plan = Plan::new(portable).unwrap();
    culprit_mssql::plan_capture::clear_unrecorded_times(&mut plan).unwrap();
    let actual = culprit_model::actual::actual_summary_in(PlanView::resolve(&plan, &roster).unwrap()).unwrap();
    assert_eq!((actual.elapsed_ms, actual.cpu_ms), (Some(10.0), Some(2.0)));
    plan.facts_mut().elapsed_ms = Some(8.0);
    plan.facts_mut().cpu_ms = Some(3.0);
    culprit_mssql::plan_capture::clear_unrecorded_times(&mut plan).unwrap();
    assert_eq!((plan.facts().elapsed_ms, plan.facts().cpu_ms), (Some(8.0), Some(3.0)));
}

#[tokio::test]
async fn bound_progress_through_installed_binding_supplies_raw_facts_without_invented_prose_or_request_key() {
    // Runs the driver's real actual::progress::read + present -> bind_progress route through MssqlBinding.
    for value in [Val::Null, Val::Int(0), Val::Int(9_007_199_254_740_993), Val::Int(i64::MAX)] {
        let expected = match &value {
            Val::Int(value) => Some(value.to_string()),
            _ => None,
        };
        let replies = vec![
            Ok(vec![with_page_counter(&progress_layout(true, true), 1, Val::Null)]),
            Ok(vec![with_page_counter(&progress_request(), 1, value)]),
            Ok(vec![progress_profile(0), with_page_counter(&progress_guard(), 1, Val::Null)]),
        ];
        let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), replies).unwrap();
        let progress = MssqlBinding::bind(driver).query_progress("42", true).await.unwrap();
        assert_eq!(progress.running, Some(true));
        assert_eq!(progress.page_server_reads, expected);
        assert!(progress.page_server_reads_report.is_none(), "providers supply raw facts; Engine owns prose");
        assert!(progress.request_key.is_none());
        assert!(progress.plan.is_some());
        assert_eq!(progress.nodes.len(), 1);
        assert_eq!(trace.calls().len(), 3);
        assert_eq!(trace.close_count(), 1);
    }

    for (profiles, role) in [(false, Val::Text("READ_WRITE".into())), (true, Val::Null)] {
        let row = replace(&progress_request(), &[("database_updateability", role)]);
        let replies = vec![Ok(vec![progress_layout(false, profiles)]), Ok(vec![row])];
        let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), replies).unwrap();
        let progress = MssqlBinding::bind(driver).query_progress("42", true).await.unwrap();
        assert_eq!(progress.running, Some(true));
        assert!(progress.statement.is_some());
        assert!(progress.plan.is_none() && progress.nodes.is_empty() && progress.request_key.is_none());
        assert_eq!(trace.calls().len(), 2);
        assert_eq!(trace.close_count(), 1);
    }

    for change_at in [0u32, 2, 3] {
        let replies = vec![
            Ok(vec![progress_layout(true, true)]),
            Ok(vec![progress_request()]),
            Ok(vec![progress_profile(0), progress_guard()]),
        ];
        let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), replies).unwrap();
        if change_at > 0 {
            trace.change_generation_at(change_at);
        }
        let result = MssqlBinding::bind(driver).query_progress("42", true).await;
        if change_at == 0 {
            let progress = result.unwrap();
            assert!(progress.plan.is_some());
            assert!(progress.request_key.is_none());
            assert_eq!(trace.calls().len(), 3);
        } else {
            assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::SourceChanged);
            assert_eq!(trace.calls().len(), change_at as usize);
        }
        assert_eq!(trace.close_count(), 1);
    }
}
