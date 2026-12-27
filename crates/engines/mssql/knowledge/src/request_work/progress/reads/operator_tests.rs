use crate::request_work::execution_profile::projection::selected;
use crate::request_work::execution_profile::{
    MssqlExecutionOperators, MssqlExecutionOperatorsUnavailable, MssqlOperatorThreadProfile,
};
use crate::request_work::original::MssqlCurrentRequestPlan;
use culprit_model::plan::DefinitionPayload;

fn plan(xml: &str) -> MssqlCurrentRequestPlan {
    MssqlCurrentRequestPlan::Observed {
        observed_from: "2020-01-01T06:00:00.2Z".into(),
        observed_until: "2020-01-01T06:00:00.7Z".into(),
        context: Box::new(
            crate::plan_cache::reads::cached_statements::context(
                &crate::activity::reads::held::current_execution_profile_fixture::cache("2020-01-01T06:00:00.2Z", 4),
            )
            .unwrap(),
        ),
        plan: crate::request_work::original::redact_showplan_payload_in(xml, crate::test_support::engine().grammar()),
    }
}
fn rows() -> Vec<MssqlOperatorThreadProfile> {
    vec![MssqlOperatorThreadProfile {
        node_id: 0,
        thread_id: 1,
        task_address: None,
        physical_operator: "Table Scan".into(),
        counters: Default::default(),
        open_ticks: None,
        close_ticks: None,
        database_id: None,
        object_id: None,
        index_id: None,
    }]
}
#[test]
fn selected_parser_supplies_typed_node_context_without_copying_cached_runtime_or_raw_literals() {
    let native = plan(crate::activity::reads::held::current_execution_profile_fixture::XML);
    let result = selected(&native, Some("0123456789ABCDEF"), &rows(), crate::test_support::engine().grammar());
    let MssqlExecutionOperators::Observed { context, plan_sha256, nodes } = result else { panic!() };
    assert_eq!(context.unwrap().identity.plan_generation, "4");
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].kind, culprit_model::plan::NodeKind::Scan);
    assert_eq!(nodes[0].parallel, Some(true));
    assert!(
        matches!(&nodes[0].predicate, DefinitionPayload::Available { recompile_on_execution: None, .. }),
        "an operator predicate is an expression and carries no statement compilation decision",
    );
    let MssqlCurrentRequestPlan::Observed { plan: DefinitionPayload::Available { sha256, .. }, .. } = native else {
        panic!()
    };
    assert_eq!(sha256, plan_sha256);
    let encoded = serde_json::to_string(&nodes).unwrap();
    assert!(!encoded.contains("private-profile-literal"));
    assert!(!encoded.contains("ActualCPUms"));
    assert!(
        nodes[0].relational_input.is_none_or(|input| {
            input.qualified_kind() != culprit_model::plan_facts::RelationalInputKind::TableValuedParameter
        }),
        "a current module/type binding was not acquired"
    );
}
#[test]
fn unknown_or_foreign_query_and_ambiguous_native_statement_or_node_never_choose_a_representative() {
    for query in [None, Some("0000000000000000"), Some("FEDCBA9876543210")] {
        assert!(matches!(
            selected(
                &plan(crate::activity::reads::held::current_execution_profile_fixture::XML),
                query,
                &rows(),
                crate::test_support::engine().grammar()
            ),
            MssqlExecutionOperators::Unavailable { .. }
        ));
    }
    let mut wrong = rows();
    wrong[0].node_id = 1;
    assert!(matches!(
        selected(
            &plan(crate::activity::reads::held::current_execution_profile_fixture::XML),
            Some("0123456789ABCDEF"),
            &wrong,
            crate::test_support::engine().grammar()
        ),
        MssqlExecutionOperators::Unavailable { reason: MssqlExecutionOperatorsUnavailable::AmbiguousNode }
    ));
    let duplicate = crate::activity::reads::held::current_execution_profile_fixture::XML.replace(
        "</Statements>",
        &format!(
            "{}{}",
            crate::activity::reads::held::current_execution_profile_fixture::XML
                .split("<Statements>")
                .nth(1)
                .unwrap()
                .split("</Statements>")
                .next()
                .unwrap(),
            "</Statements>"
        ),
    );
    assert!(matches!(
        selected(&plan(&duplicate), Some("0123456789ABCDEF"), &rows(), crate::test_support::engine().grammar()),
        MssqlExecutionOperators::Unavailable { .. }
    ));
}

/// Without a row in sys.dm_exec_query_stats, the request's own query hash finds the statement in the plan.
#[test]
fn a_plan_without_a_finished_run_is_matched_by_the_hash_of_the_request() {
    let xml = crate::activity::reads::held::current_execution_profile_fixture::XML;
    let native = MssqlCurrentRequestPlan::NoFinishedRun {
        observed_from: "2020-01-01T06:00:00.2Z".into(),
        observed_until: "2020-01-01T06:00:00.7Z".into(),
        origin: culprit_model::workload::StatementOrigin::Application,
        plan: crate::request_work::original::redact_showplan_payload_in(xml, crate::test_support::engine().grammar()),
    };
    let found = |hash| selected(&native, hash, &rows(), crate::test_support::engine().grammar());
    for hash in ["0123456789ABCDEF", "0x0123456789abcdef"] {
        let MssqlExecutionOperators::Observed { context, nodes, .. } = found(Some(hash)) else { panic!("{hash}") };
        assert!(context.is_none());
        assert_eq!(nodes.len(), 1);
    }
    for hash in [None, Some("0000000000000000"), Some("FEDCBA9876543210")] {
        assert!(matches!(found(hash), MssqlExecutionOperators::Unavailable { .. }), "{hash:?}");
    }
}
