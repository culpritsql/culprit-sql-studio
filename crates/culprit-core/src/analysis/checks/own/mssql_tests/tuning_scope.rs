use crate::SnapshotDraft as Snapshot;
use crate::engines::place::engine_of;
use culprit_model::{
    WorkloadKind,
    i18n::Message,
    identity::NativeIdentity,
    workload::{RuntimePopulation, RuntimePopulationCatalog},
};
use culprit_mssql::workload_advice::{ForcedPlan, QueryHint, TuningAdvice, TuningRecommendation};
use culprit_mssql_portable::reports::tuning::QueryStoreScope;

fn covers_workload(snapshot: &Snapshot) -> bool {
    engine_of(&snapshot.server.engine).unwrap().advice_covers_workload(snapshot)
}

fn snapshot() -> Snapshot {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../../fixtures/mssql-demo.json")).unwrap();
    // This synthetic native source explicitly reports an unpartitioned runtime layout.
    snapshot.workload.as_mut().unwrap().population_catalog = Some(RuntimePopulationCatalog {
        membership: culprit_model::workload::RuntimePopulationMembership::NativeCatalog,
        source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
        partitioned: false,
        requires_selection: false,
        populations: Vec::new(),
    });
    snapshot.mssql_mut().unwrap().tuning =
        Some(TuningAdvice { plan_scope: QueryStoreScope::Local, ..Default::default() });
    snapshot
}

fn select(snapshot: &mut Snapshot, group: &str) {
    let workload = snapshot.workload.as_mut().unwrap();
    workload.population = Some(NativeIdentity::new(group));
    workload.population_catalog = Some(RuntimePopulationCatalog {
        membership: culprit_model::workload::RuntimePopulationMembership::NativeCatalog,
        source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
        partitioned: true,
        requires_selection: true,
        populations: ["7", "8"]
            .into_iter()
            .map(|id| RuntimePopulation { identity: NativeIdentity::new(id), label: Message::from(id) })
            .collect(),
    });
}

fn findings(snapshot: &Snapshot) -> Vec<crate::Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    crate::analysis::all()
        .into_iter()
        .find(|check| check.info_in(engines).id == culprit_mssql::workload_advice::tuning::ID)
        .unwrap()
        .run_in(snapshot, culprit_model::engine_access::EngineAccess::admitted(owner), engines.plans())
        .unwrap()
}

fn force_snapshot() -> Snapshot {
    let mut snapshot = snapshot();
    let advice = snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap();
    advice.recommendations.push(TuningRecommendation {
        name: "PR_9".into(),
        kind: "FORCE_LAST_GOOD_PLAN".into(),
        state: Some("Active".into()),
        query_id: Some("9".into()),
        recommended_plan_id: Some("9".into()),
        regressed_plan_id: Some("3".into()),
        estimated_gain: Some(0.75),
        script: Some("EXEC native-unscoped-command".into()),
        ..Default::default()
    });
    advice.forced_plans.push(ForcedPlan { query_id: "9".into(), plan_id: "9".into(), ..Default::default() });
    let mut index = snapshot.indexes.iter().find(|index| index.name == "ix_order_items_product_id").unwrap().clone();
    index.name = "ix_order_items_order_id".into();
    index.columns = vec!["order_id".into()];
    snapshot.indexes.push(index);
    let query = snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|query| query.id == "9").unwrap();
    crate::analysis::plan_fixture::edit(query.plan.as_mut().unwrap(), |plan| plan.root.children[0].est_rows = 1.8);
    snapshot
}

#[test]
fn only_positive_matching_native_population_authorizes_plan_runtime_joins() {
    let base = snapshot();
    assert!(covers_workload(&base));
    for scope in [QueryStoreScope::Unknown, QueryStoreScope::ReplicaGroup { id: "7".into() }] {
        let mut snapshot = base.clone();
        snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().plan_scope = scope;
        assert!(!covers_workload(&snapshot));
    }
    let mut absent = base.clone();
    absent.workload.as_mut().unwrap().population_catalog = None;
    assert!(!covers_workload(&absent), "primary mode and None population are not unpartitioned proof");
    let mut foreign = base.clone();
    foreign.workload.as_mut().unwrap().population_catalog.as_mut().unwrap().source = "other-native-source".into();
    assert!(!covers_workload(&foreign), "display source names cannot qualify another native catalog");
    foreign.workload.as_mut().unwrap().population_catalog = base.workload.as_ref().unwrap().population_catalog.clone();
    foreign.workload.as_mut().unwrap().kind = Some(WorkloadKind::PlanCache);
    assert!(!covers_workload(&foreign), "a retained Query Store catalog is not cache-population proof");
    let mut selected = base;
    select(&mut selected, "7");
    assert!(!covers_workload(&selected), "Local forcing never describes a selected replica group");
    selected.mssql_mut().unwrap().tuning.as_mut().unwrap().plan_scope =
        QueryStoreScope::ReplicaGroup { id: "7".into() };
    assert!(covers_workload(&selected));
    selected.mssql_mut().unwrap().tuning.as_mut().unwrap().plan_scope =
        QueryStoreScope::ReplicaGroup { id: "8".into() };
    assert!(!covers_workload(&selected));
    selected.mssql_mut().unwrap().tuning.as_mut().unwrap().plan_scope =
        QueryStoreScope::ReplicaGroup { id: "7".into() };
    selected.workload.as_mut().unwrap().population = Some(NativeIdentity::new("7").qualified("other", "context"));
    assert!(!covers_workload(&selected), "matching text cannot remove native identity qualifiers");
}

#[test]
fn unknown_global_forcing_keeps_native_facts_without_borrowing_selected_group_cost_or_scan() {
    let mut snapshot = force_snapshot();
    assert!(findings(&snapshot).iter().any(|finding| finding.id == "tuning-advice:forced-scan:9"));
    select(&mut snapshot, "7");
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().plan_scope = QueryStoreScope::Unknown;
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().forced_plans.push(ForcedPlan {
        query_id: "7".into(),
        plan_id: "1".into(),
        failures: 34.0,
        ..Default::default()
    });
    let findings = findings(&snapshot);
    assert_eq!(findings.len(), 3);
    assert!(!findings.iter().any(|finding| finding.id == "tuning-advice:forced-scan:9"));
    for finding in &findings {
        assert!(finding.queries.is_empty());
        assert!(finding.impact.db_time_share.is_none());
        assert!(!finding.inactive);
        assert!(finding.fix.as_ref().unwrap().sql.is_none());
        assert!(!finding.verify.iter().any(|line| line.contains("EXEC ")));
    }
    let recommendation = findings.iter().find(|finding| finding.id == "tuning-advice:force:9").unwrap();
    assert_eq!(recommendation.facts.recommended_plan.as_ref().unwrap().plan, "9");
    assert!(recommendation.metrics.iter().any(|metric| metric.value == 0.75));
    assert!(findings.iter().any(|finding| finding.id == "tuning-advice:forced-failing:7"));
    assert!(findings.iter().any(|finding| finding.id == "tuning-advice:forced-plans"));
}

#[test]
fn exact_group_scope_preserves_measured_scan_and_targets_its_group_in_both_directions() {
    let mut snapshot = force_snapshot();
    select(&mut snapshot, "7");
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().plan_scope =
        QueryStoreScope::ReplicaGroup { id: "7".into() };
    let findings = findings(&snapshot);
    let scan = findings.iter().find(|finding| finding.id == "tuning-advice:forced-scan:9").unwrap();
    assert!(scan.impact.db_time_share.is_some());
    assert_eq!(scan.queries[0].id, "9");
    assert!(
        crate::test_support::granted_fix(&snapshot, scan.fix.as_ref().unwrap())
            .unwrap()
            .contains("@replica_group_id = 7")
    );
    assert!(
        scan.verify
            .iter()
            .any(|line| line.contains("sp_query_store_force_plan") && line.contains("@replica_group_id = 7"))
    );
    let recommendation = findings.iter().find(|finding| finding.id == "tuning-advice:force:9").unwrap();
    let sql = crate::test_support::granted_fix(&snapshot, recommendation.fix.as_ref().unwrap()).unwrap();
    assert!(sql.contains("@replica_group_id = 7"));
    assert!(!sql.contains("native-unscoped-command"), "a source script cannot silently default to primary");
}

#[test]
fn malformed_recommendation_target_keeps_native_advice_without_a_command() {
    let mut snapshot = force_snapshot();
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().recommendations[0].recommended_plan_id = Some("09".into());
    let recommendation = findings(&snapshot).into_iter().find(|finding| finding.id == "tuning-advice:force:9").unwrap();
    assert_eq!(recommendation.facts.refine_role, Some(culprit_model::finding::FindingRole::TuningAdvice));
    assert!(recommendation.facts.fix_kind.is_none());
    assert!(recommendation.fix.as_ref().unwrap().sql.is_none());
    assert!(!recommendation.verify.iter().any(|line| line.contains("EXEC ")));
    assert_eq!(recommendation.facts.recommended_plan.as_ref().unwrap().plan, "09");
}

#[test]
fn readable_secondary_keeps_same_group_measurements_but_never_supplies_local_management_sql() {
    let mut snapshot = force_snapshot();
    select(&mut snapshot, "7");
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().plan_scope =
        QueryStoreScope::ReplicaGroup { id: "7".into() };
    for mode in ["READ_CAPTURE_SECONDARY", "READ_ONLY", "unknown"] {
        snapshot
            .settings
            .iter_mut()
            .find(|setting| setting.name == "query_store_options.actual_state_desc")
            .unwrap()
            .value = mode.into();
        assert!(covers_workload(&snapshot));
        for finding in findings(&snapshot) {
            assert!(finding.fix.as_ref().unwrap().sql.is_none());
            assert!(!finding.verify.iter().any(|line| line.contains("EXEC ")));
        }
    }
}

#[test]
fn explicit_hint_group_is_not_erased_by_unknown_plan_forcing_scope() {
    let mut snapshot = snapshot();
    select(&mut snapshot, "7");
    let tuning = snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap();
    tuning.plan_scope = QueryStoreScope::Unknown;
    tuning.hints.push(QueryHint {
        query_id: "9".into(),
        hint_id: "3".into(),
        scope: QueryStoreScope::ReplicaGroup { id: "8".into() },
        hint: "OPTION(MAXDOP 1)".into(),
        failures: 3.0,
        ..Default::default()
    });
    // SQL Server 2022 can't remove the hint of one group, so there the finding comes without a command.
    for (version, can_remove) in [("16.0.4175.1", false), ("17.0.1000.7", true)] {
        snapshot.server.version = version.into();
        let findings = findings(&snapshot);
        assert_eq!(findings.len(), 1, "{version}");
        assert_eq!(findings[0].id, "tuning-advice:hint-failing:9:replica:8");
        let command = crate::test_support::granted_fix(&snapshot, findings[0].fix.as_ref().unwrap());
        assert_eq!(command.is_some_and(|sql| sql.contains("@replica_group_id = 8")), can_remove, "{version}");
        assert!(findings[0].queries.is_empty());
    }
}

fn index_recommendation(kind: &str) -> TuningRecommendation {
    TuningRecommendation {
        name: "IR_native".into(),
        kind: kind.into(),
        state: Some("Active".into()),
        score: Some(64.0),
        script: Some("EXEC raw_native_index_script".into()),
        index: Some(culprit_mssql::workload_advice::RecommendedIndex {
            schema: "shop".into(),
            table: "orders".into(),
            name: Some(if kind == "DropIndex" { "ix_orders_channel" } else { "native_script_canary" }.into()),
            columns: if kind == "DropIndex" { Vec::new() } else { vec!["channel".into(), "created_at".into()] },
            include: Vec::new(),
        }),
        ..Default::default()
    }
}

#[test]
fn native_drop_only_adds_advice_for_an_index_the_catalog_does_not_already_cover() {
    use culprit_model::catalog::IndexUsageScope;
    let mut snapshot = snapshot();
    snapshot.set_index_usage_scope(Some(IndexUsageScope::AllReadMembers));
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().recommendations = vec![index_recommendation("DropIndex")];
    let row = snapshot.indexes.iter_mut().find(|index| index.name == "ix_orders_channel").unwrap();
    row.reads = Some(5.0);
    let mut keeper = row.clone();
    keeper.name = "ix_orders_channel_keep".into();
    keeper.reads = Some(20.0);
    let advised = |scan: &Snapshot| {
        findings(scan).iter().any(|finding| finding.id == "tuning-advice:drop-index:shop.orders.ix_orders_channel")
    };
    assert!(advised(&snapshot));
    snapshot.indexes.push(keeper);
    assert!(!advised(&snapshot));
    snapshot.indexes.reverse();
    assert!(!advised(&snapshot));
    snapshot.indexes[0].schema = "another_schema".into();
    assert!(advised(&snapshot));
}

#[test]
fn only_a_qualified_optimizer_request_for_the_same_table_and_keys_replaces_azure_advice() {
    let mut snapshot = snapshot();
    let create = index_recommendation("CreateIndex");
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().recommendations = vec![create];
    snapshot.missing_indexes = vec![culprit_model::catalog::MissingIndex {
        schema: "SHOP".into(),
        table: "Orders".into(),
        equality: vec!["CREATED_AT".into()],
        inequality: vec!["channel".into()],
        include: Vec::new(),
        seeks: 20.0,
        scans: 0.0,
        avg_query_cost: 2.0,
        avg_impact_pct: 50.0,
        last_used: None,
        query_hashes: Vec::new(),
    }];
    let advised =
        |scan: &Snapshot| findings(scan).iter().any(|finding| finding.id.starts_with("tuning-advice:create-index:"));
    assert!(!advised(&snapshot));
    snapshot.missing_indexes[0].seeks = 1.0;
    assert!(advised(&snapshot));
    snapshot.missing_indexes[0].seeks = 20.0;
    snapshot.missing_indexes[0].inequality.push("another_key".into());
    assert!(advised(&snapshot));
    snapshot.missing_indexes[0].inequality.truncate(1);
    snapshot.missing_indexes[0].schema = "another_schema".into();
    assert!(advised(&snapshot));
}

#[test]
fn database_wide_index_recommendations_do_not_borrow_selected_group_queries_or_costs() {
    let mut snapshot = snapshot();
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().plan_scope = QueryStoreScope::Unknown;
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().recommendations = vec![index_recommendation("CreateIndex")];
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.text = "SELECT total FROM shop.orders WHERE channel = @channel AND created_at = @at".into();
    query.plan = None;
    let unpartitioned = findings(&snapshot);
    let positive = unpartitioned.iter().find(|finding| finding.id.starts_with("tuning-advice:create-index:")).unwrap();
    assert_eq!(positive.facts.index_advice, Some(culprit_model::finding::IndexAdviceRole::Add));
    assert!(!serde_json::to_string(positive).unwrap().contains("raw_native_index_script"));
    assert!(!positive.queries.is_empty(), "known unpartitioned runtime remains useful without plan-forcing scope");
    select(&mut snapshot, "7");
    let selected = findings(&snapshot);
    let native = selected.iter().find(|finding| finding.id == positive.id).unwrap();
    assert!(native.queries.is_empty());
    assert!(native.impact.db_time_share.is_none());
    assert!(!native.inactive);
    assert!(native.metrics.iter().any(|metric| metric.value == 64.0), "independent native score is preserved");
}

#[test]
fn native_drop_recommendation_cannot_bypass_all_read_member_usage_coverage() {
    use culprit_model::catalog::IndexUsageScope;
    let mut snapshot = snapshot();
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().recommendations = vec![index_recommendation("DropIndex")];
    // Positive local use avoids the ordinary unused-index route; this is specifically the native recommendation.
    snapshot.indexes.iter_mut().find(|index| index.name == "ix_orders_channel").unwrap().reads = Some(5.0);
    for scope in [
        None,
        Some(IndexUsageScope::ConnectedMember),
        Some(IndexUsageScope::ObservedMembers),
        Some(IndexUsageScope::AllReadMembers),
    ] {
        snapshot.set_index_usage_scope(scope);
        let findings = findings(&snapshot);
        let native = findings
            .iter()
            .find(|finding| finding.id == "tuning-advice:drop-index:shop.orders.ix_orders_channel")
            .unwrap();
        let complete = scope == Some(IndexUsageScope::AllReadMembers);
        assert_eq!(native.facts.index_advice, Some(culprit_model::finding::IndexAdviceRole::Cleanup));
        assert_eq!(native.is_actionable(), complete);
        assert_eq!(native.fix.as_ref().unwrap().sql.is_some(), complete);
        assert!(native.metrics.iter().any(|metric| metric.value == 5.0));
        if !complete {
            assert_eq!(native.actionability, culprit_model::finding::Actionability::Information);
            assert!(!native.verify.iter().any(|line| line.contains("after disabling")));
        }
    }
}

#[test]
fn observed_window_group_keeps_positive_runtime_but_cannot_supply_plan_management_authority() {
    let mut snapshot = force_snapshot();
    select(&mut snapshot, "7");
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().plan_scope =
        QueryStoreScope::ReplicaGroup { id: "7".into() };
    let scan = findings(&snapshot).into_iter().find(|finding| finding.id == "tuning-advice:forced-scan:9").unwrap();
    assert!(
        crate::test_support::granted_fix(&snapshot, scan.fix.as_ref().unwrap())
            .unwrap()
            .contains("@replica_group_id = 7")
    );
    let workload = snapshot.workload.as_mut().unwrap();
    workload.population_catalog.as_mut().unwrap().membership =
        culprit_model::workload::RuntimePopulationMembership::ObservedWindow {
            from: culprit_model::UtcInstant::parse(&workload.window_start.clone().unwrap()).unwrap(),
            until: culprit_model::UtcInstant::parse(&workload.window_end.clone().unwrap()).unwrap(),
        };
    assert!(covers_workload(&snapshot), "same-group positive runtime is retained");
    let scan = findings(&snapshot).into_iter().find(|finding| finding.id == "tuning-advice:forced-scan:9").unwrap();
    assert!(scan.impact.db_time_share.is_some());
    assert!(scan.fix.as_ref().unwrap().sql.is_none());
    assert!(!scan.verify.iter().any(|line| line.contains("EXEC ")));
}

/// The usual SQL Server since 2022: its list of replicas is empty, and the rows of the window name the primary. The finding
/// keeps its cost and its commands, and they name no group.
#[test]
fn a_server_without_secondaries_gets_the_forced_scan_with_commands_that_name_no_group() {
    let mut snapshot = force_snapshot();
    let of_the_window = |snapshot: &mut Snapshot, groups: &[&str]| {
        let workload = snapshot.workload.as_mut().unwrap();
        workload.population = Some(NativeIdentity::new("1"));
        let at = |time: &Option<String>| culprit_model::UtcInstant::parse(time.as_ref().unwrap()).unwrap();
        workload.population_catalog = Some(RuntimePopulationCatalog {
            membership: culprit_model::workload::RuntimePopulationMembership::ObservedWindow {
                from: at(&workload.window_start),
                until: at(&workload.window_end),
            },
            source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
            partitioned: true,
            requires_selection: groups.len() > 1,
            populations: groups
                .iter()
                .map(|id| RuntimePopulation { identity: NativeIdentity::new(*id), label: Message::from(*id) })
                .collect(),
        });
    };
    let scan = |snapshot: &Snapshot| {
        findings(snapshot).into_iter().find(|finding| finding.id == "tuning-advice:forced-scan:9").unwrap()
    };
    snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().plan_scope =
        QueryStoreScope::ReplicaGroup { id: "1".into() };
    of_the_window(&mut snapshot, &["1"]);
    let found = scan(&snapshot);
    assert!(found.impact.db_time_share.is_some());
    let sql = crate::test_support::granted_fix(&snapshot, found.fix.as_ref().unwrap()).unwrap();
    assert!(sql.contains("EXEC sp_query_store_unforce_plan @query_id = 9, @plan_id = 9;"), "{sql}");
    assert!(found.verify.iter().any(|line| line.contains("EXEC sp_query_store_force_plan")));
    // Rows of a second group contradict the empty list, so nobody knows whose plan a command would change.
    of_the_window(&mut snapshot, &["1", "2"]);
    assert!(scan(&snapshot).fix.as_ref().unwrap().sql.is_none());
}
