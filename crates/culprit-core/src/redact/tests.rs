use super::{
    Finding, add_finding_evidence_grammars, redact_finding_for_profile, redact_finding_in, redact_plan_in_roster,
    redact_snapshot_in, redact_snapshot_with, stamp_snapshot_for_test, visit,
};
use crate::SnapshotDraft;
use culprit_model::plan::is_measurement;
use culprit_model::redact::{redact_identity, redact_identity_with, redact_measurement_with};
use culprit_model::reports::digest::PlanBaseline;
use culprit_model::sql::{
    ProseSource, redact_expression_for_grammar, redact_prose_for_grammar, redact_sql_for_grammar,
};
use culprit_plans::redact::redact_native_in;

mod adversarial;
mod jobs;
mod namespaces;
mod native_context;
mod parameter_context;
mod policy;
mod postgres_retention;
mod replication;
mod resources;
mod showplan;
mod standalone_samples;

#[test]
fn recorded_messages_and_capability_actions_do_not_retain_private_collector_details() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let message = culprit_model::message!("engine.query_log.stopped", why = "private-collector-canary");
    snapshot.notes.push(culprit_model::CollectorNote::recorded("query log", message.clone()));
    snapshot.sources.push(culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse("query log").expect("a valid source identifier"),
        state: culprit_model::coverage::SourceState::Partial,
        reason: Some(culprit_model::LocalizedText::new(message)),
    });
    snapshot.server.missing.push(culprit_model::MissingCapability::sql(
        culprit_model::Capability::EstimatedPlans,
        culprit_model::message!("engine.query_log.stopped", why = "private-collector-canary"),
        culprit_model::AdviceSql::from_parts(vec![culprit_model::AdvicePart::user_expression(
            "SELECT 'private-collector-canary'",
        )]),
    ));
    let mut shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    shared.render_recorded_messages();
    assert!(!serde_json::to_string(&shared).unwrap().contains("private-collector-canary"));
    assert!(shared.server.missing.iter().all(|m| m.action.is_none()));
}

#[test]
fn distributed_scope_redaction_is_complete_correlated_and_idempotent() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.json")).unwrap();
    let node = crate::facts::yugabyte::node_resources(&snapshot).unwrap().nodes[0].node.clone();
    let scope = format!("node {node}, role 4294000001 only");
    let w = snapshot.workload.as_mut().unwrap();
    w.source = scope.clone();
    w.set_source_label(culprit_model::message!(
        "model.workload.source.ysql",
        scope = "node",
        node = &node,
        limited = "yes",
        role = "4294000001"
    ));
    culprit_model::i18n::scope("fr", || w.refresh_language());
    for q in &mut w.queries {
        if let Some(h) = &mut q.plan_history {
            h.source = scope.clone().into();
        }
    }
    let h = crate::facts::yugabyte::activity_history_mut(&mut snapshot).unwrap();
    h.period.source = scope.clone().into();
    h.period.source.set(culprit_model::message!(
        "model.observation.source.ysql",
        relation = "yb_active_session_history",
        scope = "node",
        node = &node,
        limited = "yes",
        role = "4294000001"
    ));
    let h = crate::facts::yugabyte::termination_history_mut(&mut snapshot).unwrap();
    h.source = scope.clone().into();
    h.visibility = scope.into();
    h.visibility.set(culprit_model::message!("provider.yugabyte.terminations.role_visibility", role = "4294000001"));
    culprit_model::i18n::scope("fr", || snapshot.render_observation_messages());
    snapshot.bind_identity(culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::YUGABYTE,
        &snapshot.server.database.clone(),
        "private-host",
        5433,
        None,
    ));
    stamp_snapshot_for_test(&mut snapshot);
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let text = serde_json::to_string(&shared).unwrap();
    assert!(!text.contains(&node) && !text.contains("4294000001"));
    let masked = &crate::facts::yugabyte::node_resources(&shared).unwrap().nodes[0].node;
    assert!(masked.starts_with("redacted-"));
    let w = shared.workload.as_ref().unwrap();
    assert!(w.source_label.is_none());
    assert!(w.counter_set.as_ref().unwrap().members.contains_key(masked));
    assert!(w.source.contains(masked) && w.source.contains("role [redacted] only"));
    let h = crate::facts::yugabyte::activity_history(&shared).unwrap();
    assert!(h.period.nodes.contains(masked) && h.events.iter().all(|e| e.node.as_ref() == Some(masked)));
    let h = crate::facts::yugabyte::termination_history(&shared).unwrap();
    assert!(h.nodes.contains(masked) && h.events.iter().all(|e| e.node.as_ref() == Some(masked)));
    assert_eq!(
        serde_json::to_value(&shared).unwrap(),
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap()
    );
}

#[test]
fn ysql_literals_are_redacted_without_losing_parameters_or_subplan_references() {
    let roster = culprit_portable_roster::builtin_roster();
    let sql = "SELECT $$private-canary$$, $tag$it's private-canary$tag$, 'private-canary', $1";
    assert_eq!(
        redact_sql_for_grammar(
            sql,
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::YUGABYTE).grammar()
        ),
        "SELECT '?', '?', '?', $1"
    );
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.json")).unwrap();
    snapshot.tables[0].definition = Some(format!("CREATE VIEW sample AS {sql}"));
    snapshot.columns[0].default = Some("$tag$it's private-canary$tag$".into());
    snapshot.indexes[0].filter = Some("value=$$private-canary$$".into());
    let q = &mut snapshot.workload.as_mut().unwrap().queries[0];
    q.text = sql.into();
    let plan = q.plan.as_mut().unwrap();
    plan.edit_portable(|plan| {
        plan.statement = Some(sql.into());
        plan.root.predicate = Some("EXISTS(SubPlan 1) AND value=$tag$it's private-canary$tag$ AND n=42".into());
        Ok(())
    })
    .unwrap();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(!serde_json::to_string(&shared).unwrap().contains("private-canary"));
    let q = &shared.workload.as_ref().unwrap().queries[0];
    assert!(q.text.ends_with("$1"));
    assert_eq!(q.plan.as_ref().unwrap().root.predicate.as_deref(), Some("EXISTS(SubPlan 1) AND value='?' AND n=?"));
}

#[test]
fn retained_plan_bodies_are_redacted_with_their_parent_snapshot() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let q = snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.plan.is_some()).unwrap();
    let mut cached = q.plan.clone().unwrap();
    cached
        .edit_portable(|plan| {
            plan.statement = Some("SELECT 'PLANTED-cache-value'".into());
            plan.raw = Some("PLANTED-cache-native-text".into());
            Ok(())
        })
        .unwrap();
    q.plan_history = Some(crate::PlanHistory {
        source: culprit_model::LocalizedText::raw("native plan cache"),
        kind: culprit_model::workload::PlanHistoryKind::Cache,
        note: culprit_model::LocalizedText::raw("Independent cache periods"),
        captured_plan_id: Some("-123".into()),
        captured_plan: Some(cached),
    });
    let redacted = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(!serde_json::to_string(&redacted).unwrap().contains("PLANTED-cache"));
    let cached = redacted.queries().iter().find_map(|q| q.plan_history.as_ref()?.captured_plan.as_ref()).unwrap();
    assert!(cached.raw.is_none());
}

const CURRENT_PLAN_SAMPLE: &str = "current-plan-sample";
const RETAINED_PLAN_SAMPLE: &str = "retained-plan-sample";

fn snapshot_with_foreign_plans() -> SnapshotDraft {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    let mysql: SnapshotDraft = serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    let mut current = mysql.queries()[0].plan.clone().unwrap();
    current
        .edit_portable(|plan| {
            plan.statement = Some(format!("SELECT \"{CURRENT_PLAN_SAMPLE}\""));
            plan.raw = Some(format!("EXPLAIN SELECT \"{CURRENT_PLAN_SAMPLE}\"").into());
            Ok(())
        })
        .unwrap();
    let mut retained = current.clone();
    retained
        .edit_portable(|plan| {
            plan.statement = Some(format!("SELECT \"{RETAINED_PLAN_SAMPLE}\""));
            plan.raw = Some(format!("EXPLAIN SELECT \"{RETAINED_PLAN_SAMPLE}\"").into());
            Ok(())
        })
        .unwrap();
    query.plan = Some(current);
    query.plan_history = Some(crate::PlanHistory {
        source: "plan cache".into(),
        kind: culprit_model::workload::PlanHistoryKind::Cache,
        note: "cache observation".into(),
        captured_plan_id: None,
        captured_plan: Some(retained),
    });
    snapshot
}

#[test]
fn each_snapshot_projects_identically_with_only_its_declared_owner() {
    let installed = culprit_portable_roster::builtin_roster();
    for engine in policy::all_engines() {
        let fixture = format!("{}/../../fixtures/{engine}-demo.json", env!("CARGO_MANIFEST_DIR"));
        let mut snapshot: SnapshotDraft = serde_json::from_slice(&std::fs::read(fixture).unwrap()).unwrap();
        stamp_snapshot_for_test(&mut snapshot);
        let before = serde_json::to_vec(&snapshot).unwrap();
        let scoped = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        let project = |roster| {
            let checked = crate::ResolvedSnapshot::resolve(&snapshot, roster).unwrap();
            serde_json::to_vec(&redact_snapshot_in(&checked).unwrap()).unwrap()
        };
        let expected = project(&installed);
        assert!(project(&scoped) == expected, "sharing depends on an unrelated owner for {engine}");
        assert!(serde_json::to_vec(&snapshot).unwrap() == before, "sharing changed the {engine} original");
    }
}

#[test]
fn scoped_snapshot_redaction_matches_saved_for_mixed_engine_plans() {
    let mut snapshot = snapshot_with_foreign_plans();
    stamp_snapshot_for_test(&mut snapshot);
    let roster = culprit_portable_roster::builtin_roster();
    let checked = crate::test_support::snapshot(&roster, &snapshot);
    let shared = redact_snapshot_in(&checked).unwrap();
    let output = serde_json::to_string(&shared).unwrap();
    assert!(!output.contains(CURRENT_PLAN_SAMPLE));
    assert!(!output.contains(RETAINED_PLAN_SAMPLE));
    assert!(!output.contains("/data/demo.db"));
    let again = redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap();
    assert_eq!(serde_json::to_string(&again).unwrap(), output);
    let current = shared.queries()[0].plan.as_ref().unwrap();
    let retained = shared.queries()[0].plan_history.as_ref().unwrap().captured_plan.as_ref().unwrap();
    for plan in [current, retained] {
        assert_eq!(plan.engine, culprit_portable_roster::engine_ids::MYSQL);
        assert_eq!(plan.statement.as_deref(), Some("SELECT \"?\""));
        assert!(plan.raw.is_none());
    }
}

#[test]
fn scoped_finding_redaction_matches_saved_for_each_engine() {
    let mut expected = std::iter::repeat_n("7e0d5b0479b04b94d3af513c1329fd9b60b5b4feffa1e04e2de244f7af69aaaf", 6);
    let report: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
    let mut finding: Finding = serde_json::from_value(report["findings"][0].clone()).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let sqlite: SnapshotDraft = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    let portable_plan = sqlite.queries()[0].plan.as_ref().unwrap();
    let mut snapshot = snapshot_with_foreign_plans();
    finding.queries =
        vec![culprit_model::finding::QueryRef { id: snapshot.queries()[0].id.clone(), plan_node: None, note: None }];
    finding.summary = "Observed `SELECT 'sample'`".into();
    for engine in roster.engines() {
        snapshot.server.engine = engine.id();
        snapshot.identity.as_mut().unwrap().engine = engine.id();
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        let plan = culprit_portable_roster::BuiltinPlan::new(culprit_model::plan::PortablePlan {
            engine: engine.id(),
            ..portable_plan.portable().clone()
        })
        .unwrap();
        query.plan = Some(plan.clone());
        query.plan_history.as_mut().unwrap().captured_plan = Some(plan);
        let checked = crate::ResolvedSnapshot::open(&snapshot, &roster, engine).unwrap();
        let scoped = redact_finding_in(&finding, &checked).unwrap();
        // The referenced query exists, but the original finding's subject belongs to another scan.
        assert_eq!(scoped.queries, finding.queries);
        assert_eq!(scoped.subject.name, "…");
        assert_eq!(scoped.summary, "Observed …");
        assert!(scoped.title.contains("takes ? min of database time over the last ? hours (?%)"));
        assert!(scoped.fix.as_ref().unwrap().summary.starts_with("It ran ? times in ? hours"));
        assert_eq!(
            culprit_model::plan::digest(serde_json::to_string(&scoped).unwrap().as_bytes()),
            expected.next().unwrap()
        );
    }
    assert!(expected.next().is_none());
}

#[test]
fn core_review_finding_masks_literals_under_each_possible_owner() {
    let fixture_roster = culprit_portable_roster::builtin_roster();
    let report: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
    let mut finding: Finding = serde_json::from_value(report["findings"][0].clone()).unwrap();
    let mut snapshot: SnapshotDraft = serde_json::from_value(report["snapshot"].clone()).unwrap();
    let postgres: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let mut plan = postgres.queries().iter().find_map(|query| query.plan.clone()).unwrap();
    let sql = "SELECT $body$foreign-finding-marker$body$, 'snapshot-finding-marker'";
    plan.edit_portable(|plan| {
        plan.statement = Some(sql.into());
        Ok(())
    })
    .unwrap();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    finding.queries = vec![culprit_model::finding::QueryRef { id: query.id.clone(), plan_node: None, note: None }];
    finding.summary = format!("Observed `{sql}`");
    finding.fix = Some(culprit_model::Fix {
        summary: "Review the statement".into(),
        sql: Some(culprit_model::SuggestedSql::user_statement(sql)),
        cost: None,
    });
    finding.facts.plan_baseline = None;
    query.plan = Some(plan);
    query.plan_history = None;

    let postgres = serde_json::to_string(
        &crate::redact::redact_finding_for_profile(
            &finding,
            crate::test_support::engine(&fixture_roster, &culprit_portable_roster::engine_ids::POSTGRES).spec(),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!postgres.contains("foreign-finding-marker"));
    let saved = serde_json::to_string(
        &crate::redact::redact_finding_for_profile(
            &finding,
            crate::test_support::engine(&fixture_roster, &culprit_portable_roster::engine_ids::MSSQL).spec(),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!saved.contains("foreign-finding-marker"));
    assert!(!saved.contains("snapshot-finding-marker"));

    let roster = culprit_portable_roster::builtin_roster();
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let redacted = redact_finding_in(&finding, &checked).unwrap();
    assert_eq!(redacted.summary, "Observed …");
    assert_eq!(redacted.fix.as_ref().unwrap().sql, None);

    let bytes = serde_json::to_string(&redacted).unwrap();
    assert!(!bytes.contains("foreign-finding-marker"));
    assert!(!bytes.contains("snapshot-finding-marker"));

    snapshot.workload.as_mut().unwrap().queries[0].plan = None;
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let planless = serde_json::to_string(&redact_finding_in(&finding, &checked).unwrap()).unwrap();
    assert!(!planless.contains("foreign-finding-marker"));

    snapshot.workload.as_mut().unwrap().queries.remove(0);
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let detached = serde_json::to_string(&redact_finding_in(&finding, &checked).unwrap()).unwrap();
    assert!(!detached.contains("foreign-finding-marker"));
    assert!(!detached.contains("snapshot-finding-marker"));
}

#[test]
fn scoped_finding_redaction_refuses_referenced_plans_excluded_by_the_roster() {
    let report: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
    let mut finding: Finding = serde_json::from_value(report["findings"][0].clone()).unwrap();
    finding.summary = "Observed `SELECT 'finding-sample'`".into();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let expected =
        serde_json::to_value(roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap_err()).unwrap();
    for (include_current, include_retained) in [(true, false), (false, true)] {
        let mut snapshot = snapshot_with_foreign_plans();
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        finding.queries = vec![culprit_model::finding::QueryRef { id: query.id.clone(), plan_node: None, note: None }];
        if !include_current {
            query.plan = None;
        }
        if !include_retained {
            query.plan_history = None;
        }
        let before = serde_json::to_vec(&finding).unwrap();
        let error = add_finding_evidence_grammars(&finding, &snapshot, &roster, &mut Vec::new()).unwrap_err();
        assert_eq!(serde_json::to_vec(&finding).unwrap(), before);
        assert_eq!(serde_json::to_value(&error).unwrap(), expected);
        let bytes = serde_json::to_string(&error).unwrap();
        for marker in ["finding-sample", CURRENT_PLAN_SAMPLE, RETAINED_PLAN_SAMPLE] {
            assert!(!bytes.contains(marker));
        }
    }
}

#[test]
fn a_missing_retained_plan_owner_stops_projection_after_the_current_plan() {
    use culprit_portable_roster::engine_ids::{MYSQL, SQLITE};
    let mut snapshot = snapshot_with_foreign_plans();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let current = queries.iter().skip(1).find_map(|query| query.plan.clone()).unwrap();
    queries[0].plan = Some(current);
    let before = serde_json::to_vec(&snapshot).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[SQLITE]).unwrap();
    let owner = roster.require(&SQLITE).unwrap();
    let visited = std::cell::RefCell::new(Vec::new());
    let error = redact_snapshot_with(&snapshot, owner, |plan| {
        visited.borrow_mut().push(plan.engine.clone());
        redact_plan_in_roster(plan, &roster)
    })
    .unwrap_err();
    assert_eq!(visited.into_inner(), [SQLITE, MYSQL]);
    assert_eq!(
        serde_json::to_value(error).unwrap(),
        serde_json::to_value(roster.require(&MYSQL).unwrap_err()).unwrap()
    );
    assert!(serde_json::to_vec(&snapshot).unwrap() == before);
}

#[test]
fn scoped_snapshot_redaction_refuses_excluded_plans() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let engine = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
    let expected =
        serde_json::to_value(roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap_err()).unwrap();
    for (include_current, include_retained) in [(true, true), (true, false), (false, true)] {
        let mut snapshot = snapshot_with_foreign_plans();
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        if !include_current {
            query.plan = None;
        }
        if !include_retained {
            query.plan_history = None;
        }
        let resolved = crate::ResolvedSnapshot::resolve(&snapshot, &roster).err().unwrap().into();
        let opened = crate::ResolvedSnapshot::open(&snapshot, &roster, engine).err().unwrap();
        let redacted =
            redact_snapshot_with(&snapshot, engine, |plan| redact_plan_in_roster(plan, &roster)).unwrap_err();
        for error in [resolved, opened, redacted] {
            assert_eq!(serde_json::to_value(&error).unwrap(), expected);
            let bytes = serde_json::to_string(&error).unwrap();
            assert!(!bytes.contains(CURRENT_PLAN_SAMPLE));
            assert!(!bytes.contains(RETAINED_PLAN_SAMPLE));
        }
    }
}

#[test]
fn a_redacted_snapshot_keeps_no_planted_value() {
    let roster = culprit_portable_roster::builtin_roster();
    let text = std::fs::read_to_string(format!("{}/../../fixtures/mssql-demo.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    let mut snapshot: SnapshotDraft = serde_json::from_str(&text).expect("snapshot");
    snapshot.tables[0].definition = Some("CREATE TABLE example(value TEXT DEFAULT N'PLANTED-default')".into());
    let w = snapshot.workload.as_mut().expect("workload");
    for q in &mut w.queries {
        q.text = format!("{} AND x = N'PLANTED-text'", q.text);
        for p in &mut q.plans {
            p.compiled = Some("@p0 = N'PLANTED-compiled'".into());
        }
        if let Some(plan) = &mut q.plan {
            plan.edit_portable(|plan| {
                plan.root.predicate = Some("[c] = N'PLANTED-predicate'".into());
                plan.props.insert("Parameters".into(), "@p0 = N'PLANTED-props'".into());
                // Insights written from the raw plan, as a collector leaves them.
                plan.insights = Some(culprit_model::plan::PlanInsights {
                    items: vec![culprit_model::plan::PlanInsight {
                        rule: culprit_model::PortablePlanRule::ScanFilter.id(),
                        area: culprit_model::plan::InsightArea::Index,
                        severity: culprit_model::Severity::Medium,
                        impact: 0.5,
                        fixed_weight: false,
                        nodes: vec![1],
                        title: "seen N'PLANTED-insight'".into(),
                        detail: culprit_model::i18n::ReportText::display_only("seen N'PLANTED-detail'"),
                        fix: culprit_model::i18n::ReportText::display_only("seen N'PLANTED-fix'"),
                        fix_sql: Some(culprit_model::AdviceSql::from_parts(vec![
                            culprit_model::AdvicePart::user_expression("SELECT N'PLANTED-fix-sql'"),
                        ])),
                        verify: culprit_model::i18n::ReportText::display_only("seen N'PLANTED-verify'"),
                        index_hint: None,
                        scan_context: Some(false),
                    }],
                    note: Some("seen N'PLANTED-insight'".into()),
                    scan_context: Some(false),
                });
                Ok(())
            })
            .unwrap();
        }
    }
    let deadlock: culprit_model::deadlock::Deadlock = serde_json::from_value(serde_json::json!({
        "id": "d1", "at": null, "source": "test", "pattern": "cycle", "objects": [], "headline": "N'PLANTED-headline'",
        "explanation": "N'PLANTED-explanation'", "fixes": [], "resources": [],
        "processes": [{"id": "p1", "session": "51", "statement": "UPDATE t SET a = N'PLANTED-deadlock'",
            "procedure": null, "login": "someone@PLANTED-login.com", "host": "PLANTED-host", "application": null,
            "database": null, "isolation": null, "wait_mode": null, "victim": true}]
    }))
    .expect("deadlock");
    snapshot.deadlocks = Some(
        serde_json::from_value(serde_json::json!({
            "scope": null, "deadlocks": [deadlock], "source": "test", "since_hours": 24.0, "counted": 1.0
        }))
        .expect("deadlocks"),
    );
    let out = serde_json::to_string(
        &crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap(),
    )
    .expect("json");
    assert!(
        !out.contains("PLANTED"),
        "{}",
        &out[out.find("PLANTED").unwrap_or(0).saturating_sub(200)..][..400.min(out.len())]
    );
}

#[test]
fn prose_keeps_its_words_and_loses_the_values_it_quotes() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    let summary = "Plan 7 isn't the fast one: it was compiled for `@p0 = N'9b9143e3-90c5-f111-bf5b-000d3aacaa10', @p1 = (42)` \
                   and filters on `[status] = N'active'`.";
    let out = redact_prose_for_grammar(summary, mssql_grammar, ProseSource::Product);
    assert_eq!(out, "Plan 7 isn't the fast one: it was compiled for …");
    assert!(!out.contains("9b9143e3") && !out.contains("active") && !out.contains("42"), "{out}");
    // A backtick span is masked whole.
    assert_eq!(redact_prose_for_grammar("`@p0 = ?`", mssql_grammar, ProseSource::Product), "`…`");
    assert_eq!(redact_prose_for_grammar("`nvarchar(4000), @p1 = ?`", mssql_grammar, ProseSource::Product), "`…`");
}

#[test]
fn a_value_holding_a_backtick_cannot_unmask_the_values_after_it() {
    let roster = culprit_portable_roster::builtin_roster();
    let mssql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    let out = redact_prose_for_grammar(
        "compiled for `@p0 = N'a`b', @p1 = N'secret', @p2 = 4242`. Then `x = 'y'`.",
        mssql_grammar,
        ProseSource::Product,
    );
    assert!(!out.contains("secret") && !out.contains("4242") && !out.contains("a`b"), "{out}");
    // A literal that never closes hides everything after it.
    let out =
        redact_prose_for_grammar("compiled for `@p0 = 1, @p1 = N'secret and more", mssql_grammar, ProseSource::Product);
    assert!(!out.contains("secret") && !out.contains("more"), "{out}");
    // A doubled quote is part of its value.
    let out = redact_prose_for_grammar("`@p0 = N'it''s secret'` done", mssql_grammar, ProseSource::Product);
    assert!(!out.contains("secret"), "{out}");
    assert_eq!(out, "…");
    // GUIDs go wherever they are; apostrophes and words stay.
    let out = redact_prose_for_grammar(
        "tenant 9b9143e3-90c5-f111-bf5b-000d3aacaa10 isn't the plan's problem",
        mssql_grammar,
        ProseSource::Product,
    );
    assert_eq!(out, "tenant ? isn't the plan's problem");
    // MySQL escapes quotes with backslashes.
    let out = redact_prose_for_grammar(
        r"`status = 'it\'s `secret`'` done",
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar(),
        ProseSource::Product,
    );
    assert!(!out.contains("secret"), "{out}");
}

#[test]
fn sql_server_literals_go_names_and_markers_stay() {
    let roster = culprit_portable_roster::builtin_roster();
    let mssql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    let r = redact_sql_for_grammar(
        "SELECT TOP (5) [id] FROM [shop].[orders] WHERE [email] = N'ann@example.com' AND total > 12.5 AND id = @P1 -- vip\n",
        mssql_grammar,
    );
    assert_eq!(r, "SELECT TOP (?) [id] FROM [shop].[orders] WHERE [email] = '?' AND total > ? AND id = @P1 -- …\n");
    assert_eq!(
        redact_expression_for_grammar(
            "[db].[shop].[customers].[email]=CONVERT_IMPLICIT(nvarchar(200),[@P1],0) AND [x]=(42)",
            mssql_grammar
        ),
        "….[shop].[customers].[email]=CONVERT_IMPLICIT(nvarchar(?),[@P1],?) AND [x]=(?)"
    );
    assert_eq!(
        redact_expression_for_grammar("WHERE [it's] = 'it''s' AND b = 0x1F", mssql_grammar),
        "WHERE [it's] = '?' AND b = ?"
    );
    // A LIKE pattern keeps its wildcard shape, never its text.
    assert_eq!(
        redact_expression_for_grammar(
            "email LIKE '%@example.com' AND name LIKE 'Al%' AND note LIKE '%x%' AND c = '%'",
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar()
        ),
        "email LIKE '%?' AND name LIKE '?%' AND note LIKE '%?%' AND c = '?'"
    );
    assert_eq!(redact_expression_for_grammar("WHERE n LIKE N'%smith'", mssql_grammar), "WHERE n LIKE '%?'");
    assert_eq!(
        redact_expression_for_grammar("CAST(a AS decimal(12,2)) /* customer 42 */", mssql_grammar),
        "CAST(a AS decimal(?,?)) /* … */"
    );
}

#[test]
fn postgres_literals_go_names_and_markers_stay() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let postgres_grammar =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar();
    assert_eq!(
        redact_sql_for_grammar(
            "SELECT \"Id\" FROM orders WHERE status = 'open'::text AND id = $1 AND n > 3",
            postgres_grammar
        ),
        "SELECT \"Id\" FROM orders WHERE status = '?'::text AND id = $1 AND n > ?"
    );
    assert_eq!(
        redact_expression_for_grammar("note = E'it\\'s' OR note = $$a 'b' c$$ OR x = $tag$q$tag$", postgres_grammar),
        "note = '?' OR note = '?' OR x = '?'"
    );
    assert_eq!(
        redact_expression_for_grammar("created_at > (now() - '7 days'::interval)", postgres_grammar),
        "created_at > (now() - '?'::interval)"
    );
    assert_eq!(
        redact_expression_for_grammar("name::character varying(20)", postgres_grammar),
        "name::character varying(?)"
    );
}

#[test]
fn mysql_literals_go_names_and_markers_stay() {
    let roster = culprit_portable_roster::builtin_roster();
    let mysql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar();
    assert_eq!(
        redact_sql_for_grammar(
            "SELECT `id` FROM orders WHERE note = \"a b\" AND s = 'x' AND id = ? AND n = 7 # tail",
            mysql_grammar
        ),
        "SELECT `id` FROM orders WHERE note = \"?\" AND s = '?' AND id = ? AND n = ? # …"
    );
    // Mode-ambiguous backslash-escaped double quote fails closed across NO_BACKSLASH_ESCAPES / ANSI_QUOTES.
    let escaped_dq = redact_sql_for_grammar(
        "SELECT `id` FROM orders WHERE note = \"a \\\" b\" AND s = 'x' AND id = ? AND n = 7 # tail",
        mysql_grammar,
    );
    assert_eq!(escaped_dq, "SELECT `id` FROM orders WHERE note = …");
    assert_eq!(
        redact_expression_for_grammar("(`shop`.`orders`.`customer_id` = 7)", mysql_grammar),
        "(….`orders`.`customer_id` = ?)"
    );
    assert_eq!(redact_sql_for_grammar("SELECT 1--2", mysql_grammar), "SELECT ?--?");
    assert_eq!(redact_sql_for_grammar("SELECT /*+ NO_INDEX(o) */ 1", mysql_grammar), "SELECT /* … */ ?");
    assert_eq!(
        culprit_model::sql::redact_sql_in_mode_for_grammar(
            "SELECT \"orders\".\"customer_id\" FROM \"orders\" WHERE status = 'secret'",
            mysql_grammar,
            true
        ),
        "SELECT \"?\".\"?\" FROM \"?\" WHERE status = '?'"
    );
    assert_eq!(
        redact_sql_for_grammar(
            r"SELECT `col\`name` FROM t WHERE body = $$secret$$",
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).grammar()
        ),
        r"SELECT `col\`name` FROM t WHERE body = '?'"
    );
}

#[test]
fn database_names_drop_from_four_part_names() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    assert_eq!(
        redact_expression_for_grammar("[shop_prod].[dbo].[orders].[id]=[@P1] AND [dbo].[orders].[x]=1 AND [a]", mssql,),
        "….[dbo].[orders].[id]=[@P1] AND [dbo].[orders].[x]=? AND [a]"
    );
    assert_eq!(
        redact_expression_for_grammar("CONVERT_IMPLICIT(nvarchar(200),[db].[s].[t].[c],0)", mssql),
        "CONVERT_IMPLICIT(nvarchar(?),….[s].[t].[c],?)"
    );
}

#[test]
fn identifiers_with_digits_survive() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in [
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
    ] {
        assert_eq!(
            redact_sql_for_grammar(
                "SELECT t1.col2 FROM ix_2024 t1",
                crate::test_support::engine(&roster, &engine).grammar()
            ),
            "SELECT t1.col2 FROM ix_2024 t1"
        );
    }
}

#[test]
fn showplan_attributes_are_redacted_and_stay_valid_xml() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_plan_policy =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    let xml = r#"<StmtSimple StatementText="SELECT a FROM t WHERE b = N&apos;x&apos; AND c = 5" StatementId="1"><ColumnReference Column="@p1" ParameterCompiledValue="N&apos;abc&apos;" /><ScalarOperator ScalarString="[t].[b]=(42)"/></StmtSimple>"#;
    let out = redact_native_in(xml, mssql_plan_policy);
    assert!(out.contains(r#"StatementText="SELECT a FROM t WHERE b = &apos;?&apos; AND c = ?""#), "{out}");
    assert!(out.contains(r#"ParameterCompiledValue="&apos;?&apos;""#));
    assert!(out.contains(r#"ScalarString="[t].[b]=(?)""#));
    assert!(out.contains(r#"StatementId="1""#));
    let named = r#"<Object Database="[shop_prod]" Schema="[dbo]" Table="[orders]" /><ScalarOperator ScalarString="[shop_prod].[dbo].[orders].[id]=(1)"/>"#;
    let out = redact_native_in(named, mssql_plan_policy);
    assert!(!out.contains("shop_prod"), "{out}");
    assert!(out.contains(r#"Database="[database]""#) && out.contains(r#"ScalarString="….[dbo].[orders].[id]=(?)""#));
}

#[test]
fn text_plans_keep_their_figures() {
    let roster = culprit_portable_roster::builtin_roster();
    let pg = "Index Scan using ix on orders o  (cost=0.42..8.44 rows=1 width=4)\n  Index Cond: (customer_id = 42)\n  Filter: (status = 'open'::text)\n  Rows Removed by Filter: 12\nPlanning Time: 0.2 ms";
    let out = redact_native_in(
        pg,
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).plan_policy(),
    );
    assert!(out.contains("(cost=0.42..8.44 rows=1 width=4)"));
    assert!(out.contains("Index Cond: (customer_id = ?)"));
    assert!(out.contains("Filter: (status = '?'::text)"));
    assert!(out.contains("Rows Removed by Filter: 12"));
    assert!(out.contains("Planning Time: 0.2 ms"));
    let my = "-> Filter: (o.customer_id = 7)  (cost=0.35 rows=1) (actual time=0.1..0.1 rows=1 loops=1)";
    assert_eq!(
        redact_native_in(
            my,
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).plan_policy()
        ),
        "-> Filter: (o.customer_id = ?)  (cost=0.35 rows=1) (actual time=0.1..0.1 rows=1 loops=1)"
    );
}

#[test]
fn json_plans_keep_measurements() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let raw = r#"{"query_block": {"cost_info": {"query_cost": "1.25"}, "table": {"table_name": "orders", "attached_condition": "(`o`.`status` = 'open')"}}}"#;
    let out = redact_native_in(
        raw,
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).plan_policy(),
    );
    assert!(out.contains("\"query_cost\": \"1.25\""));
    assert!(out.contains("(`o`.`status` = '?')"));
    assert!(out.contains("\"table_name\": \"orders\""));
}

// A query hint's number tunes the plan: the parallelism insight reads `OPTION (MAXDOP 1)` in a redacted statement
// as it does in the original.
#[test]
fn query_hints_cut_option_and_mask_top() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    assert_eq!(
        redact_sql_for_grammar("SELECT * FROM t WHERE id = 5 OPTION (MAXDOP 1, FAST 10)", mssql_grammar),
        "SELECT * FROM t WHERE id = ? …"
    );
    assert_eq!(
        redact_sql_for_grammar("SELECT TOP 5 x FROM t WHERE y > 3", mssql_grammar),
        "SELECT TOP ? x FROM t WHERE y > ?"
    );
}

// MySQL writes sizes with a unit ("106M" read per join): a measurement, not a literal to mask as "?M".
#[test]
fn a_number_with_a_unit_is_a_measurement() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let raw = r#"{"query_block": {"table": {"table_name": "orders", "cost_info": {"data_read_per_join": "106M", "read_cost": "12.50"}, "attached_condition": "(`o`.`code` = '106M')"}}}"#;
    let out = redact_native_in(
        raw,
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).plan_policy(),
    );
    assert!(out.contains("\"data_read_per_join\": \"106M\""), "{out}");
    assert!(out.contains("(`o`.`code` = '?')"), "{out}");
    for kept in ["106M", "3.5K", "1G", "8kB", "0.5 ms", "10%", "1.25"] {
        assert!(is_measurement(kept), "{kept}");
    }
    for masked in ["106 rows", "M106", "abc", "10M'", "'106M'"] {
        assert!(!is_measurement(masked), "{masked}");
    }
}

#[test]
fn a_database_without_an_endpoint_gets_its_own_token_without_becoming_comparable() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    snapshot.identity = None;
    snapshot.server.database = "private-unbound-catalog".into();
    stamp_snapshot_for_test(&mut snapshot);
    let shared = redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(culprit_model::RedactionToken::parse(&shared.server.database).is_ok());
    assert!(shared.identity.is_none());
    assert!(!shared.same_database(&shared));
}

#[test]
fn endpoint_tokens_are_repeatable_and_never_merge_different_databases() {
    use culprit_model::identity::{DatabaseIdentity, DatabaseLocation};
    for location in [
        DatabaseLocation::Server {
            host: "private-endpoint.example".into(),
            port: 5432,
            instance: Some("private-instance".into()),
        },
        DatabaseLocation::Socket { directory: "/private/socket-directory".into(), port: 5432 },
        DatabaseLocation::File { path: "/Users/private-person/database.sqlite".into() },
        DatabaseLocation::Unknown,
    ] {
        let original = DatabaseIdentity {
            engine: culprit_portable_roster::engine_ids::POSTGRES,
            database: "catalog_label".into(),
            location,
            incarnation: Some("private-incarnation".into()),
        };
        let mut different = original.clone();
        different.incarnation = Some("another-incarnation".into());
        let stamps = visit::test_stamps::stamps_for(|record| {
            visit::visit_identity(&original, record);
            visit::visit_identity(&different, record);
        });
        let lookup = stamps.lookup();
        let mut redacted = original;
        redact_identity_with(&mut redacted, &lookup);
        let once = redacted.clone();
        redact_identity_with(&mut redacted, &culprit_model::StampLookup::shared());
        assert_eq!(once, redacted);
        // Redacted, it still compares with itself; an unknown location compares with nothing either way.
        assert_eq!(once.comparison(&redacted).allows_comparison(), !matches!(once.location, DatabaseLocation::Unknown));
        let encoded = serde_json::to_string(&redacted).unwrap();
        for secret in
            ["private-endpoint", "private-instance", "private-person", "socket-directory", "private-incarnation"]
        {
            assert!(!encoded.contains(secret));
        }
        redact_identity_with(&mut different, &lookup);
        assert!(!redacted.comparison(&different).allows_comparison());
    }
    let mut invalid = DatabaseIdentity::server(culprit_portable_roster::engine_ids::POSTGRES, "label", "", 0, None);
    redact_identity(&mut invalid);
    assert!(!invalid.comparison(&invalid).allows_comparison());
}

#[test]
fn sharing_keeps_public_deadlock_limits_without_private_collector_details() {
    for (engine, fixture, public_detail) in [
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            include_str!("../../../../fixtures/postgres-demo.json"),
            culprit_model::t!("core.engines.postgres.deadlocks"),
        ),
        (
            culprit_portable_roster::engine_ids::MYSQL,
            include_str!("../../../../fixtures/mysql-demo.json"),
            culprit_model::t!("core.engines.mysql.deadlocks"),
        ),
        (
            culprit_portable_roster::engine_ids::MSSQL,
            include_str!("../../../../fixtures/mssql-demo.json"),
            culprit_model::t!("core.redact.deadlock_omitted"),
        ),
    ] {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        let mut snapshot: SnapshotDraft = serde_json::from_str(fixture).unwrap();
        snapshot.deadlocks = Some(culprit_model::deadlock::DeadlockReport {
            note: Some("Collection failed on private-collector-endpoint".into()),
            ..Default::default()
        });
        let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
        let note = shared.deadlocks.as_ref().unwrap().note.as_deref().unwrap();
        assert_eq!(note, public_detail);
        assert!(!note.contains("private-collector-endpoint"));
        assert_eq!(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared))
                .unwrap()
                .deadlocks
                .as_ref()
                .unwrap()
                .note
                .as_deref(),
            Some(note)
        );
        snapshot.deadlocks.as_mut().unwrap().note = None;
        assert!(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot))
                .unwrap()
                .deadlocks
                .unwrap()
                .note
                .is_none()
        );
    }
}

#[test]
fn sharing_rejects_relabelled_postgres_deadlock_snapshots_before_excluded_children() {
    let original: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    assert_eq!(original.identity.as_ref().unwrap().engine, culprit_portable_roster::engine_ids::POSTGRES);
    for engine in [culprit_portable_roster::engine_ids::MYSQL, culprit_portable_roster::engine_ids::MSSQL] {
        let mut contradictory = original.clone();
        contradictory.server.engine = engine.clone();
        contradictory.deadlocks = Some(culprit_model::deadlock::DeadlockReport {
            note: Some("Collection failed on private-collector-endpoint".into()),
            ..Default::default()
        });
        for roster in [
            culprit_portable_roster::builtin_roster(),
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap(),
        ] {
            assert_eq!(
                crate::ResolvedSnapshot::resolve(&contradictory, &roster).err(),
                Some(culprit_model::EngineRefusal::InvalidSource)
            );
        }
    }
}

fn share_with_private_endpoint(snapshot: &SnapshotDraft) -> SnapshotDraft {
    let roster = culprit_portable_roster::builtin_roster();
    assert!(serde_json::to_string(snapshot).unwrap().contains("private-endpoint-canary"));
    let shared = redact_snapshot_in(&crate::test_support::snapshot(&roster, snapshot)).unwrap();
    assert!(!serde_json::to_string(&shared).unwrap().contains("private-endpoint-canary"));
    assert_eq!(shared.server.database, culprit_model::REDACTED_PLACEHOLDER);
    assert_eq!(shared.identity.as_ref().unwrap().database, shared.server.database);
    let admitted =
        crate::ResolvedSnapshot::resolve(&shared, &roster).expect("a shared snapshot must still admit its identities");
    assert_eq!(
        serde_json::to_value(&shared).unwrap(),
        serde_json::to_value(redact_snapshot_in(&admitted).unwrap()).unwrap()
    );
    shared
}

#[test]
fn shared_snapshots_scrub_catalog_literals_and_all_retained_endpoint_references() {
    use culprit_model::identity::{BaselinePurpose, BaselineReference, ScanReference};
    use culprit_model::resources::{CountBaseline, SizeBaseline};
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    snapshot.server.database = "private-database-canary".into();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.object_name = Some("private_db_canary.public.report".into());
    query.resolved_write_target = Some("private_db_canary.public.orders".into());
    snapshot.bind_identity(culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        &snapshot.server.database,
        "private-endpoint-canary",
        5432,
        None,
    ));
    let reference = ScanReference::from(&snapshot);
    let measurement = snapshot.workload_measurement();
    snapshot.workload.as_mut().unwrap().history_inputs.push(BaselineReference {
        purpose: BaselinePurpose::WorkloadTrend,
        scan: reference.clone(),
        measurement: measurement.clone(),
        redaction_stamps: None,
    });
    snapshot.evictions_before = Some(CountBaseline {
        count: culprit_model::Counter::new(9_007_199_254_740_993),
        restarted: false,
        reference: reference.clone(),
        measurement: measurement.unwrap(),
    });
    snapshot.sizes_before = Some(SizeBaseline { reference: Some(reference), ..Default::default() });
    snapshot.indexes[0].filter = Some("tenant = 'literal-value-canary'".into());
    snapshot.indexes[0].definition =
        Some("CREATE INDEX ix ON public.orders (id) WHERE tenant = 'literal-value-canary'".into());
    snapshot.columns[0].default = Some("'literal-value-canary'".into());
    snapshot.tables[0].storage = Some(crate::TableStorage {
        base: culprit_model::catalog::TableStorage {
            options: vec![
                "partition_bound=FOR VALUES IN ('literal-value-canary')".into(),
                concat!(
                    "partition_bound=FOR VALUES FROM ('literal-value-canary', '2026-10-01') ",
                    "TO ('literal-value-canary', '2026-11-01')"
                )
                .into(),
            ],
            ..Default::default()
        },
        ..Default::default()
    });
    let shared = share_with_private_endpoint(&snapshot);
    let output = serde_json::to_string(&shared).unwrap();
    assert!(!output.contains("literal-value-canary"));
    assert!(!output.contains("'2026-10-01'") && !output.contains("'2026-11-01'"), "{output}");
    assert!(output.contains("partition_bound=FOR VALUES FROM ('?', '?') TO ('?', '?')"), "{output}");
    assert!(!output.contains("private-database-canary"));
    assert!(!output.contains("private_db_canary"));
    let query = &shared.workload.as_ref().unwrap().queries[0];
    assert_eq!(query.object_name.as_deref(), Some("….public.report"));
    assert_eq!(query.resolved_write_target.as_deref(), Some("….public.orders"));
    let baseline = shared.evictions_before.as_ref().unwrap();
    assert_eq!(baseline.count, snapshot.evictions_before.as_ref().unwrap().count);
    assert_eq!(baseline.reference.database, shared.identity);
    assert_eq!(shared.sizes_before.as_ref().unwrap().reference.as_ref().unwrap().database, shared.identity);
}

#[test]
fn a_shared_scan_keeps_its_earlier_sizes_without_the_database_that_names_each_table() {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    snapshot.bind_identity(culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MYSQL,
        &snapshot.server.database,
        "private-endpoint-canary",
        3306,
        None,
    ));
    for table in &mut snapshot.tables {
        table.schema = "Private_Db_Canary".into();
    }
    let name = snapshot.tables[0].name.clone();
    let earlier = culprit_model::resources::SizeBaseline {
        taken_at: snapshot.taken_at.to_string(),
        tables: [(name.as_str(), 731204.0), ("dropped", 1.0)]
            .map(|(table, bytes)| (format!("private_db_canary.{table}"), bytes))
            .into(),
        reference: None,
    };
    snapshot.sizes_before = Some(earlier);
    let shared = share_with_private_endpoint(&snapshot);
    assert!(!serde_json::to_string(&shared).unwrap().to_ascii_lowercase().contains("private_db_canary"));
    let table = format!("{}.{name}", shared.tables[0].schema);
    assert_eq!(shared.sizes_before.unwrap().bytes(&table), Some(731204.0));
}

#[test]
fn shared_sql_server_tuning_and_contention_keep_only_public_references() {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.bind_identity(culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        &snapshot.server.database,
        "private-endpoint-canary",
        1433,
        None,
    ));
    let reference = Some(culprit_model::identity::ScanReference::from(&snapshot));
    snapshot.mssql_mut().unwrap().escalations_before =
        Some(culprit_mssql::catalog::index_operations::contention::history::EscalationBaseline {
            reference: reference.clone(),
            ..Default::default()
        });
    snapshot.mssql_mut().unwrap().contention_before =
        Some(culprit_mssql::catalog::index_operations::contention::history::ContentionBaseline {
            reference,
            ..Default::default()
        });
    snapshot.mssql_mut().unwrap().tuning = Some(culprit_mssql::workload_advice::TuningAdvice {
        recommendations: vec![culprit_mssql::workload_advice::TuningRecommendation {
            script: Some("SELECT 'literal-value-canary'".into()),
            reason: Some("Value 'literal-value-canary' was observed".into()),
            ..Default::default()
        }],
        ..Default::default()
    });
    let shared = share_with_private_endpoint(&snapshot);
    assert!(!serde_json::to_string(&shared).unwrap().contains("literal-value-canary"));
    assert_eq!(shared.mssql().unwrap().tuning.as_ref().unwrap().recommendations.len(), 1);
    assert_eq!(
        shared.mssql().unwrap().escalations_before.as_ref().unwrap().reference.as_ref().unwrap().database,
        shared.identity
    );
    assert_eq!(
        shared.mssql().unwrap().contention_before.as_ref().unwrap().reference.as_ref().unwrap().database,
        shared.identity
    );
}

#[test]
fn shared_sqlite_file_health_keeps_wal_history_without_the_database_path() {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    snapshot.bind_identity(culprit_model::identity::DatabaseIdentity::file(
        culprit_portable_roster::engine_ids::SQLITE,
        &snapshot.server.database,
        "/private-endpoint-canary/demo.db".into(),
    ));
    let reference = Some(culprit_model::identity::ScanReference::from(&snapshot));
    let taken_at = snapshot.taken_at.clone();
    crate::facts::sqlite::set_file_health(
        &mut snapshot,
        Some(culprit_sqlite_knowledge::file::SqliteFileHealth {
            wal_bytes: Some(100.0),
            before: Some(culprit_model::measurement::CounterReading { at: taken_at, count: 50.0, reference }),
        }),
    )
    .unwrap();
    let shared = share_with_private_endpoint(&snapshot);
    let health = crate::facts::sqlite::file_health(&shared).unwrap();
    assert_eq!(health.wal_bytes, Some(100.0));
    let baseline = health.before.as_ref().unwrap();
    assert_eq!(baseline.count, 50.0);
    assert_eq!(baseline.reference.as_ref().unwrap().database, shared.identity);
}

#[test]
fn population_selection_remains_correlated_without_sharing_native_replica_metadata() {
    let roster = culprit_portable_roster::builtin_roster();
    use culprit_model::{
        identity::NativeIdentity,
        snapshot_options::SnapshotOptions,
        workload::{RuntimePopulation, RuntimePopulationCatalog},
    };
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let selected = NativeIdentity::new("private-group-canary");
    snapshot.options = Some(SnapshotOptions { workload_population: Some(selected.clone()), ..Default::default() });
    let workload = snapshot.workload.as_mut().unwrap();
    workload.population = Some(selected.clone());
    workload.population_catalog = Some(RuntimePopulationCatalog {
        membership: culprit_model::workload::RuntimePopulationMembership::NativeCatalog,
        source: "fixture-statistics".into(),
        partitioned: true,
        requires_selection: false,
        populations: vec![RuntimePopulation {
            identity: selected,
            label: culprit_model::i18n::Message::from("private-replica-canary"),
        }],
    });
    stamp_snapshot_for_test(&mut snapshot);
    let stamps = snapshot.redaction_stamps.clone().unwrap();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let encoded = serde_json::to_string(&shared).unwrap();
    assert!(!encoded.contains("private-group-canary") && !encoded.contains("private-replica-canary"));
    assert_eq!(shared.options.as_ref().unwrap().workload_population, shared.workload.as_ref().unwrap().population);
    let mut measurement = snapshot.workload_measurement().unwrap();
    redact_measurement_with(&mut measurement, &stamps.lookup());
    assert_eq!(measurement.population, shared.workload.as_ref().unwrap().population);
    assert_eq!(
        serde_json::to_value(&shared).unwrap(),
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap()
    );
}

#[test]
fn sharing_preserves_safe_native_unpartitioned_proof_without_inventing_it() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let catalog = snapshot.workload.as_ref().unwrap().population_catalog.clone().unwrap();
    assert!(catalog.is_valid() && !catalog.partitioned && catalog.populations.is_empty());
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert_eq!(shared.workload.as_ref().unwrap().population_catalog, Some(catalog));
    snapshot.workload.as_mut().unwrap().population_catalog = None;
    assert!(
        crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot))
            .unwrap()
            .workload
            .as_ref()
            .unwrap()
            .population_catalog
            .is_none()
    );
}

#[test]
fn top_level_population_discovery_never_shares_private_catalog_names_or_invents_unpartitioned_proof() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let safe = snapshot.workload.as_ref().unwrap().population_catalog.clone().unwrap();
    snapshot.workload = None;
    snapshot.runtime_populations = Some(safe.clone());
    assert_eq!(
        crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot))
            .unwrap()
            .runtime_populations,
        Some(safe)
    );
    let catalog = snapshot.runtime_populations.as_mut().unwrap();
    catalog.partitioned = true;
    catalog.populations.push(culprit_model::workload::RuntimePopulation {
        identity: culprit_model::identity::NativeIdentity::new("private-top-level-group"),
        label: culprit_model::i18n::Message::from("private-top-level-member"),
    });
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(shared.runtime_populations.is_none());
    let encoded = serde_json::to_string(&shared).unwrap();
    for private in ["private-top-level-group", "private-top-level-member", "private-top-level-endpoint"] {
        assert!(!encoded.contains(private));
    }
    assert_eq!(
        serde_json::to_value(&shared).unwrap(),
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap()
    );
    snapshot.runtime_populations = None;
    assert!(
        crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot))
            .unwrap()
            .runtime_populations
            .is_none()
    );
}

#[test]
fn plan_facts_and_plugin_fix_sql_share_the_same_redaction_boundary() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut report: crate::Report =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
    let plan = report.snapshot.workload.as_mut().unwrap().queries.iter_mut().find_map(|q| q.plan.as_mut()).unwrap();
    let value = "[plan-database-canary].[dbo].[orders].[tenant] = 'literal-value-canary'";
    plan.edit_portable(|plan| {
        plan.props.insert("PlanAffectingConvert".into(), value.into());
        let facts = &mut plan.root.facts;
        facts.output_columns = Some(vec![value.into()]);
        facts.columns_without_statistics = vec![value.into()];
        facts.user_functions = vec!["[plan-database-canary].[dbo].[function_name]".into()];
        Ok(())
    })
    .unwrap();
    let redacted =
        serde_json::to_string(&crate::redact::redact_plan_in(crate::test_support::plan(&roster, plan))).unwrap();
    assert!(!redacted.contains("plan-database-canary"));
    assert!(!redacted.contains("literal-value-canary"));
    let finding = &mut report.findings[0];
    finding.facts.statement = Some(culprit_model::finding::StatementEvidence {
        sql: "SELECT 'literal-value-canary'".into(),
        start: 0,
        end: 29,
        line: 1,
    });
    finding.title = "Value 'literal-value-canary'".into();
    finding.fix = Some(culprit_model::Fix {
        summary: "Use the predicate".into(),
        sql: Some(culprit_model::SuggestedSql::user_statement(
            "CREATE INDEX ix ON dbo.t (x) WHERE tenant = 'literal-value-canary'",
        )),
        cost: None,
    });
    let shared = crate::redact::redact_finding_for_profile(
        finding,
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).spec(),
    )
    .unwrap();
    assert!(shared.facts.statement.is_none());
    assert!(!serde_json::to_string(&shared).unwrap().contains("literal-value-canary"));
}

#[test]
fn native_xml_redaction_handles_xml_syntax_and_fails_closed() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_plan_policy =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    for quote in ['\'', '"'] {
        let xml = format!("<?xml version=\"1.0\"?>\n<StmtSimple\n\tStatementText \n= {quote}SELECT * FROM t WHERE token = &apos;PLANTED-secret&apos;{quote}>
<ColumnReference ParameterCompiledValue={quote}&apos;PLANTED-value&apos;{quote}/>
<Object Database={quote}[PLANTED-database]{quote} Server={quote}[PLANTED-host]{quote}/>
<!-- PLANTED-comment --></StmtSimple>");
        let out = redact_native_in(&xml, mssql_plan_policy);
        assert!(!redact_native_in(&format!("\u{feff}{xml}"), mssql_plan_policy).contains("PLANTED"));
        assert!(!out.contains("PLANTED"), "{out}");
        assert!(out.starts_with("<?xml version=\"1.0\"?>"));
        assert_eq!(
            culprit_mssql_portable::plan::showplan::test_xml_attribute(&out, "StmtSimple", "StatementText").as_deref(),
            Some("SELECT * FROM t WHERE token = '?'")
        );
    }
    for xml in [
        "<StmtSimple StatementText='PLANTED",
        "<!DOCTYPE x [<!ENTITY secret 'PLANTED'>]><x/>",
        "<?xml-stylesheet type=\"text/xsl\" href=\"PLANTED\"?><StmtSimple/>",
        "<StmtSimple><?pi PLANTED?></StmtSimple>",
        "<StmtSimple>SELECT * FROM t WHERE token = 'PLANTED'</StmtSimple>",
    ] {
        assert!(!redact_native_in(xml, mssql_plan_policy).contains("PLANTED"), "{xml}");
    }
}

#[test]
fn fuzz_redact_sql_and_prose_are_idempotent_and_never_leak_planted_literals() {
    let roster = culprit_portable_roster::builtin_roster();
    let mysql = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL);
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MSSQL,
    ] {
        let nested = redact_sql_for_grammar(
            "SELECT /* outer /* inner */ PLANTED_NESTED_CANARY */ 1 FROM orders",
            crate::test_support::engine(&roster, &engine).grammar(),
        );
        assert!(!nested.contains("PLANTED_NESTED_CANARY"), "{engine:?}: {nested}");
    }
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let grammar = fixture_owner.grammar();
        for name in ["PLANTED_NAME_CANARY\u{202e}".into(), format!("PLANTED_NAME_CANARY{}", "x".repeat(129))] {
            let quoted = grammar.quote_strict(&name).unwrap();
            for chain in ["PLANTED_DB.orders.id", "PLANTED_SERVER.PLANTED_DB.orders.id"] {
                let relation = chain.strip_suffix(".id").unwrap();
                let relation = if grammar.two_part_relation_leads_with_database {
                    relation.to_owned()
                } else {
                    relation.replace(".orders", ".public.orders")
                };
                let sql = format!("SELECT {quoted} FROM {relation} WHERE id = 'PLANTED_OPEN");
                let masked = redact_sql_for_grammar(&sql, grammar);
                assert!(!masked.contains("PLANTED_"), "{engine:?}: {masked}");
                assert_eq!(redact_sql_for_grammar(&masked, grammar), masked);
            }
        }
        let cr = redact_sql_for_grammar(
            "SELECT a FROM orders -- PLANTED_COMMENT_CANARY\rWHERE secret = 'PLANTED_AFTER_CR'",
            fixture_owner.grammar(),
        );
        assert!(!cr.contains("PLANTED_COMMENT_CANARY"), "{engine:?}: {cr}");
        assert!(!cr.contains("PLANTED_AFTER_CR"), "{engine:?}: {cr}");
        let unclosed_hint =
            redact_sql_for_grammar("SELECT /*+ IndexScan(orders) 'PLANTED_HINT_SECRET'", fixture_owner.grammar());
        assert!(!unclosed_hint.contains("PLANTED_HINT_SECRET"), "{engine:?}: {unclosed_hint}");
        let quoted_hint =
            redact_sql_for_grammar("SELECT /*+ IndexScan(orders) 'PLANTED_QUOTED_HINT' */ 1", fixture_owner.grammar());
        assert!(!quoted_hint.contains("PLANTED_QUOTED_HINT"), "{engine:?}: {quoted_hint}");
        assert_eq!(redact_sql_for_grammar("SELECT 'secret%a", fixture_owner.grammar()), "SELECT …");
        assert_eq!(redact_sql_for_grammar("SELECT 'secret%", fixture_owner.grammar()), "SELECT …");
        assert_eq!(redact_sql_for_grammar("SELECT '%secret%a", fixture_owner.grammar()), "SELECT …");
        let e_col =
            redact_sql_for_grammar("SELECT e, 'abc\\' FROM t WHERE secret = 'PLANTED_E_COL'", fixture_owner.grammar());
        assert!(!e_col.contains("PLANTED_E_COL"), "{engine:?}: {e_col}");
        let legacy_esc = redact_sql_for_grammar("SELECT 'it\\'s', 'PLANTED_LEGACY_ESC'", fixture_owner.grammar());
        assert!(!legacy_esc.contains("PLANTED_LEGACY_ESC"), "{engine:?}: {legacy_esc}");
        let no_bs_esc = redact_sql_for_grammar("SELECT 'C:\\path\\', ' PLANTED_NO_BS_ESC'", fixture_owner.grammar());
        assert!(!no_bs_esc.contains("PLANTED_NO_BS_ESC"), "{engine:?}: {no_bs_esc}");
        let prose_no_bs = redact_prose_for_grammar(
            "Plan 7 isn't slow: `SELECT 'C:\\path\\', ' PLANTED_PROSE_NO_BS'` isn't fast",
            fixture_owner.grammar(),
            ProseSource::Product,
        );
        assert!(!prose_no_bs.contains("PLANTED_PROSE_NO_BS"), "{engine:?}: {prose_no_bs}");
    }
    let mysql_dq_backtick = redact_prose_for_grammar(
        "Query `SELECT \"a`b\", \"PLANTED_MYSQL_DQ\"` done",
        mysql.grammar(),
        ProseSource::Product,
    );
    assert!(!mysql_dq_backtick.contains("PLANTED_MYSQL_DQ"), "{mysql_dq_backtick}");
    let sqlite_ident_quote = redact_sql_for_grammar(
        "SELECT [user's id], `item's id` FROM t WHERE s = 'PLANTED_SQLITE_IDENT'",
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::SQLITE).grammar(),
    );
    assert!(!sqlite_ident_quote.contains("PLANTED_SQLITE_IDENT"), "{sqlite_ident_quote}");
    let mssql_prose_bracket = redact_prose_for_grammar(
        "Query `SELECT [user's `id`], 'PLANTED_MSSQL_BRACKET'` done",
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
        ProseSource::Product,
    );
    assert!(!mssql_prose_bracket.contains("PLANTED_MSSQL_BRACKET"), "{mssql_prose_bracket}");
    let bom_json = redact_native_in(
        "\u{feff}{\"query_block\":{\"table\":{\"attached_condition\":\"(id = 987654321 AND s = 'PLANTED_BOM_JSON')\"}}}",
        mysql.plan_policy(),
    );
    assert!(!bom_json.contains("987654321") && !bom_json.contains("PLANTED_BOM_JSON"), "{bom_json}");
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        let prose = redact_prose_for_grammar(
            "Predicate used $$PLANTED_PROSE_DOLLAR$$ and $tag$PLANTED_PROSE_TAG$tag$.",
            crate::test_support::engine(&roster, &engine).grammar(),
            ProseSource::Product,
        );
        assert!(!prose.contains("PLANTED_PROSE_DOLLAR"));
        assert!(!prose.contains("PLANTED_PROSE_TAG"));
        let adjacent_dollar = redact_sql_for_grammar(
            "SELECT$$PLANTED_ADJ_DOLLAR$$, $1$$PLANTED_PARAM_DOLLAR$$",
            crate::test_support::engine(&roster, &engine).grammar(),
        );
        assert!(!adjacent_dollar.contains("PLANTED_ADJ_DOLLAR"), "{engine:?}: {adjacent_dollar}");
        assert!(!adjacent_dollar.contains("PLANTED_PARAM_DOLLAR"), "{engine:?}: {adjacent_dollar}");
    }

    const PIECES: &[&str] = &[
        "SELECT * FROM orders WHERE",
        "tenant = 'PLANTED_STR_CANARY'",
        "AND note = N'PLANTED_NSTR_CANARY'",
        "AND count = 987654321",
        "AND id = '550e8400-e29b-41d4-a716-446655440000'",
        "-- PLANTED_LINE_CANARY\n",
        "-- PLANTED_CR_CANARY\r",
        "/* PLANTED_COMMENT_CANARY */",
        "AND col = \"quoted\"\"col\"",
        "AND [db].[dbo].[orders].[col] = 'PLANTED_FOUR_PART'",
        "AND label = 'café 日本語 PLANTED_UTF8_CANARY 🚀'",
    ];
    let mut state = 0x1319_8a2e_0370_7344_u64;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for _ in 0..300 {
        let len = (next_u64() as usize % 8) + 2;
        let mut sql = String::new();
        for _ in 0..len {
            let idx = next_u64() as usize % PIECES.len();
            sql.push_str(PIECES[idx]);
            sql.push(' ');
        }
        for fixture_owner in roster.engines() {
            let engine = fixture_owner.id();
            let _ = redact_expression_for_grammar(&sql, fixture_owner.grammar());
            let once = redact_sql_for_grammar(&sql, fixture_owner.grammar());
            let twice = redact_sql_for_grammar(&once, fixture_owner.grammar());
            assert_eq!(once, twice, "redact_sql must be idempotent on {engine:?}: {sql:?}");

            let prose_once = redact_prose_for_grammar(
                &format!("Query `{sql}` with 'PLANTED_OUTSIDE_SPAN'"),
                fixture_owner.grammar(),
                ProseSource::Product,
            );
            let prose_twice = redact_prose_for_grammar(&prose_once, fixture_owner.grammar(), ProseSource::Product);
            assert_eq!(prose_once, prose_twice, "redact_prose must be idempotent on {engine:?}");
            assert!(!prose_once.contains("PLANTED_OUTSIDE_SPAN"));

            for canary in [
                "PLANTED_STR_CANARY",
                "PLANTED_NSTR_CANARY",
                "987654321",
                "550e8400-e29b-41d4-a716-446655440000",
                "PLANTED_LINE_CANARY",
                "PLANTED_CR_CANARY",
                "PLANTED_COMMENT_CANARY",
                "PLANTED_FOUR_PART",
                "PLANTED_UTF8_CANARY",
            ] {
                assert!(!once.contains(canary), "{engine:?} redact_sql leaked {canary}: {once}");
                assert!(!prose_once.contains(canary), "{engine:?} redact_prose leaked {canary}: {prose_once}");
            }
        }
    }
}

mod instance_resources;

#[test]
fn clickhouse_archives_remove_heredocs_escaped_strings_comments_and_raw_insert_payloads() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    for statement in [
        "SELECT $doc$PLANTED_DATA$doc$ FROM events",
        r"SELECT 'it\'s PLANTED_DATA' FROM events",
        "SELECT n FROM events # PLANTED_DATA",
        "INSERT INTO events FORMAT TSV\nPLANTED_DATA",
    ] {
        assert!(
            !redact_sql_for_grammar(
                statement,
                crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).grammar()
            )
            .contains("PLANTED_DATA"),
            "{statement}"
        );
    }
}

#[test]
fn scoped_partition_bounds_use_the_engines_default_quotes() {
    let source = r#"partition_bound=FOR VALUES IN ("partition-marker", '2026-10-01')"#;
    let mysql = include_str!("../../../../fixtures/mysql-demo.json");
    let postgres = include_str!("../../../../fixtures/postgres-demo.json");
    let roster = culprit_portable_roster::builtin_roster();
    let redact = |snapshot: &SnapshotDraft| {
        let checked = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        redact_snapshot_in(&checked).unwrap()
    };
    let set_bound = |snapshot: &mut SnapshotDraft| {
        snapshot.settings.retain(|setting| setting.name != "sql_mode");
        snapshot.settings.push(culprit_model::catalog::Setting {
            name: "sql_mode".into(),
            value: "ANSI_QUOTES".into(),
            default_value: None,
            scope: "session".into(),
        });
        snapshot.tables[0].storage = Some(crate::TableStorage {
            base: culprit_model::catalog::TableStorage { options: vec![source.into()], ..Default::default() },
            ..Default::default()
        });
    };

    let mut mysql: SnapshotDraft = serde_json::from_str(mysql).unwrap();
    set_bound(&mut mysql);
    stamp_snapshot_for_test(&mut mysql);
    let shared = redact(&mysql);
    assert_eq!(shared.tables[0].storage.as_ref().unwrap().options, [r#"partition_bound=FOR VALUES IN ("?", '?')"#]);
    assert!(!serde_json::to_string(&shared).unwrap().contains("partition-marker"));
    assert!(!serde_json::to_string(&shared).unwrap().contains("2026-10-01"));
    assert_eq!(serde_json::to_vec(&redact(&shared)).unwrap(), serde_json::to_vec(&shared).unwrap());

    let mut postgres: SnapshotDraft = serde_json::from_str(postgres).unwrap();
    set_bound(&mut postgres);
    stamp_snapshot_for_test(&mut postgres);
    let pg_shared = redact(&postgres);
    assert_eq!(
        pg_shared.tables[0].storage.as_ref().unwrap().options,
        [r#"partition_bound=FOR VALUES IN ("partition-marker", '?')"#]
    );
    assert!(!serde_json::to_string(&pg_shared).unwrap().contains("2026-10-01"));
    assert_eq!(serde_json::to_vec(&redact(&pg_shared)).unwrap(), serde_json::to_vec(&pg_shared).unwrap());
}

fn finding_with_current_plan() -> (SnapshotDraft, Finding) {
    let report: crate::Report =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
    let mut snapshot = report.snapshot;
    let mut finding = report.findings.into_iter().next().unwrap();
    let query = snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.plan.is_some()).unwrap();
    query.plan_id = Some("current".into());
    query.plan_history = None;
    finding.queries = vec![culprit_model::finding::QueryRef { id: query.id.clone(), plan_node: None, note: None }];
    finding.facts.plan_baseline = None;
    finding.facts.plan_change = None;
    finding.facts.recommended_plan = None;
    (snapshot, finding)
}

#[test]
fn a_malformed_fix_or_follow_up_refuses_the_whole_finding_before_publication() {
    use culprit_model::{AdviceIdentifierQuote, AdvicePart, AdviceSql, StatementSqlSource, SuggestedSql};

    let (snapshot, mut finding) = finding_with_current_plan();
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let owner = admitted.engine().spec();
    let prefix = owner.dialect().advice_fragments().intern("UPDATE STATISTICS ").unwrap();
    let advice = |name| {
        AdviceSql::from_parts(vec![
            AdvicePart::fragment(prefix),
            AdvicePart::schema_object(name, AdviceIdentifierQuote::Strict),
        ])
    };
    let fix = |sql| Some(culprit_model::Fix { summary: "Review statistics".into(), sql: Some(sql), cost: None });
    for follow_up in [false, true] {
        let suggested = |step| {
            if follow_up {
                SuggestedSql::Statement {
                    text: "SELECT 'private-value';\n".into(),
                    source: StatementSqlSource::User,
                    follow_up: Some(step),
                }
            } else {
                SuggestedSql::Advice(step)
            }
        };
        finding.fix = fix(suggested(advice("private-name\0")));
        let refusal = redact_finding_in(&finding, &admitted).unwrap_err();
        assert_eq!(refusal.code, culprit_model::error::ErrorCode::InvalidInput);
        assert!(!serde_json::to_string(&refusal).unwrap().contains("private-"));

        finding.fix = fix(suggested(advice("orders82")));
        let projected = redact_finding_in(&finding, &admitted).unwrap();
        let sql = projected.fix.as_ref().and_then(|fix| fix.sql.as_ref());
        let text = crate::test_support::granted_suggested(owner, sql).unwrap();
        assert!(text.contains("UPDATE STATISTICS [orders82]"), "{text}");
        assert_eq!(text.starts_with("SELECT '?'"), follow_up, "{text}");
        assert!(!text.contains("private-"));
    }
}

#[test]
fn finding_prose_keeps_only_the_linked_projected_object_as_a_complete_name() {
    let (mut snapshot, mut finding) = finding_with_current_plan();
    let id = finding.queries[0].id.clone();
    let query = snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == id).unwrap();
    query.object_name = Some("private42.private99.shop73.orders82".into());
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    finding.facts.messages.title = None;
    finding.facts.messages.summary = None;
    finding.title = "A statement in ….shop73.orders82 has 948 rows and ticket123456".into();
    finding.summary = "….shop73.orders82=7654 and '….shop73.orders82'".into();
    let shared = redact_finding_in(&finding, &admitted).unwrap();
    assert_eq!(shared.title, "A statement in ….shop73.orders82 has ? rows and ticket?");
    assert!(shared.summary.starts_with("….shop73.orders82=?"));
    assert_eq!(shared.summary.matches("orders82").count(), 1);
    assert!(!shared.summary.contains("7654"));
    for unproven in ["….shop73.orders821", "extra….shop73.orders82", "….shop73.orders82.other", "shop73.orders82"]
    {
        finding.title = unproven.into();
        assert!(!redact_finding_in(&finding, &admitted).unwrap().title.contains("orders82"), "{unproven}");
    }
    finding.title = "A statement in ….shop73.orders82".into();
    finding.queries.clear();
    assert!(!redact_finding_in(&finding, &admitted).unwrap().title.contains("orders82"));
}

#[test]
fn finding_prose_requires_the_exact_local_typed_plan_relation_and_unique_catalog_row() {
    use culprit_model::{
        PlanRelationName, SqlIdent,
        finding::{Subject, SubjectKind},
    };
    const OBJECT: &str = "shop73.orders82";
    let (mut snapshot, mut finding) = finding_with_current_plan();
    let roster = culprit_portable_roster::builtin_roster();
    let id = finding.queries[0].id.clone();
    finding.facts = Default::default();
    finding.subject = Subject { kind: SubjectKind::Query, name: id.clone() };
    finding.title = format!("Read {OBJECT} after 948 rows");
    snapshot.tables[0].schema = "shop73".into();
    snapshot.tables[0].name = "orders82".into();
    let local = PlanRelationName {
        catalog: Some(SqlIdent::new(&snapshot.server.database).unwrap()),
        schema: Some(SqlIdent::new("shop73").unwrap()),
        relation: SqlIdent::new("orders82").unwrap(),
    };
    let check = |snapshot: &mut SnapshotDraft, relation: Option<PlanRelationName>, display: Option<&str>, allowed| {
        let query = snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == id).unwrap();
        query.object_name = None;
        let plan = query.plan.as_mut().unwrap();
        let mut linked = finding.clone();
        linked.queries[0].plan_node = Some(plan.root.id);
        plan.edit_portable(|plan| {
            plan.root.object = display.map(str::to_owned);
            plan.root.names.relation = relation;
            Ok(())
        })
        .unwrap();
        let admitted = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        let shared = redact_finding_in(&linked, &admitted).unwrap();
        assert_eq!(shared.title.contains(OBJECT), allowed, "{}", shared.title);
        assert!(!shared.title.contains("948"));
        if allowed {
            let mut other_step = linked.queries[0].clone();
            other_step.plan_node = Some(u32::MAX);
            linked.queries.push(other_step);
            assert!(!redact_finding_in(&linked, &admitted).unwrap().title.contains(OBJECT));
        }
    };
    check(&mut snapshot, Some(local.clone()), None, true);
    check(&mut snapshot, Some(PlanRelationName { catalog: None, ..local.clone() }), Some(OBJECT), true);
    check(&mut snapshot, None, Some(OBJECT), false);
    for catalog in ["outside", "…"] {
        let foreign = PlanRelationName { catalog: Some(SqlIdent::new(catalog).unwrap()), ..local.clone() };
        check(&mut snapshot, Some(foreign), Some(OBJECT), false);
    }
    check(&mut snapshot, Some(PlanRelationName { schema: None, ..local.clone() }), Some(OBJECT), false);
    let mut duplicate = snapshot.tables[0].clone();
    duplicate.schema = "SHOP73".into();
    snapshot.tables.push(duplicate);
    check(&mut snapshot, Some(local), Some(OBJECT), false);
}

#[test]
fn report_display_and_prose_use_the_admitted_relations_qualifier_policy() {
    let roster = culprit_portable_roster::builtin_roster();
    let (_, mut finding) = finding_with_current_plan();
    finding.queries.clear();
    finding.facts = Default::default();
    for (fixture, schema, visible_schema) in [
        (include_str!("../../../../fixtures/mysql-demo.json"), "tenant43", "…"),
        (include_str!("../../../../fixtures/clickhouse-demo.json"), "tenant43", "…"),
        (include_str!("../../../../fixtures/sqlite-demo.json"), "tenant43", "…"),
        (include_str!("../../../../fixtures/sqlite-demo.json"), "main", "main"),
        (include_str!("../../../../fixtures/sqlite-demo.json"), "temp", "temp"),
        (include_str!("../../../../fixtures/mssql-demo.json"), "shop43", "shop43"),
        (include_str!("../../../../fixtures/postgres-demo.json"), "shop43", "shop43"),
        (include_str!("../../../../fixtures/yugabyte-demo.json"), "shop43", "shop43"),
    ] {
        let mut snapshot: SnapshotDraft = serde_json::from_str(fixture).unwrap();
        snapshot.tables[0].schema = schema.into();
        snapshot.tables[0].name = "orders82".into();
        let table = format!("{schema}.orders82");
        let visible = format!("{visible_schema}.orders82");
        finding.subject =
            culprit_model::finding::Subject { kind: culprit_model::finding::SubjectKind::Table, name: table.clone() };
        finding.facts.table = Some(table.clone());
        finding.title = format!("Scan {table} for 535 rows");
        finding.summary = format!("Check {table}.");
        finding.verify = vec![format!("Verify {table}.")];
        finding.fix = Some(culprit_model::Fix {
            summary: format!("Inspect {table}"),
            sql: None,
            cost: Some(format!("Read {table}")),
        });
        let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let shared = redact_finding_in(&finding, &admitted).unwrap();
        assert_eq!(shared.subject.name, visible);
        assert_eq!(shared.facts.table.as_deref(), Some(visible.as_str()));
        assert_eq!(shared.title, format!("Scan {visible} for ? rows"));
        assert_eq!(shared.summary, format!("Check {visible}."));
        assert_eq!(shared.verify, [format!("Verify {visible}.")]);
        let fix = shared.fix.as_ref().unwrap();
        assert_eq!(fix.summary, format!("Inspect {visible}"));
        assert_eq!(fix.cost, Some(format!("Read {visible}")));
        assert_eq!(finding.subject.name, table);
        let replay = redact_finding_in(&shared, &admitted).unwrap();
        assert_eq!(replay.subject, shared.subject);
        assert_eq!(replay.title, shared.title);
    }
}

#[test]
fn a_qualified_index_subject_keeps_the_table_and_index_without_the_database() {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    let index = &mut snapshot.indexes[0];
    index.schema = "tenant43".into();
    index.table = "orders82".into();
    index.name = "idx17".into();
    snapshot.tables[0].schema = index.schema.clone();
    snapshot.tables[0].name = index.table.clone();
    let (_, mut finding) = finding_with_current_plan();
    finding.queries.clear();
    finding.facts = Default::default();
    finding.subject = culprit_model::finding::Subject {
        kind: culprit_model::finding::SubjectKind::Index,
        name: "tenant43.orders82.idx17".into(),
    };
    finding.facts.table = Some("tenant43.orders82".into());
    finding.title = "Index tenant43.orders82.idx17 on tenant43.orders82".into();
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_finding_in(&finding, &admitted).unwrap();
    assert_eq!(shared.subject.name, "….orders82.idx17");
    assert_eq!(shared.title, "Index ….orders82.idx17 on ….orders82");
    let replay = redact_finding_in(&shared, &admitted).unwrap();
    assert_eq!(replay.subject, shared.subject);
    assert_eq!(replay.title, shared.title);
}

#[test]
fn finding_prose_keeps_only_the_scoped_deadlock_objects_and_no_adjacent_values() {
    let (mut snapshot, mut finding) = finding_with_current_plan();
    let report = snapshot.deadlocks.as_mut().unwrap();
    report.scope = Some(culprit_model::MeasurementScope::Database);
    report.deadlocks[0].objects = vec!["shop73.items42".into(), "shop73.orders82".into()];
    finding.facts.deadlock_group = Some(report.deadlocks[0].group());
    finding.id = culprit_model::FindingId::parse("deadlocks:key-lookup:shop73.items42+shop73.orders82").unwrap();
    finding.queries.clear();
    finding.facts.base.signal_slot = Some(culprit_model::finding::DashboardSignalSlot::Deadlocks);
    finding.facts.messages = Default::default();
    finding.title = "5 conflicts on shop73.items42 and shop73.orders82".into();
    finding.verify = vec!["Check shop73.items42 and shop73.orders82.".into()];
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_finding_in(&finding, &admitted).unwrap();
    assert_eq!(shared.title, "? conflicts on shop73.items42 and shop73.orders82");
    assert_eq!(shared.verify, finding.verify);

    assert!(shared.facts.deadlock_group.is_none());
    let saved: crate::FindingFacts = serde_json::from_slice(&serde_json::to_vec(&finding.facts).unwrap()).unwrap();
    assert_eq!(saved.deadlock_group(), finding.facts.deadlock_group());

    let mut private = finding.clone();
    private.facts.deadlock_group.as_mut().unwrap().objects.push("PRIVATE_DEADLOCK_GROUP_4079".into());
    let sanitized = redact_finding_in(&private, &admitted).unwrap();
    assert!(sanitized.facts.deadlock_group.is_none());
    assert!(!serde_json::to_string(&sanitized).unwrap().contains("PRIVATE_DEADLOCK_GROUP_4079"));
    assert!(!sanitized.title.contains("shop73"));

    finding.facts.deadlock_group = None;
    let forged = redact_finding_in(&finding, &admitted).unwrap();
    assert!(!forged.title.contains("shop73"), "the finding ID alone cannot authorize an object");

    finding.facts.deadlock_group = Some(snapshot.deadlocks.as_ref().unwrap().deadlocks[0].group());
    finding.facts.deadlock_group.as_mut().unwrap().objects.pop();
    finding.id = culprit_model::FindingId::parse("deadlocks:key-lookup:shop73.items42").unwrap();
    let unverified = redact_finding_in(&finding, &admitted).unwrap();
    assert!(!unverified.title.contains("shop73"));
    assert!(!unverified.verify[0].contains("items42"));
}

#[test]
fn f67_explicit_plan_references_resolve_independently() {
    let (snapshot, mut original) = finding_with_current_plan();
    let roster = culprit_portable_roster::builtin_roster();
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let sql = "SELECT $body$foreign-finding-marker$body$";
    original.summary = format!("Observed `{sql}` during sampling.");
    original.fix = Some(culprit_model::Fix {
        summary: "Review the statement".into(),
        sql: Some(culprit_model::SuggestedSql::user_statement(sql)),
        cost: None,
    });

    let mut missing_previous = original.clone();
    missing_previous.facts.plan_change =
        Some(culprit_model::finding::FindingPlanChange { from: "previous".into(), to: "current".into() });
    let mut missing_recommendation = original.clone();
    missing_recommendation.facts.recommended_plan =
        Some(culprit_model::finding::FindingPlanRecommendation { plan: "recommended".into(), cpu_saved_share: None });
    let mut missing_node = original.clone();
    missing_node.queries[0].plan_node = Some(u32::MAX);

    let observed = [missing_previous, missing_recommendation, missing_node].map(|finding| {
        let redacted = redact_finding_in(&finding, &checked).unwrap();
        (redacted.summary.clone(), serde_json::to_string(&redacted.fix).unwrap())
    });
    for (summary, fix) in observed {
        assert_eq!(summary, "Observed …");
        assert!(!summary.contains("foreign-finding-marker"));
        assert!(!fix.contains("foreign-finding-marker"), "{fix}");
    }

    original.facts.recommended_plan =
        Some(culprit_model::finding::FindingPlanRecommendation { plan: "current".into(), cpu_saved_share: None });
    let redacted = redact_finding_in(&original, &checked).unwrap();
    assert_eq!(redacted.summary, "Observed …");
    assert!(!redacted.summary.contains("foreign-finding-marker"));
    assert_eq!(
        crate::test_support::granted_fix(&snapshot, redacted.fix.as_ref().unwrap()).as_deref(),
        Some("SELECT …")
    );
}

#[test]
fn f67_conflicting_masks_withhold_executable_sql() {
    let (snapshot, mut finding) = finding_with_current_plan();
    let sql = r#"SELECT "column", 'value' FROM orders"#;
    finding.queries[0].id = "missing-query".into();
    finding.summary = format!("Observed `{sql}` before deployment.");
    finding.fix = Some(culprit_model::Fix {
        summary: "Compare `SELECT $body$sample$body$` before deployment.".into(),
        sql: Some(culprit_model::SuggestedSql::user_statement(sql)),
        cost: None,
    });
    let roster = culprit_portable_roster::builtin_roster();
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let redacted = redact_finding_in(&finding, &checked).unwrap();
    assert_eq!(redacted.summary, "Observed …");
    let fix = redacted.fix.as_ref().unwrap();
    assert_eq!(fix.summary, "Compare …");
    assert_eq!(fix.sql, None);
}

#[test]
fn f70_finding_labels_mask_literals_from_both_owners() {
    let (mut snapshot, mut finding) = finding_with_current_plan();
    let postgres: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let query =
        snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|query| query.id == finding.queries[0].id).unwrap();
    query.plan = postgres.queries().iter().find_map(|query| query.plan.clone());
    assert_eq!(query.plan.as_ref().unwrap().engine, culprit_portable_roster::engine_ids::POSTGRES);
    finding.metrics = vec![
        culprit_model::Metric::new(
            "Metric `SELECT 'metric-label-marker'` after capture",
            1.0,
            culprit_model::Unit::Count,
        ),
        culprit_model::Metric::new(
            "Metric `SELECT $tag$foreign-label-marker$tag$` after capture",
            2.0,
            culprit_model::Unit::Count,
        ),
    ];
    finding.impact.label = "Impact `SELECT 'impact-label-marker'` after capture".into();
    let roster = culprit_portable_roster::builtin_roster();
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let redacted = redact_finding_in(&finding, &checked).unwrap();
    let output = serde_json::to_string(&redacted).unwrap();
    for marker in ["metric-label-marker", "foreign-label-marker", "impact-label-marker"] {
        assert!(!output.contains(marker), "{marker}");
    }
    assert!(redacted.metrics.iter().all(|metric| metric.label == "…"));
    assert_eq!(redacted.impact.label, "…");
}

#[test]
fn f67_missing_plan_provenance_enables_every_admitted_grammar() {
    let (mut snapshot, mut finding) = finding_with_current_plan();
    let roster = culprit_portable_roster::builtin_roster();
    let sql = "SELECT $body$foreign-finding-marker$body$";
    finding.summary = format!("Observed `{sql}` during sampling.");
    finding.fix = Some(culprit_model::Fix {
        summary: "Review the statement".into(),
        sql: Some(culprit_model::SuggestedSql::user_statement(sql)),
        cost: None,
    });
    let workload = snapshot.workload.as_mut().unwrap();
    let current = workload.queries.iter().find(|query| query.id == finding.queries[0].id).unwrap();
    let reused_node = current.plan.as_ref().unwrap().root.id;
    let mut other = current.clone();
    other.id = "another-query".into();
    other.plan_id = Some("other-plan".into());
    workload.queries.push(other);

    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let mut unreferenced = finding.clone();
    unreferenced.queries.clear();
    let mut missing_faster = finding.clone();
    missing_faster.facts.runtime_variation = Some(culprit_model::finding::FindingRuntimeVariation::PlanAverages {
        faster_plan: "unavailable".into(),
        slower_plan: "current".into(),
    });
    let mut missing_slower = finding.clone();
    missing_slower.facts.runtime_variation = Some(culprit_model::finding::FindingRuntimeVariation::PlanAverages {
        faster_plan: "current".into(),
        slower_plan: "unavailable".into(),
    });
    let mut linked_collision = finding.clone();
    linked_collision.queries.push(culprit_model::finding::QueryRef {
        id: "another-query".into(),
        plan_node: None,
        note: None,
    });
    linked_collision.facts.plan_change =
        Some(culprit_model::finding::FindingPlanChange { from: "other-plan".into(), to: "current".into() });
    let mut baseline_collision = finding.clone();
    baseline_collision.facts.recommended_plan =
        Some(culprit_model::finding::FindingPlanRecommendation { plan: "other-plan".into(), cpu_saved_share: None });
    baseline_collision.facts.plan_baseline = Some(PlanBaseline {
        query: "another-query".into(),
        mean_ms: 20.0,
        observed_until: "2020-01-01T00:00:00Z".into(),
    });
    let mut node_without_plan_identity = finding.clone();
    node_without_plan_identity.queries[0].plan_node = Some(reused_node);
    for (name, case) in [
        ("unreferenced", unreferenced),
        ("faster plan", missing_faster),
        ("slower plan", missing_slower),
        ("linked query", linked_collision),
        ("baseline query", baseline_collision),
        ("reused node", node_without_plan_identity),
    ] {
        let shared = redact_finding_in(&case, &checked).unwrap();
        assert_eq!(shared.summary, "Observed …", "{name}");
        assert!(!serde_json::to_string(&shared).unwrap().contains("foreign-finding-marker"), "{name}");
    }
}

#[test]
fn f67_queries_and_timings_without_bound_plan_text_require_every_admitted_grammar() {
    let (mut snapshot, mut bare_query) = finding_with_current_plan();
    bare_query.summary = "Observed `SELECT $body$foreign-finding-marker$body$` during sampling.".into();
    bare_query.facts.runtime_variation = None;
    let query_id = bare_query.queries[0].id.clone();
    let mut baseline_only = bare_query.clone();
    baseline_only.queries.clear();
    baseline_only.facts.plan_baseline =
        Some(PlanBaseline { query: query_id.clone(), mean_ms: 20.0, observed_until: "2020-01-01T00:00:00Z".into() });

    let query = snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|query| query.id == query_id).unwrap();
    query.plan_history = Some(crate::PlanHistory {
        source: culprit_model::LocalizedText::raw("Fixture"),
        kind: culprit_model::workload::PlanHistoryKind::Cache,
        note: culprit_model::LocalizedText::raw("Fixture"),
        captured_plan_id: Some("retained".into()),
        captured_plan: query.plan.clone(),
    });
    let mut matched_timings = bare_query.clone();
    matched_timings.facts.runtime_variation = Some(culprit_model::finding::FindingRuntimeVariation::PlanAverages {
        faster_plan: "current".into(),
        slower_plan: "retained".into(),
    });
    matched_timings.facts.recommended_plan =
        Some(culprit_model::finding::FindingPlanRecommendation { plan: "current".into(), cpu_saved_share: None });

    let roster = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
    ])
    .unwrap();
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    for (name, finding) in [
        ("query without a plan ID", bare_query),
        ("baseline only", baseline_only),
        ("matched timings", matched_timings),
    ] {
        let shared = redact_finding_in(&finding, &checked).unwrap();
        assert_eq!(shared.summary, "Observed …", "{name}");
        assert!(!serde_json::to_string(&shared).unwrap().contains("foreign-finding-marker"), "{name}");
    }
}

#[test]
fn f67_a_primary_plan_does_not_bind_a_disjoint_baseline_or_ambiguous_query() {
    let (mut snapshot, mut finding) = finding_with_current_plan();
    let roster = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
    ])
    .unwrap();
    let sql = "SELECT $body$foreign-finding-marker$body$";
    finding.summary = format!("Observed `{sql}` during sampling.");
    finding.fix = Some(culprit_model::Fix {
        summary: "Review the statement".into(),
        sql: Some(culprit_model::SuggestedSql::user_statement(sql)),
        cost: None,
    });
    finding.facts.recommended_plan =
        Some(culprit_model::finding::FindingPlanRecommendation { plan: "current".into(), cpu_saved_share: None });
    finding.facts.runtime_variation = None;
    finding.facts.statement_grant = None;
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let bound = redact_finding_in(&finding, &checked).unwrap();
    assert_eq!(bound.summary, "Observed …");
    assert!(!bound.summary.contains("foreign-finding-marker"));
    assert_eq!(crate::test_support::granted_fix(&snapshot, bound.fix.as_ref().unwrap()).as_deref(), Some("SELECT …"));

    let index = snapshot.queries().iter().position(|query| query.id == finding.queries[0].id).unwrap();
    let mut baseline = snapshot.queries()[index].clone();
    baseline.id = "unbound-baseline".into();
    let workload = snapshot.workload.as_mut().unwrap();
    let other = workload.queries.len();
    workload.queries.push(baseline);
    finding.facts.plan_baseline = Some(PlanBaseline {
        query: "unbound-baseline".into(),
        mean_ms: 20.0,
        observed_until: "2020-01-01T00:00:00Z".into(),
    });

    let masked = |finding: &Finding, snapshot: &SnapshotDraft| {
        let checked = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
        let shared = redact_finding_in(finding, &checked).unwrap();
        assert_eq!(shared.summary, "Observed …");
        assert!(!shared.summary.contains("foreign-finding-marker"));
        assert_eq!(shared.fix.as_ref().unwrap().sql, None);
        assert!(!serde_json::to_string(&shared).unwrap().contains("foreign-finding-marker"));
        shared
    };
    masked(&finding, &snapshot);

    finding.facts.plan_baseline = None;
    // A single blank ID cannot narrow the grammar set or authorize a plan.
    let id = finding.queries[0].id.clone();
    finding.queries[0].id = "  ".into();
    snapshot.workload.as_mut().unwrap().queries[index].id = "  ".into();
    masked(&finding, &snapshot);
    finding.queries[0].id = id.clone();
    snapshot.workload.as_mut().unwrap().queries[index].id = id;
    let duplicate = snapshot.queries()[index].clone();
    snapshot.workload.as_mut().unwrap().queries[other] = duplicate;
    // Both rows use SQL Server plans. Only ambiguity can bring PostgreSQL into this mask.
    masked(&finding, &snapshot);

    let postgres: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let workload = snapshot.workload.as_mut().unwrap();
    let mut duplicate = workload.queries[index].clone();
    duplicate.plan = Some(postgres.queries().iter().find_map(|query| query.plan.clone()).unwrap());
    workload.queries[other] = duplicate;
    let first = masked(&finding, &snapshot);
    snapshot.workload.as_mut().unwrap().queries.swap(index, other);
    let reversed = masked(&finding, &snapshot);
    assert_eq!(serde_json::to_value(first).unwrap(), serde_json::to_value(reversed).unwrap());
}

#[test]
fn f67_retained_body_is_only_evidence_for_an_exact_plan_id() {
    let (mut snapshot, mut finding) = finding_with_current_plan();
    let sql = "SELECT $body$foreign-finding-marker$body$";
    finding.summary = format!("Observed `{sql}` during sampling.");
    let query =
        snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|query| query.id == finding.queries[0].id).unwrap();
    let current = query.plan.take().unwrap();
    query.plan_history = Some(crate::PlanHistory {
        source: culprit_model::LocalizedText::raw("Fixture"),
        kind: culprit_model::workload::PlanHistoryKind::Cache,
        note: culprit_model::LocalizedText::raw("Fixture"),
        captured_plan_id: Some("retained".into()),
        captured_plan: Some(current.clone()),
    });
    let roster = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
    ])
    .unwrap();
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_finding_in(&finding, &checked).unwrap();
    assert_eq!(shared.summary, "Observed …");

    let postgres: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let retained = postgres.queries().iter().find_map(|query| query.plan.clone()).unwrap();
    let query =
        snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|query| query.id == finding.queries[0].id).unwrap();
    query.plan = Some(current);
    query.plan_history.as_mut().unwrap().captured_plan = Some(retained);
    finding.facts.recommended_plan =
        Some(culprit_model::finding::FindingPlanRecommendation { plan: "retained".into(), cpu_saved_share: None });
    let mysql_literal = "SELECT a # third-grammar-sample";
    finding.fix = Some(culprit_model::Fix {
        summary: "Review the statement".into(),
        sql: Some(culprit_model::SuggestedSql::user_statement(mysql_literal)),
        cost: None,
    });
    assert_eq!(
        redact_sql_for_grammar(
            mysql_literal,
            roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap().grammar()
        ),
        "SELECT a # …"
    );
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_finding_in(&finding, &checked).unwrap();
    assert_eq!(shared.summary, "Observed …");
    assert_eq!(
        crate::test_support::granted_fix(&snapshot, shared.fix.as_ref().unwrap()).as_deref(),
        Some(mysql_literal)
    );
    let restricted = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    assert!(matches!(
        crate::ResolvedSnapshot::resolve(&snapshot, &restricted),
        Err(culprit_model::EngineRefusal::UnknownEngine { tag }) if tag.as_ref() == "postgres"
    ));
}

#[test]
fn f83_exact_plan_reference_does_not_narrow_the_display_mask() {
    let (snapshot, mut finding) = finding_with_current_plan();
    finding.facts.recommended_plan =
        Some(culprit_model::finding::FindingPlanRecommendation { plan: "current".into(), cpu_saved_share: None });
    finding.facts.runtime_variation = None;
    finding.impact.label = r#"Rows matching SELECT "display-sample""#.into();
    finding.metrics =
        vec![culprit_model::Metric::new(r#"Metric at SELECT "display-sample""#, 1.0, culprit_model::Unit::Count)];
    let absent_name = r#"table "display-sample""#;
    finding.subject =
        culprit_model::finding::Subject { kind: culprit_model::finding::SubjectKind::Table, name: absent_name.into() };
    finding.facts.table = Some(absent_name.into());
    finding.facts.catalog_refs =
        vec![culprit_model::finding::CatalogObjectRef::Table { schema: "dbo".into(), table: absent_name.into() }];
    assert!(snapshot.table("dbo", absent_name).is_none());
    let roster = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::MYSQL,
    ])
    .unwrap();
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();

    let shared = redact_finding_in(&finding, &checked).unwrap();
    assert_eq!(shared.impact.label, "…");
    assert_eq!(shared.metrics[0].label, "…");
    assert_eq!(shared.subject.name, "…");
    assert_eq!(shared.facts.table.as_deref(), Some("…"));
    assert_eq!(shared.facts.catalog_refs, finding.facts.catalog_refs);
    assert_eq!(shared.id, finding.id);
}

#[test]
fn f83_unreproduced_finding_display_uses_admitted_catalog_corroboration() {
    let (mut snapshot, mut original) = finding_with_current_plan();
    let name = "orders 'quoted-display'";
    let table = &mut snapshot.tables[0];
    table.name = name.into();
    let catalog_ref =
        culprit_model::finding::CatalogObjectRef::Table { schema: table.schema.clone(), table: table.name.clone() };
    original.subject =
        culprit_model::finding::Subject { kind: culprit_model::finding::SubjectKind::Table, name: name.into() };
    original.facts.catalog_refs = vec![catalog_ref];
    original.facts.table = Some(name.into());
    original.facts.histogram_columns = vec!["column 'arbitrary-display'".into()];
    original.facts.index_keys = vec!["column 'arbitrary-display'".into()];
    let catalog = &snapshot.tables[0];
    for roster in [
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap(),
        culprit_portable_roster::builtin_roster(),
    ] {
        let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let corroborated = redact_finding_in(&original, &checked).unwrap();
        assert_eq!(corroborated.subject.name, name);
        assert_eq!(corroborated.facts.table.as_deref(), Some(name));
        assert_eq!(corroborated.facts.histogram_columns, ["…"]);
        assert_eq!(corroborated.facts.index_keys, ["…"]);
        assert_eq!(corroborated.id, original.id);
        assert_eq!(corroborated.facts.catalog_refs, original.facts.catalog_refs);
        assert_eq!(snapshot.table(&catalog.schema, &original.subject.name).unwrap().name, name);

        let mut plugin = original.clone();
        plugin.queries.clear();
        plugin.subject.name = r#"Columns at "display-marker-a" and 'display-marker-b'"#.into();
        plugin.facts.table = Some(plugin.subject.name.clone());
        let detached = redact_finding_in(&plugin, &checked).unwrap();
        assert_eq!(detached.subject.name, "…");
        assert_eq!(detached.facts.table.as_deref(), Some("…"));
        assert_eq!(detached.facts.catalog_refs, original.facts.catalog_refs);
        assert!(!serde_json::to_string(&detached).unwrap().contains("display-marker"));
    }

    let no_snapshot = redact_finding_for_profile(
        &original,
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().spec(),
    )
    .unwrap();
    assert_eq!(no_snapshot.subject.name, "…");
    assert_eq!(no_snapshot.facts.catalog_refs, original.facts.catalog_refs);
}

#[test]
fn f83_recorded_display_names_survive_an_unrelated_catalog_link() {
    let (mut snapshot, mut finding) = finding_with_current_plan();
    finding.id = culprit_model::FindingId::parse("fixture:display").unwrap();
    finding.facts.recommended_plan =
        Some(culprit_model::finding::FindingPlanRecommendation { plan: "current".into(), cpu_saved_share: None });
    finding.facts.runtime_variation = None;
    let table_name = r#"orders "quoted-identifier""#;
    snapshot.tables.iter_mut().find(|table| table.schema == "shop" && table.name == "orders").unwrap().name =
        table_name.into();
    let index_name = r#"lookup "recorded-index""#;
    snapshot.indexes.iter_mut().find(|index| index.schema == "shop" && index.table == "customers").unwrap().name =
        index_name.into();
    let column_name = r#"value "recorded-column""#;
    snapshot.columns.iter_mut().find(|column| column.schema == "shop" && column.table == "customers").unwrap().name =
        column_name.into();
    assert!(snapshot.table("shop", "products").is_some());
    let unrelated = culprit_model::finding::CatalogObjectRef::Table { schema: "shop".into(), table: "products".into() };
    finding.facts.catalog_refs = vec![unrelated.clone()];
    finding.facts.table = Some(table_name.into());
    finding.facts.histogram_columns = vec![column_name.into()];
    finding.facts.index_keys = vec![column_name.into()];
    let roster = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::MYSQL,
    ])
    .unwrap();
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    for (kind, name) in [
        (culprit_model::finding::SubjectKind::Table, table_name),
        (culprit_model::finding::SubjectKind::Index, index_name),
    ] {
        finding.subject = culprit_model::finding::Subject { kind, name: name.into() };
        let shared = redact_finding_in(&finding, &checked).unwrap();
        assert_eq!(shared.subject.name, name);
        assert_eq!(shared.facts.table.as_deref(), Some(table_name));
        assert_eq!(shared.facts.histogram_columns, [column_name]);
        assert_eq!(shared.facts.index_keys, [column_name]);
        assert_eq!(shared.id, "fixture:display");
        assert_eq!(shared.facts.catalog_refs.as_slice(), std::slice::from_ref(&unrelated));
    }

    snapshot.tables.retain(|table| table.name != table_name);
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    finding.subject =
        culprit_model::finding::Subject { kind: culprit_model::finding::SubjectKind::Table, name: table_name.into() };
    let shared = redact_finding_in(&finding, &checked).unwrap();
    assert_eq!(shared.subject.name, "…");
    assert_eq!(shared.facts.table.as_deref(), Some("…"));
    assert_eq!(shared.id, "fixture:display");
    assert_eq!(shared.facts.catalog_refs, [unrelated]);
}

#[test]
fn f83_column_and_index_names_must_match_their_catalog_binding() {
    use crate::ResolvedSnapshot;
    use culprit_model::finding::{CatalogObjectRef, Subject, SubjectKind};

    let report: crate::Report =
        serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.report.json")).unwrap();
    let name = r#"item "display-canary""#;
    for (recorded_on, expected) in [(None, "…"), (Some("customers"), "…"), (Some("orders"), name)] {
        let mut snapshot = report.snapshot.clone();
        let mut finding = report.findings[0].clone();
        finding.queries.clear();
        finding.subject = Subject { kind: SubjectKind::Index, name: name.into() };
        finding.facts.base = culprit_model::FindingFacts {
            table: Some("shop.orders".into()),
            histogram_columns: vec![name.into()],
            index_keys: vec![name.into()],
            ..Default::default()
        };
        let column = snapshot.columns.iter().find(|row| row.table == "orders" && row.name == "status").unwrap();
        let index =
            snapshot.indexes.iter().find(|row| row.table == "orders" && row.name == "ix_orders_status").unwrap();
        let bound_column = if recorded_on == Some("orders") { name } else { column.name.as_str() };
        let bound_index = if recorded_on == Some("orders") { name } else { index.name.as_str() };
        let column_ref =
            CatalogObjectRef::Column { schema: "shop".into(), table: "orders".into(), column: bound_column.into() };
        let index_ref =
            CatalogObjectRef::Index { schema: "shop".into(), table: "orders".into(), index: bound_index.into() };
        if let Some(table) = recorded_on {
            let mut column = column.clone();
            column.table = table.into();
            column.name = name.into();
            let mut index = index.clone();
            index.table = table.into();
            index.name = name.into();
            snapshot.columns.push(column);
            snapshot.indexes.push(index);
        }

        let relation = CatalogObjectRef::Table { schema: "shop".into(), table: "orders".into() };
        for refs in [vec![column_ref, index_ref], vec![relation]] {
            finding.facts.catalog_refs = refs;
            for roster in [
                culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap(),
                culprit_portable_roster::builtin_roster(),
            ] {
                let checked = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
                let shared = redact_finding_in(&finding, &checked).unwrap();
                assert_eq!(shared.subject.name, expected, "{recorded_on:?}");
                assert_eq!(shared.facts.histogram_columns, [expected], "{recorded_on:?}");
                assert_eq!(shared.facts.index_keys, [expected], "{recorded_on:?}");
                assert_eq!(shared.facts.catalog_refs, finding.facts.catalog_refs);
                assert_eq!(shared.id, finding.id);
                if expected == "…" {
                    assert!(!serde_json::to_string(&shared).unwrap().contains("display-canary"));
                }
            }
        }
    }
}

#[test]
fn f70_plain_double_quoted_labels_are_withheld_without_requiring_code_spans() {
    let (mut snapshot, mut finding) = finding_with_current_plan();
    let mysql: SnapshotDraft = serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    let plan = mysql.queries().iter().find_map(|query| query.plan.clone()).unwrap();
    let query =
        snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|query| query.id == finding.queries[0].id).unwrap();
    query.plan = Some(plan);
    let roster = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::MYSQL,
    ])
    .unwrap();
    let checked = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    finding.metrics = vec![
        culprit_model::Metric::new(r#"Rows matching SELECT "metric-label-canary""#, 1.0, culprit_model::Unit::Rows),
        culprit_model::Metric::new("Size", 7.0, culprit_model::Unit::Bytes),
    ];
    finding.impact.label = r#"Rows matching SELECT "impact-label-canary""#.into();
    let shared = redact_finding_in(&finding, &checked).unwrap();
    assert_eq!(shared.metrics[0].label, "…");
    assert_eq!(shared.impact.label, "…");
    assert_eq!(shared.metrics[1], finding.metrics[1]);
    assert!(!serde_json::to_string(&shared).unwrap().contains("label-canary"));
}

#[test]
fn recommendation_reason_unquoted_canary_is_omitted_from_shared_snapshot() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.mssql_mut().unwrap().tuning = Some(culprit_mssql::workload_advice::TuningAdvice {
        recommendations: vec![culprit_mssql::workload_advice::TuningRecommendation {
            name: "rec-unquoted".into(),
            kind: "DropIndex".into(),
            reason: Some("Secret tenant_vault_99 index bloat observed".into()),
            ..Default::default()
        }],
        ..Default::default()
    });
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(
        !wire.contains("tenant_vault_99"),
        "unquoted recommendation reason canary leaked into shared snapshot: {wire}"
    );
    assert!(!wire.contains("Secret"), "unquoted recommendation reason prose leaked into shared snapshot: {wire}");
    assert_eq!(
        shared.mssql().unwrap().tuning.as_ref().unwrap().recommendations[0].reason.as_deref(),
        Some("Recommendation details omitted from shared data.")
    );
    let again = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap();
    assert_eq!(serde_json::to_value(&shared).unwrap(), serde_json::to_value(&again).unwrap());
}

#[test]
fn redacted_replica_lag_finding_keeps_last_error_sentence_and_withholds_error_text() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    let mut stopped =
        culprit_model::resources::Replica::new("from 10.0.0.7", culprit_model::resources::ReplicaRole::ThisServer);
    stopped.state = Some("stopped (SQL thread error)".into());
    stopped.condition = culprit_model::resources::ReplicaCondition::Stopped;
    stopped.error = Some("1062 duplicate entry".into());
    snapshot.pressure.get_or_insert_default().replicas = vec![stopped];

    let report = crate::analysis::analyze_admitted(snapshot.clone(), &[], &roster, owner).unwrap();
    let finding = report
        .findings
        .iter()
        .find(|f| f.check.as_str() == "replica-lag")
        .expect("replica-lag finding must fire for stopped replica");
    assert!(
        finding.summary.contains("The last error was 1062 duplicate entry."),
        "granted level must keep the engine error text: {}",
        finding.summary
    );

    let admitted = crate::ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap();
    let redacted = redact_finding_in(finding, &admitted).unwrap();
    let redacted_wire = serde_json::to_string(&redacted).unwrap();
    assert!(
        redacted.summary.contains("The last error was [redacted]."),
        "redacted level must keep the last_error catalog sentence with withheld placeholder: {}",
        redacted.summary
    );
    assert!(
        !redacted_wire.contains("1062 duplicate entry") && !redacted_wire.contains("duplicate entry"),
        "redacted replica-lag finding must withhold raw error text: {redacted_wire}"
    );
}

#[test]
fn tuning_failure_reason_keeps_known_code_and_withholds_other_text_on_redaction() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let mut drop_ix = snapshot.indexes.iter().find(|i| !i.is_primary_key && !i.is_unique).cloned().unwrap();
    drop_ix.name = "ix_orders_canary_drop".into();
    drop_ix.columns = vec!["canary_col".into()];
    drop_ix.reads = Some(50.0);
    let drop_schema = drop_ix.schema.clone();
    let drop_table = drop_ix.table.clone();
    snapshot.indexes.push(drop_ix);
    snapshot.mssql_mut().unwrap().tuning = Some(culprit_mssql::workload_advice::TuningAdvice {
        plan_scope: culprit_mssql_portable::reports::tuning::QueryStoreScope::Local,
        forced_plans: vec![
            culprit_mssql::workload_advice::ForcedPlan {
                query_id: "7001".into(),
                plan_id: "47001".into(),
                failures: 12.0,
                last_failure_reason: Some("NO_INDEX".into()),
                ..Default::default()
            },
            culprit_mssql::workload_advice::ForcedPlan {
                query_id: "7002".into(),
                plan_id: "47002".into(),
                failures: 15.0,
                last_failure_reason: Some("Secret forcing failure on tenant_vault_88".into()),
                ..Default::default()
            },
        ],
        hints: vec![
            culprit_mssql::workload_advice::QueryHint {
                hint_id: "8001".into(),
                query_id: "7001".into(),
                scope: culprit_mssql_portable::reports::tuning::QueryStoreScope::Local,
                hint: "OPTION (MAXDOP 1)".into(),
                failures: 4.0,
                last_failure_reason: Some("QUERY_HINT_ERROR".into()),
            },
            culprit_mssql::workload_advice::QueryHint {
                hint_id: "8002".into(),
                query_id: "7002".into(),
                scope: culprit_mssql_portable::reports::tuning::QueryStoreScope::Local,
                hint: "OPTION (RECOMPILE)".into(),
                failures: 5.0,
                last_failure_reason: Some("Secret hint failure on tenant_vault_77".into()),
            },
        ],
        recommendations: vec![culprit_mssql::workload_advice::TuningRecommendation {
            name: "rec-drop-canary".into(),
            kind: "DropIndex".into(),
            state: Some("Active".into()),
            score: Some(25.0),
            reason: Some("Secret recommendation reason for tenant_vault_66".into()),
            index: Some(culprit_mssql::workload_advice::RecommendedIndex {
                schema: drop_schema,
                table: drop_table,
                name: Some("ix_orders_canary_drop".into()),
                columns: Vec::new(),
                include: Vec::new(),
            }),
            ..Default::default()
        }],
        ..Default::default()
    });

    let report = crate::analysis::analyze_admitted(snapshot.clone(), &[], &roster, owner).unwrap();
    let find = |needle: &str| {
        report
            .findings
            .iter()
            .find(|f| f.id.as_str().contains(needle))
            .unwrap_or_else(|| panic!("missing finding containing {needle}"))
    };
    let forced_known = find("forced-failing:7001");
    let forced_other = find("forced-failing:7002");
    let hint_known = find("hint-failing:7001");
    let hint_other = find("hint-failing:7002");
    let drop_rec = find("ix_orders_canary_drop");

    // Granted level retains both known codes and unknown text without dropping owner data.
    assert!(forced_known.title.contains("NO_INDEX") && forced_known.summary.contains("NO_INDEX"));
    assert!(forced_other.title.contains("tenant_vault_88") && forced_other.summary.contains("tenant_vault_88"));
    assert!(hint_known.title.contains("QUERY_HINT_ERROR"));
    assert!(hint_other.title.contains("tenant_vault_77"));
    assert!(drop_rec.summary.contains("tenant_vault_66"));

    // Redacted findings keep known state codes and withhold arbitrary error prose.
    let admitted = crate::ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap();
    let red_forced_known = redact_finding_in(forced_known, &admitted).unwrap();
    let red_forced_other = redact_finding_in(forced_other, &admitted).unwrap();
    let red_hint_known = redact_finding_in(hint_known, &admitted).unwrap();
    let red_hint_other = redact_finding_in(hint_other, &admitted).unwrap();
    let red_drop = redact_finding_in(drop_rec, &admitted).unwrap();

    assert!(red_forced_known.title.contains("NO_INDEX") && red_forced_known.summary.contains("NO_INDEX"));
    assert_eq!(red_forced_known.metrics[1].text.as_deref(), Some("NO_INDEX"));
    assert!(red_hint_known.title.contains("QUERY_HINT_ERROR"));

    for (label, finding, canary) in [
        ("forced_other", &red_forced_other, "tenant_vault_88"),
        ("hint_other", &red_hint_other, "tenant_vault_77"),
        ("drop_rec", &red_drop, "tenant_vault_66"),
    ] {
        let wire = serde_json::to_string(finding).unwrap();
        assert!(!wire.contains(canary), "{label}: raw prose canary leaked into redacted finding: {wire}");
    }
    assert!(red_forced_other.summary.contains("most recently because of [redacted]."), "{}", red_forced_other.summary);
    assert_eq!(red_forced_other.metrics[1].text.as_deref(), Some("[redacted]"));
    assert!(red_hint_other.title.contains("([redacted])"), "{}", red_hint_other.title);

    // Snapshot redaction also preserves known Query Store failure codes and omits other text.
    let shared_snap = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let shared_tuning = shared_snap.mssql().unwrap().tuning.as_ref().unwrap();
    assert_eq!(shared_tuning.forced_plans[0].last_failure_reason.as_deref(), Some("NO_INDEX"));
    assert_eq!(shared_tuning.hints[0].last_failure_reason.as_deref(), Some("QUERY_HINT_ERROR"));
    let shared_wire = serde_json::to_string(&shared_snap).unwrap();
    for canary in ["tenant_vault_88", "tenant_vault_77", "tenant_vault_66"] {
        assert!(!shared_wire.contains(canary), "canary {canary} leaked into shared snapshot");
    }
}

#[test]
fn redacted_failing_query_finding_withholds_raw_top_error_text() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.executions = 200.0;
    query.costs = Some(crate::QueryCosts {
        base: culprit_model::workload::QueryCosts {
            failed: Some(50.0),
            top_error: Some("1062 private_table_canary".into()),
            ..Default::default()
        },
        ..Default::default()
    });

    let report = crate::analysis::analyze_admitted(snapshot.clone(), &[], &roster, owner).unwrap();
    let finding =
        report.findings.iter().find(|f| f.check.as_str() == "failing-query").expect("failing-query finding must fire");
    assert!(finding.title.contains("1062 private_table_canary"));
    assert!(finding.summary.contains("1062 private_table_canary"));

    let admitted = crate::ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap();
    let redacted = redact_finding_in(finding, &admitted).unwrap();
    let redacted_wire = serde_json::to_string(&redacted).unwrap();
    assert!(
        !redacted_wire.contains("private_table_canary"),
        "raw top_error text leaked into redacted failing-query finding: {redacted_wire}"
    );
    assert!(
        redacted.summary.contains("the recent ones were [redacted]."),
        "redacted failing-query summary must preserve catalog sentence: {}",
        redacted.summary
    );

    let shared_snap = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(
        !serde_json::to_string(&shared_snap).unwrap().contains("private_table_canary"),
        "raw top_error text leaked into shared snapshot"
    );
}

#[test]
fn tampered_partition_expiry_facts_cannot_smuggle_literals_database_qualifiers_or_invalid_dates_r43b_h2() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let base: SnapshotDraft = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();

    // Case 1: exact R43b-H2 tampered JSON payload (impossible calendar date 2026-02-31 + smuggled literals & DB qualifier).
    let mut snap1 = base.clone();
    snap1.tables[0].storage = Some(crate::TableStorage {
        base: culprit_model::catalog::TableStorage {
            partition_expiry: Some(culprit_model::catalog::PartitionExpiryFacts {
                parent: "secret_db.dbo.orders 'SECRET'".into(),
                parts: 1,
                last_part: "p1 'CANARY'".into(),
                ends_on: "2026-02-31".into(),
                days_remaining: 1.0,
            }),
            ..Default::default()
        },
        ..Default::default()
    });
    let red1 = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snap1)).unwrap();
    let wire1 = serde_json::to_string(&red1).unwrap();
    for leak in ["SECRET", "CANARY", "secret_db", "2026-02-31"] {
        assert!(!wire1.contains(leak), "Case 1 leaked {leak:?} in {wire1}");
    }
    assert!(red1.tables[0].storage.as_ref().and_then(|s| s.partition_expiry.as_ref()).is_none());

    // Case 2: valid calendar date 2026-02-28 with smuggled quotes/literals.
    let mut snap2 = base.clone();
    snap2.tables[0].storage = Some(crate::TableStorage {
        base: culprit_model::catalog::TableStorage {
            partition_expiry: Some(culprit_model::catalog::PartitionExpiryFacts {
                parent: "secret_db.dbo.orders 'SECRET'".into(),
                parts: 1,
                last_part: "p1 'CANARY'".into(),
                ends_on: "2026-02-28".into(),
                days_remaining: 1.0,
            }),
            ..Default::default()
        },
        ..Default::default()
    });
    let red2 = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snap2)).unwrap();
    let wire2 = serde_json::to_string(&red2).unwrap();
    for leak in ["SECRET", "CANARY", "secret_db"] {
        assert!(!wire2.contains(leak), "Case 2 leaked {leak:?} in {wire2}");
    }
    assert!(red2.tables[0].storage.as_ref().and_then(|s| s.partition_expiry.as_ref()).is_none());

    // Case 3: forged stored PartitionExpiryFacts with valid date and 3-part names on an unpartitioned table MUST be dropped (R45b-H1).
    let mut snap3 = base.clone();
    snap3.tables[0].storage = Some(crate::TableStorage {
        base: culprit_model::catalog::TableStorage {
            partition_expiry: Some(culprit_model::catalog::PartitionExpiryFacts {
                parent: "secret_db.dbo.orders".into(),
                parts: 3,
                last_part: "secret_db.dbo.p1".into(),
                ends_on: "2026-02-28".into(),
                days_remaining: 5.0,
            }),
            ..Default::default()
        },
        ..Default::default()
    });
    let red3 = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snap3)).unwrap();
    let wire3 = serde_json::to_string(&red3).unwrap();
    assert!(!wire3.contains("secret_db"), "Case 3 leaked DB qualifier in {wire3}");
    let sanitized = red3.tables[0].storage.as_ref().and_then(|s| s.partition_expiry.as_ref());
    assert!(sanitized.is_none(), "Case 3 forged uncorroborated stored partition_expiry must be dropped: {sanitized:?}");

    // Case 4: out-of-bounds parts / invalid leap date 2025-02-29 dropped.
    for (parts, date) in [(0, "2026-02-28"), (100_001, "2026-02-28"), (2, "2025-02-29")] {
        let mut snap4 = base.clone();
        snap4.tables[0].storage = Some(crate::TableStorage {
            base: culprit_model::catalog::TableStorage {
                partition_expiry: Some(culprit_model::catalog::PartitionExpiryFacts {
                    parent: "dbo.orders".into(),
                    parts,
                    last_part: "p1".into(),
                    ends_on: date.into(),
                    days_remaining: 2.0,
                }),
                ..Default::default()
            },
            ..Default::default()
        });
        let red4 = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snap4)).unwrap();
        assert!(
            red4.tables[0].storage.as_ref().and_then(|s| s.partition_expiry.as_ref()).is_none(),
            "parts={parts} date={date} must be rejected"
        );
    }

    // Case 5: forged stored PartitionExpiryFacts with valid 2-part names and bounded numbers on unpartitioned table is still dropped (R45b-H1).
    let mut snap5 = base;
    snap5.tables[0].storage = Some(crate::TableStorage {
        base: culprit_model::catalog::TableStorage {
            partition_expiry: Some(culprit_model::catalog::PartitionExpiryFacts {
                parent: "dbo.fake_parent".into(),
                parts: 99_999,
                last_part: "p1".into(),
                ends_on: "2026-02-28".into(),
                days_remaining: 1.0,
            }),
            ..Default::default()
        },
        ..Default::default()
    });
    let red5 = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snap5)).unwrap();
    assert!(
        red5.tables[0].storage.as_ref().and_then(|s| s.partition_expiry.as_ref()).is_none(),
        "forged stored partition_expiry on unpartitioned table must be dropped"
    );

    // Case 6: real unredacted PostgreSQL partition tables recompute PartitionExpiryFacts at ingress and cut DB qualifiers.
    let pg_roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let mut pg_snap: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    pg_snap.taken_at = "2026-02-25T00:00:00Z".into();
    let mut part_table = pg_snap.tables[0].clone();
    part_table.schema = "public".into();
    part_table.name = "events_2026_02".into();
    part_table.partition_of = Some("secret_db.public.events".into());
    part_table.storage = Some(crate::TableStorage {
        base: culprit_model::catalog::TableStorage {
            options: vec!["partition_bound=FOR VALUES FROM ('2026-02-01') TO ('2026-02-28')".into()],
            partition_expiry: Some(culprit_model::catalog::PartitionExpiryFacts {
                parent: "forged.wrong.parent".into(),
                parts: 42,
                last_part: "forged_part".into(),
                ends_on: "2026-02-26".into(),
                days_remaining: 1.0,
            }),
            ..Default::default()
        },
        ..Default::default()
    });
    pg_snap.tables.push(part_table);
    let red_pg = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&pg_roster, &pg_snap)).unwrap();
    let recomputed = red_pg
        .tables
        .last()
        .and_then(|t| t.storage.as_ref())
        .and_then(|s| s.partition_expiry.as_ref())
        .expect("real expiring partition table must recompute PartitionExpiryFacts");
    assert_eq!(recomputed.parent, "….public.events");
    assert_eq!(recomputed.last_part, "events_2026_02");
    assert_eq!(recomputed.ends_on, "2026-02-28");
    assert_eq!(recomputed.parts, 1);
}

#[test]
fn sharing_masks_partition_qualifiers_without_reclassifying_child_tables_or_indexes_as_roots() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    for (parent, expected) in [
        ("hidden_partition_db.public.events", "….public.events"),
        ("public.events", "public.events"),
        ("hidden_partition_db.public.'private_partition_literal'", "…"),
    ] {
        snapshot.tables[0].partition_of = Some(parent.into());
        snapshot.indexes[0].partition_of = Some(parent.into());
        let shared = redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
        assert_eq!(shared.tables[0].partition_of.as_deref(), Some(expected));
        assert_eq!(shared.indexes[0].partition_of.as_deref(), Some(expected));
        let wire = serde_json::to_string(&shared).unwrap();
        assert!(!wire.contains("hidden_partition_db"));
        assert!(!wire.contains("private_partition_literal"));
    }
}

#[test]
fn redact_identifier_chain_respects_grammar_ident_keep_parts_and_rejects_bidi_r45b_h2() {
    let roster = culprit_portable_roster::builtin_roster();

    // Two-part-database engines (MySQL, ClickHouse, SQLite): ident_keep_parts = 1.
    for id in [
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        let g = crate::test_support::engine(&roster, &id).grammar();
        assert_eq!(culprit_model::sql::redact_identifier_chain_for_grammar("orders", g).as_deref(), Some("orders"));
        assert_eq!(
            culprit_model::sql::redact_identifier_chain_for_grammar("secret_db.orders", g).as_deref(),
            Some("….orders"),
            "{id:?} 2-part"
        );
        assert_eq!(
            culprit_model::sql::redact_identifier_chain_for_grammar("cat.secret_db.orders", g).as_deref(),
            Some("….orders"),
            "{id:?} 3-part must not leak secret_db"
        );
        assert_eq!(
            culprit_model::sql::redact_identifier_chain_for_grammar("srv.cat.secret_db.orders", g).as_deref(),
            Some("….orders"),
            "{id:?} 4-part must not leak secret_db"
        );
        assert_eq!(
            culprit_model::sql::redact_identifier_chain_for_grammar("….secret_db.orders", g).as_deref(),
            Some("….orders"),
            "{id:?} pre-prefixed 3-part must not leak secret_db"
        );
        assert_eq!(
            culprit_model::sql::redact_identifier_chain_for_grammar("….orders", g).as_deref(),
            Some("….orders"),
            "{id:?} idempotent"
        );
        // Built-in two-part qualifiers come strictly from grammar data (Policy N2: SQLite `main` and `temp` only).
        for &builtin_qualifier in g.redact_two_part_builtin_qualifiers {
            let two_part = format!("{builtin_qualifier}.orders");
            assert_eq!(
                culprit_model::sql::redact_identifier_chain_for_grammar(&two_part, g).as_deref(),
                Some(two_part.as_str()),
                "{id:?} declared builtin {two_part:?} stays intact"
            );
            let three_part = format!("cat.{builtin_qualifier}.orders");
            assert_eq!(
                culprit_model::sql::redact_identifier_chain_for_grammar(&three_part, g).as_deref(),
                Some("….orders"),
                "{id:?} 3-part {three_part:?} strips leading qualifiers"
            );
        }
    }
    // Policy N2 explicit checks: SQLite keeps `main` and `temp`, while MySQL `information_schema` and ClickHouse
    // `system` are not declared two-part builtins and strip to `….<table>`.
    let sqlite_g = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::SQLITE).grammar();
    assert_eq!(sqlite_g.redact_two_part_builtin_qualifiers, &["main", "temp"]);
    assert_eq!(
        culprit_model::sql::redact_identifier_chain_for_grammar("main.orders", sqlite_g).as_deref(),
        Some("main.orders")
    );
    assert_eq!(
        culprit_model::sql::redact_identifier_chain_for_grammar("temp.orders", sqlite_g).as_deref(),
        Some("temp.orders")
    );
    assert_eq!(
        culprit_model::sql::redact_identifier_chain_for_grammar("cat.main.orders", sqlite_g).as_deref(),
        Some("….orders")
    );
    let mysql_g = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar();
    assert!(mysql_g.redact_two_part_builtin_qualifiers.is_empty());
    assert_eq!(
        culprit_model::sql::redact_identifier_chain_for_grammar("information_schema.tables", mysql_g).as_deref(),
        Some("….tables")
    );
    let clickhouse_g = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).grammar();
    assert!(clickhouse_g.redact_two_part_builtin_qualifiers.is_empty());
    assert_eq!(
        culprit_model::sql::redact_identifier_chain_for_grammar("system.parts", clickhouse_g).as_deref(),
        Some("….parts")
    );

    // Schema-leading engines (PostgreSQL, YugabyteDB, MSSQL): ident_keep_parts = 2.
    for id in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MSSQL,
    ] {
        let g = crate::test_support::engine(&roster, &id).grammar();
        assert_eq!(culprit_model::sql::redact_identifier_chain_for_grammar("orders", g).as_deref(), Some("orders"));
        assert_eq!(
            culprit_model::sql::redact_identifier_chain_for_grammar("dbo.orders", g).as_deref(),
            Some("dbo.orders")
        );
        assert_eq!(
            culprit_model::sql::redact_identifier_chain_for_grammar("secret_db.dbo.orders", g).as_deref(),
            Some("….dbo.orders")
        );
        assert_eq!(
            culprit_model::sql::redact_identifier_chain_for_grammar("srv.secret_db.dbo.orders", g).as_deref(),
            Some("….dbo.orders")
        );
        assert_eq!(
            culprit_model::sql::redact_identifier_chain_for_grammar("….dbo.orders", g).as_deref(),
            Some("….dbo.orders")
        );
        assert_eq!(
            culprit_model::sql::redact_identifier_chain_for_grammar("….srv.dbo.orders", g).as_deref(),
            Some("….dbo.orders")
        );
    }

    // All 6 engines reject Unicode Cf / BiDi / format characters in identifier chains.
    for id in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::SQLITE,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        let g = crate::test_support::engine(&roster, &id).grammar();
        for bad in [
            "dbo.\u{202E}orders",
            "dbo.\u{200B}orders",
            "dbo.\u{FEFF}orders",
            "dbo.\u{2066}orders",
            "dbo.\u{061C}orders",
        ] {
            assert_eq!(
                culprit_model::sql::redact_identifier_chain_for_grammar(bad, g),
                None,
                "{id:?} must reject format/BiDi char in {bad:?}"
            );
        }
    }
}

#[test]
fn tampered_snapshot_with_canary_in_every_registered_message_key_text_arg_redacts_cleanly() {
    use culprit_model::i18n::{LocalizedText, Message, MessageValue};
    use std::collections::BTreeMap;

    const CANARY: &str = "CANARY_SNAPSHOT_MSG_ARG_9876543";
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.json")).unwrap();
    let english = culprit_model::i18n::english();

    let mut tampered_notes = Vec::new();
    for key in english.keys() {
        let template = english.message(key).expect("english key has template");
        let arg_kinds = culprit_model::i18n::argument_kinds(template).expect("english template parses");
        let arguments: BTreeMap<String, MessageValue> =
            arg_kinds.keys().map(|name| (name.clone(), MessageValue::Text(CANARY.to_owned()))).collect();
        tampered_notes.push(LocalizedText::new(Message::Catalog { key: key.to_owned(), arguments }));
    }
    assert!(!tampered_notes.is_empty());

    let activity = crate::facts::yugabyte::activity_history_mut(&mut snapshot).unwrap();
    activity.period.notes = tampered_notes;
    if let Some(history) =
        snapshot.workload.as_mut().and_then(|w| w.queries.first_mut()).and_then(|q| q.plan_history.as_mut())
    {
        history.source.set(culprit_model::message!(
            "model.observation.source.ysql",
            relation = CANARY,
            scope = "node",
            node = "01234567-89ab-cdef-0123-456789abcdef",
            limited = "yes",
            role = CANARY
        ));
    }

    stamp_snapshot_for_test(&mut snapshot);
    let mut shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    shared.render_observation_messages();
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(
        !wire.contains(CANARY),
        "tampered snapshot leaked catalog message text-arg canary after redact_snapshot_in"
    );
}

#[test]
fn tampered_snapshot_with_nested_and_raw_message_text_leaves_redacts_cleanly() {
    use culprit_model::i18n::{LocalizedText, Message, MessageValue};
    use std::collections::BTreeMap;

    const CANARY: &str = "CANARY_SNAPSHOT_NESTED_TEXT_9876543";
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.json")).unwrap();
    let english = culprit_model::i18n::english();
    let (sample_key, sample_arg) = english
        .keys()
        .find_map(|key| {
            let template = english.message(key)?;
            let arg_kinds = culprit_model::i18n::argument_kinds(template).ok()?;
            let arg = arg_kinds.keys().find(|arg| {
                let probe = Message::Catalog {
                    key: key.to_owned(),
                    arguments: BTreeMap::from([(arg.to_string(), MessageValue::Text(CANARY.to_owned()))]),
                };
                probe.render().contains(CANARY)
            })?;
            Some((key.to_owned(), arg.clone()))
        })
        .expect("catalog has at least one key that renders a text argument");

    let depth_3 = Message::Catalog {
        key: sample_key.clone(),
        arguments: BTreeMap::from([(
            sample_arg.clone(),
            MessageValue::Message(Box::new(Message::Sequence {
                messages: vec![Message::Text { text: CANARY.to_owned() }],
                separator: ", ".to_owned(),
            })),
        )]),
    };
    assert!(
        depth_3.render().contains(CANARY),
        "depth-3 sample key `{sample_key}` arg `{sample_arg}` must interpolate into render() before redaction"
    );
    let depth_values = [
        MessageValue::Message(Box::new(Message::Text { text: CANARY.to_owned() })),
        MessageValue::Message(Box::new(Message::Sequence {
            messages: vec![Message::Text { text: CANARY.to_owned() }],
            separator: " ".to_owned(),
        })),
        MessageValue::Message(Box::new(depth_3)),
    ];

    let mut tampered_notes = Vec::new();
    for key in english.keys() {
        let template = english.message(key).expect("english key has template");
        let arg_kinds = culprit_model::i18n::argument_kinds(template).expect("english template parses");
        for val in &depth_values {
            let mut arguments: BTreeMap<String, MessageValue> =
                arg_kinds.keys().map(|name| (name.clone(), val.clone())).collect();
            arguments.insert("extra_undeclared".to_owned(), val.clone());
            tampered_notes.push(LocalizedText::new(Message::Catalog { key: key.to_owned(), arguments }));
        }
    }
    tampered_notes.push(LocalizedText::new(Message::Text { text: CANARY.to_owned() }));
    tampered_notes.push(LocalizedText::new(Message::Sequence {
        messages: vec![Message::Text { text: CANARY.to_owned() }],
        separator: " ".to_owned(),
    }));
    tampered_notes.push(LocalizedText::raw(CANARY));

    let activity = crate::facts::yugabyte::activity_history_mut(&mut snapshot).unwrap();
    activity.period.notes = tampered_notes;

    stamp_snapshot_for_test(&mut snapshot);
    let mut shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    shared.render_observation_messages();
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(!wire.contains(CANARY), "tampered snapshot leaked nested/raw message text canary after redact_snapshot_in");
}
