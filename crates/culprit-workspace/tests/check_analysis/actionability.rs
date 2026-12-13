//! Shared evidence rules, with arbitrary application SQL and all providers. Both quiet and costly controls matter.
use culprit_core::{Check, Finding, SnapshotDraft as Snapshot};
use culprit_model::{
    EngineId, Fix, Severity,
    finding::{Actionability, Category, CheckInfo, QueryRef},
};
use culprit_mssql::catalog::index_operations::contention::IndexContention;
use std::sync::Arc;

fn snapshot(engine: EngineId) -> Snapshot {
    let mut s: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    s.server.engine = engine.clone();
    if let Some(identity) = &mut s.identity {
        identity.engine = engine.clone();
    }
    s.taken_at = "2026-10-18T12:00:00Z".into();
    s.server.started_at = Some("2026-10-01T00:00:00Z".into());
    s.options = Some(culprit_model::snapshot_options::SnapshotOptions::default().with_window_minutes(120).unwrap());
    if let Some(w) = &mut s.workload {
        w.window_end = Some(s.taken_at.clone());
        w.window_start = None;
        w.timeline = None;
        for q in &mut w.queries {
            q.first_seen = None;
            q.last_seen = None;
            q.trend = None;
        }
    }
    s
}

/// Explicit native proof for the counters this test supplies; ordinary saved fixture points remain unqualified.
fn native_contention() -> IndexContention {
    use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    IndexContention {
        source_owner: Some(SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("controlled-native-cluster"),
            native: NativeIdentity::new("controlled-native-member"),
        }),
        reset: culprit_model::time::ResetMarker::Generation("controlled-native-index-generation".into()),
        ..Default::default()
    }
}

struct Probe(Finding);
impl Check for Probe {
    fn info_in(&self, _engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
        CheckInfo {
            id: culprit_model::CheckId::parse("example.index").expect("declared check ID"),
            title: "Example index".into(),
            category: Category::Indexes,
            engines: vec![
                culprit_portable_roster::engine_ids::MSSQL,
                culprit_portable_roster::engine_ids::POSTGRES,
                culprit_portable_roster::engine_ids::MYSQL,
                culprit_portable_roster::engine_ids::SQLITE,
            ],
            requires: vec![],
            description: String::new(),
        }
    }
    fn run_in(
        &self,
        _: &Snapshot,
        _engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        vec![self.0.clone()]
    }
}

fn candidate(s: &Snapshot) -> Finding {
    let mut f = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    }
    .findings
    .into_iter()
    .next()
    .expect("demo findings");
    f.id = culprit_model::FindingId::parse("example.index:shop.orders(customer_id)").unwrap();
    f.check = culprit_model::CheckId::parse("example.index").unwrap();
    f.subject.kind = culprit_model::finding::SubjectKind::Query;
    f.subject.name = s.queries()[0].id.clone();
    f.queries = vec![QueryRef { id: s.queries()[0].id.clone(), plan_node: None, note: None }];
    f.inactive = false;
    f.actionability = Actionability::OptionalImprovement;
    f.severity = Severity::Low;
    f.fix = Some(Fix {
        summary: "Evaluate an index.".into(),
        sql: Some(culprit_model::SuggestedSql::user_statement(
            "CREATE INDEX ix_orders_customer ON shop.orders(customer_id);",
        )),
        cost: None,
    });
    f
}

#[test]
fn measured_index_gate_is_provider_independent_and_keeps_costly_controls() {
    for engine in [
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        for (runs, mean, actionable) in [(2.0, 7.0, false), (2.0, 50.0, true), (1_000_000.0, 0.4, true)] {
            let mut s = snapshot(engine.clone());
            let w = s.workload.as_mut().unwrap();
            crate::check_analysis::last_hours(w, 2.0);
            w.timeline = None;
            w.queries.truncate(1);
            let q = &mut w.queries[0];
            q.text = "SELECT * FROM shop.orders WHERE customer_id = 1".into();
            q.plan = None;
            q.first_seen = None;
            q.last_seen = None;
            q.trend = None;
            q.executions = runs;
            q.total_time_ms = runs * mean;
            q.mean_time_ms = mean;
            w.total_time_ms = runs * mean;
            w.total_executions = runs;
            let f = candidate(&s);
            let r = {
                let snapshot = s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[Arc::new(Probe(f))], &roster, owner).unwrap()
            };
            let f = r.findings.iter().find(|f| f.check == "example.index").unwrap();
            assert_eq!(f.is_actionable(), actionable, "{engine:?}, {runs} x {mean}: {}", f.summary);
            assert_eq!(f.fix.as_ref().unwrap().sql.is_some(), actionable);
            assert_eq!(r.summary.opportunities as usize, r.findings.iter().filter(|f| f.is_actionable()).count());
            assert_eq!(
                r.summary.by_severity.iter().map(|s| s.count as usize).sum::<usize>(),
                r.summary.opportunities as usize
            );
        }
    }
}

#[test]
fn explicit_information_stays_visible_without_an_opportunity_or_digest_alert() {
    let s = snapshot(culprit_portable_roster::engine_ids::MSSQL);
    let mut f = candidate(&s);
    f.actionability = Actionability::Information;
    f.severity = Severity::High;
    f.fix.as_mut().unwrap().sql = None;
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[Arc::new(Probe(f))], &roster, owner).unwrap()
    };
    let f = r.findings.iter().find(|f| f.check == "example.index").unwrap();
    assert_eq!(f.actionability, Actionability::Information);
    assert!(!f.is_actionable());
    let digest = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::digest_in(
            report,
            None,
            100,
            10,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(!digest.top.iter().any(|f| f.id.starts_with("example.index:")));
    assert!(digest.findings.iter().any(|f| f.id.starts_with("example.index:")));
    let brief = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let admitted = culprit_core::ResolvedReport::resolve(report, &roster).unwrap();
        culprit_core::analysis::agent_brief_in(&admitted, f).unwrap()
    };
    assert!(brief.contains("requests no immediate database change"));
}

#[test]
fn timed_lock_counters_distinguish_current_history_missing_and_reset() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::MSSQL);
    for i in &mut s.indexes {
        i.contention = None;
    }
    s.indexes[0].contention =
        Some(IndexContention { row_lock_waits: 1.0, row_lock_wait_ms: 13_000.0, ..native_contention() });
    let mut old = s.clone();
    old.taken_at = "2026-10-18T10:00:00Z".into();
    let classify = |s: Snapshot| {
        {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings
        .into_iter()
        .find(|f| f.check == "hot-rows")
        .unwrap()
    };
    assert_eq!(classify(s.clone()).actionability, Actionability::Information);
    s.contention_before = culprit_core::ContentionBaseline::from_scan(&old, &s);
    let f = classify(s.clone());
    assert_eq!(f.actionability, Actionability::History);
    assert!(f.title.starts_with("No new lock waits"));
    s.indexes[0].contention.as_mut().unwrap().row_lock_waits = 101.0;
    s.indexes[0].contention.as_mut().unwrap().row_lock_wait_ms = 1_213_000.0;
    let f = classify(s.clone());
    assert_eq!(f.actionability, Actionability::NeedsAttention);
    assert_eq!(f.severity, Severity::High);
    let r = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(!culprit_core::analysis::gone_after_rescan(&r, r.findings.iter().find(|f| f.check == "hot-rows").unwrap()));
    for minutes in [1440, 7 * 1440, 30 * 1440] {
        s.options =
            Some(culprit_model::snapshot_options::SnapshotOptions::default().with_window_minutes(minutes).unwrap());
        assert_eq!(classify(s.clone()).actionability, Actionability::NeedsAttention);
    }
    // The same growth over a period extending outside the selected window is undated context.
    s.options = Some(culprit_model::snapshot_options::SnapshotOptions::default().with_window_minutes(60).unwrap());
    assert_eq!(classify(s.clone()).actionability, Actionability::Information);
    s.contention_before.as_mut().unwrap().indexes.values_mut().for_each(|c| c.waits = 1000.0);
    assert!(s.contention_before.as_ref().unwrap().since(&s.indexes[0]).is_none());
    assert_eq!(classify(s.clone()).actionability, Actionability::Information);
    old.server.started_at = None;
    assert!(culprit_core::ContentionBaseline::from_scan(&old, &s).is_some());
    old.server.started_at = Some("2026-10-18T09:00:00Z".into());
    assert!(culprit_core::ContentionBaseline::from_scan(&old, &s).is_some());
    old.indexes[0].contention.as_mut().unwrap().source_owner = None;
    assert!(culprit_core::ContentionBaseline::from_scan(&old, &s).is_none());
    old.indexes[0].contention.as_mut().unwrap().source_owner =
        s.indexes[0].contention.as_ref().unwrap().source_owner.clone();
    old.taken_at = "2026-10-18T13:00:00Z".into();
    assert!(culprit_core::ContentionBaseline::from_scan(&old, &s).is_none());
}

#[test]
fn a_known_index_reset_prevents_comparison_even_when_its_counts_grew() {
    let mut current = snapshot(culprit_portable_roster::engine_ids::MSSQL);
    let reset = culprit_model::time::ResetMarker::At("2026-10-18T10:00:00Z".into());
    current.indexes[0].contention =
        Some(IndexContention { reset, row_lock_waits: 100.0, row_lock_wait_ms: 100_000.0, ..native_contention() });
    let mut previous = current.clone();
    previous.taken_at = "2026-10-18T10:30:00Z".into();
    let counters = previous.indexes[0].contention.as_mut().unwrap();
    counters.row_lock_waits = 0.0;
    counters.row_lock_wait_ms = 0.0;
    let baseline = culprit_core::ContentionBaseline::from_scan(&previous, &current).unwrap();
    let increase = baseline.since(&current.indexes[0]).unwrap();
    assert_eq!(increase.waits, 100.0);
    current.indexes[0].contention.as_mut().unwrap().reset =
        culprit_model::time::ResetMarker::At("2026-10-18T11:00:00Z".into());
    assert!(baseline.since(&current.indexes[0]).is_none());
}

#[test]
fn missing_or_unowned_escalation_counters_are_unknown_and_native_qualified_zero_is_comparable() {
    let mut current = snapshot(culprit_portable_roster::engine_ids::MSSQL);
    current.indexes.truncate(1);
    current.indexes[0].contention = Some(IndexContention::default());
    let mut previous = current.clone();
    previous.taken_at = "2026-10-18T10:00:00Z".into();
    assert!(culprit_core::EscalationBaseline::from_scan(&previous, &current).is_none());
    current.indexes[0].contention = Some(native_contention());
    previous.indexes[0].contention = Some(native_contention());
    let baseline = culprit_core::EscalationBaseline::from_scan(&previous, &current).unwrap();
    let index = &current.indexes[0];
    let (schema, table) = (index.schema.clone(), index.table.clone());
    assert_eq!(baseline.since(&current, &schema, &table), Some(0.0));
    current.indexes[0].contention.as_mut().unwrap().lock_escalations = 2.0;
    assert_eq!(baseline.since(&current, &schema, &table), Some(2.0));
    assert_eq!(baseline.since(&current, "missing", "table"), None);
    current.indexes[0].contention = None;
    assert_eq!(baseline.since(&current, &schema, &table), None);
}

#[test]
fn selected_window_changes_the_amount_behind_index_advice() {
    for engine in [
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        for (hours, actionable) in [(1.0, true), (24.0, true), (168.0, false), (720.0, false)] {
            let mut s = snapshot(engine.clone());
            s.options = Some(
                culprit_model::snapshot_options::SnapshotOptions::default()
                    .with_window_minutes((hours * 60.0) as u32)
                    .unwrap(),
            );
            let w = s.workload.as_mut().unwrap();
            crate::check_analysis::last_hours(w, hours);
            w.timeline = None;
            w.queries.truncate(1);
            let q = &mut w.queries[0];
            q.text = "SELECT * FROM shop.orders WHERE customer_id = 1".into();
            q.plan = None;
            q.first_seen = None;
            q.last_seen = None;
            q.trend = None;
            q.executions = 240_000.0;
            q.total_time_ms = 120_000.0;
            q.mean_time_ms = 0.5;
            w.total_time_ms = q.total_time_ms;
            w.total_executions = q.executions;
            let r = {
                let snapshot = s.clone();
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[Arc::new(Probe(candidate(&s)))], &roster, owner)
                    .unwrap()
            };
            let f = r.findings.iter().find(|f| f.check == "example.index").unwrap();
            assert_eq!(f.is_actionable(), actionable, "{engine:?}, {hours}h");
        }
    }
}

#[test]
fn schema_policy_without_query_evidence_keeps_its_own_justification() {
    let s = snapshot(culprit_portable_roster::engine_ids::MSSQL);
    let mut f = candidate(&s);
    f.subject.kind = culprit_model::finding::SubjectKind::Table;
    f.subject.name = "shop.orders".into();
    f.queries.clear();
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[Arc::new(Probe(f))], &roster, owner).unwrap()
    };
    let f = r.findings.iter().find(|f| f.check == "example.index").unwrap();
    assert!(f.is_actionable());
    assert!(f.fix.as_ref().unwrap().sql.is_some());
}

#[test]
fn an_old_index_request_is_context_even_when_its_query_still_runs() {
    for (hours, actionable) in [(1.0, false), (24.0, true)] {
        let mut s = snapshot(culprit_portable_roster::engine_ids::MSSQL);
        s.taken_at = "2026-10-18T12:00:00Z".into();
        s.options = Some(
            culprit_model::snapshot_options::SnapshotOptions::default()
                .with_window_minutes((hours * 60.0) as u32)
                .unwrap(),
        );
        s.indexes.retain(|i| i.table != "support_tickets" || i.is_primary_key);
        s.missing_indexes = vec![culprit_model::catalog::MissingIndex {
            schema: "shop".into(),
            table: "support_tickets".into(),
            equality: vec!["customer_id".into()],
            inequality: vec!["due_at".into()],
            include: vec!["status".into()],
            seeks: 400.0,
            scans: 0.0,
            avg_query_cost: 1.0,
            avg_impact_pct: 95.0,
            last_used: Some("2026-10-18T10:30:00Z".into()),
            query_hashes: vec!["0xABC0A11".into()],
        }];
        let w = s.workload.as_mut().unwrap();
        w.windowed = true;
        w.window_hours = Some(hours);
        w.window_end = Some(s.taken_at.clone());
        w.timeline = None;
        w.queries.truncate(1);
        let q = &mut w.queries[0];
        q.text = "SELECT status FROM shop.support_tickets WHERE customer_id = @id AND due_at > @date".into();
        q.query_hash = Some("0xABC0A11".into());
        q.plan = None;
        q.plans.clear();
        q.first_seen = None;
        q.last_seen = None;
        q.trend = None;
        q.executions = 2000.0;
        q.total_time_ms = 40_000.0;
        q.mean_time_ms = 20.0;
        w.total_time_ms = q.total_time_ms;
        w.total_executions = q.executions;
        let r = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let f = r
            .findings
            .iter()
            .find(|f| f.id == "missing-index:shop.support_tickets(customer_id,due_at)")
            .expect("candidate");
        assert_eq!(f.is_actionable(), actionable, "{hours}h: {}", f.summary);
        assert!(!f.inactive, "the associated query still runs");
        assert_eq!(f.fix.as_ref().unwrap().sql.is_some(), actionable);
        assert_eq!(
            {
                let report: &culprit_core::Report = &r;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                culprit_core::analysis::index_advice_in(
                    report,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_core::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .candidates
            .iter()
            .any(|c| c.finding_id.as_deref() == Some(&f.id)),
            actionable
        );
    }
}

#[test]
fn a_digest_cannot_call_missing_cumulative_evidence_fixed() {
    let s = snapshot(culprit_portable_roster::engine_ids::MSSQL);
    let mut f = candidate(&s);
    f.fix.as_mut().unwrap().sql = None;
    f.verification_basis = culprit_model::finding::VerificationBasis::CounterChange;
    let before = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[Arc::new(Probe(f))], &roster, owner).unwrap()
    };
    let after = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let previous = {
        let report: &culprit_core::Report = &before;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::digest_in(
            report,
            None,
            100,
            0,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let next = {
        let report: &culprit_core::Report = &after;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::digest_since_in(
            report,
            &previous,
            100,
            0,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(!next.since.unwrap().fixed.iter().any(|f| f.id.starts_with("example.index:")));
}

#[test]
fn query_lock_evidence_does_not_inherit_lifetime_wait_totals() {
    let mut s = snapshot(culprit_portable_roster::engine_ids::MSSQL);
    for i in &mut s.indexes {
        i.contention = None;
    }
    let index = &mut s.indexes[0];
    index.contention =
        Some(IndexContention { row_lock_waits: 100_000.0, row_lock_wait_ms: 360_000_000.0, ..Default::default() });
    let table = format!("{}.{}", index.schema, index.table);
    let w = s.workload.as_mut().unwrap();
    w.windowed = true;
    w.window_hours = Some(2.0);
    w.timeline = None;
    w.queries.truncate(1);
    let q = &mut w.queries[0];
    q.text = format!("UPDATE {table} SET id = id WHERE id = @id");
    q.plan = None;
    q.plans.clear();
    q.costs = None;
    q.first_seen = None;
    q.last_seen = None;
    q.trend = None;
    q.executions = 10.0;
    q.total_time_ms = 25_000.0;
    q.mean_time_ms = 2500.0;
    q.rows = Some(10.0);
    q.waits = vec![culprit_core::WaitStat {
        mechanism: None,
        category: "Lock".into(),
        wait_type: None,
        wait_ms: Some(20_000.0),
        tasks: None,
    }];
    w.total_time_ms = q.total_time_ms;
    w.total_executions = q.executions;
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let f = r.findings.iter().find(|f| f.check == "hot-rows").expect("native index assessment");
    assert_eq!(f.actionability, Actionability::Information);
    assert!(!f.is_actionable(), "query waits do not qualify the index counter's native window");
    assert_eq!(
        f.metrics.iter().find(|metric| metric.is("check.hot_rows.metric.historical_time")).unwrap().value,
        360_000_000.0
    );
    assert!(f.fix.as_ref().unwrap().sql.is_none());
    let lock = r.findings.iter().find(|finding| finding.check == "lock-time").expect("separate native query waits");
    assert_ne!(f.id, lock.id);
    assert_eq!(lock.facts.lock_wait.as_ref().unwrap().ms, 20_000.0);
    assert_eq!(lock.impact.db_time_share, None);
    assert_eq!(
        lock.impact.label, "Recorded lock waits: 20.0 s",
        "the workload measured 20 seconds, independently of 100 hours in historical counters"
    );
}
