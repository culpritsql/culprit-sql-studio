//! SQLite with its application's query log (`fixtures/sqlite-demo.json`: `dev/sqlite` scanned with the Rails log that
//! `dev/sqlite/app-log.py` writes). The index SQLite builds for itself on every run becomes index advice, weighed by
//! the statements that need it; nothing the plan doesn't have (costs, a hottest step) is invented.

use culprit_model::Severity;
use culprit_portable_roster::engine_ids::SQLITE;
use culprit_protocol::own_scan::{Place, ScanFacts};
use culprit_sqlite_knowledge::evidence::SqliteFact;
use {culprit_core::SnapshotDraft as Snapshot, culprit_model::reports::advice::CandidateSource};

pub(super) fn set_wal_sizes(snapshot: &mut Snapshot, current_mb: f64, previous_mb: Option<f64>) {
    const BYTES_PER_MIB: f64 = 1024.0 * 1024.0;
    let before = previous_mb.map(|mb| culprit_model::measurement::CounterReading {
        at: "2026-10-16T09:00:00Z".into(),
        count: mb * BYTES_PER_MIB,
        reference: None,
    });
    let health =
        serde_json::from_value(serde_json::json!({"wal_bytes":current_mb*BYTES_PER_MIB,"before":before})).unwrap();
    let place = Place::Own(&|fact: &SqliteFact| fact.file_health().is_some());
    snapshot.fill(place, Some(SqliteFact::FileHealth(health))).unwrap();
}

fn demo() -> Snapshot {
    let text = std::fs::read_to_string(format!("{}/../../fixtures/sqlite-demo.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    serde_json::from_str(&text).expect("snapshot")
}

/// A file whose path can't be resolved is bound at an unknown location: its scans compare with no other, but its own
/// workload is still this database's and is graded.
#[test]
fn a_file_at_an_unknown_location_keeps_its_workload() {
    let mut snapshot = demo();
    let mut identity = snapshot.identity.clone().expect("the demo's identity");
    identity.location = culprit_model::identity::DatabaseLocation::Unknown;
    snapshot.bind_identity(identity);
    assert!(!snapshot.same_database(&snapshot.clone()), "an unknown location compares with nothing");
    let queries = demo().workload.expect("the log's statements").queries.len();
    let report = {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(
        report.snapshot.workload.as_ref().map(|w| w.queries.len()),
        Some(queries),
        "{:?}",
        report.snapshot.notes
    );
    assert!(report.findings.iter().any(|f| !f.queries.is_empty()), "its statements are still graded");
}

#[test]
fn the_log_covers_its_own_period() {
    let w = demo().workload.expect("the Rails log's statements");
    assert_eq!(w.log.as_deref(), Some("Rails"));
    assert_eq!(w.window_phrase(), "the 90 minutes the Rails log covers");
    // BEGIN and COMMIT count in the totals but aren't ranked as statements to tune.
    assert!(w.queries.iter().all(|q| !q.text.starts_with("BEGIN") && !q.text.starts_with("COMMIT")));
}

#[test]
fn an_index_sqlite_builds_on_every_run_is_advice() {
    let report = {
        let snapshot = demo();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let advice = {
        let report: &culprit_core::Report = &report;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        culprit_core::analysis::index_advice_in(&culprit_core::ResolvedReport::resolve(report, &roster).unwrap())
    };
    let c = advice
        .candidates
        .iter()
        .find(|c| c.table == "orders" && c.keys == ["customer_id"])
        .expect("orders(customer_id): SQLite builds it for the region report");
    assert_eq!(c.source, CandidateSource::EngineBuilt);
    assert!(
        super::granted_suggested(&report.snapshot.server.engine, c.sql.as_ref())
            .is_some_and(|s| s.contains("CREATE INDEX")),
        "{:?}",
        c.sql
    );
    // The listing whose plan reads every order to filter by customer needs the same index (it's also the foreign key):
    // its statement and share are the candidate's too, so it outweighs the report alone. So does the listing SQLite
    // searches through the index on status (MY-7): it reads every order of that status and checks customer_id on each.
    assert_eq!(c.queries.len(), 3, "{:?}", c.queries);
    assert!(c.queries.iter().any(|q| q.text.contains("\"status\" = ?")), "{:?}", c.queries);
    let report_share = report
        .snapshot
        .workload
        .as_ref()
        .and_then(|w| w.queries.iter().find(|q| q.text.contains("LEFT OUTER JOIN")))
        .map(|q| q.total_time_ms / report.snapshot.workload.as_ref().unwrap().total_time_ms)
        .expect("the report statement");
    assert!(c.db_time_share.is_some_and(|s| s > report_share), "{:?} vs {report_share}", c.db_time_share);
    // One cause, one finding: the foreign key's, which takes the evidence and points at the step that builds the index.
    assert_eq!(c.finding_id.as_deref(), Some("unindexed-fk:main.orders(customer_id)"));
    assert!(!report.findings.iter().any(|f| f.id.starts_with("plan-insights:automatic-index")));
    let fk =
        report.findings.iter().find(|f| f.id == "unindexed-fk:main.orders(customer_id)").expect("the key's finding");
    assert!(fk.summary.contains("builds this index for itself"), "{}", fk.summary);
    assert!(fk.queries.iter().any(|r| r.plan_node.is_some()), "{:?}", fk.queries);
    // It lists the statements it claims, the status listing among them: one cause, one finding, so that statement's
    // heavy-query finding goes into this one, and the headline counts the key's share once.
    assert_eq!(fk.queries.len(), 3, "{:?}", fk.queries);
    assert!(
        !report.findings.iter().any(|f| f.id == "heavy-query:3c81e035bd6f73fa"),
        "{:?}",
        report.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
    let share = fk.impact.db_time_share.unwrap_or(0.0);
    assert!(share > 0.95, "{share}");
    // MY-9d: its grade rests on these reads, not on deletes alone: the verify shows the index serving them, in the
    // words SQLite's plan uses.
    assert_eq!(
        fk.verify.first().map(String::as_str),
        Some(
            "Explain the queries listed again: each reads main.orders through ix_orders_customer_id (`SEARCH … USING \
             INDEX ix_orders_customer_id`) instead of reading all of it."
        ),
        "{:?}",
        fk.verify
    );
    assert_eq!(report.summary.top_share.map(|s| (s * 100.0).round()), Some((share * 100.0).round()));
}

#[test]
fn without_a_foreign_key_the_engine_built_index_is_its_own_finding() {
    let mut s = demo();
    s.foreign_keys.retain(|fk| fk.table != "orders");
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    // Weighed by the statement, and never above Medium: the plan doesn't say how much of each run the throwaway index
    // costs, nor what share of the plan it is.
    let f = report.findings.iter().find(|f| f.id == "plan-insights:automatic-index:orders").expect("the finding");
    assert!(f.severity <= Severity::Medium);
    assert!(!f.metrics.iter().any(|m| m.label == "Share of the plan's work"), "{:?}", f.metrics);
    let advice = {
        let report: &culprit_core::Report = &report;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        culprit_core::analysis::index_advice_in(&culprit_core::ResolvedReport::resolve(report, &roster).unwrap())
    };
    let c = advice.candidates.iter().find(|c| c.table == "orders" && c.keys == ["customer_id"]).expect("advice");
    assert_eq!(c.source, CandidateSource::EngineBuilt);
    assert_eq!(c.finding_id.as_deref(), Some("plan-insights:automatic-index:orders"));
}

#[test]
fn an_index_that_exists_is_never_advised() {
    let mut s = demo();
    let mut existing = s.indexes.iter().find(|i| i.table == "orders").cloned().expect("an index on orders");
    existing.name = "ix_orders_customer".into();
    existing.columns = vec!["customer_id".into()];
    s.indexes.push(existing);
    let advice = {
        let report: &culprit_core::Report = &{
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        culprit_core::analysis::index_advice_in(&culprit_core::ResolvedReport::resolve(report, &roster).unwrap())
    };
    assert!(!advice.candidates.iter().any(|c| c.table == "orders" && c.keys == ["customer_id"]));
}

#[test]
fn a_plan_without_costs_has_no_hottest_step() {
    let s = demo();
    let plans: Vec<_> = s.workload.iter().flat_map(|w| &w.queries).filter_map(|q| q.plan.as_ref()).collect();
    assert!(!plans.is_empty());
    assert!(plans.iter().all(|p| !p.weighed() && p.hottest().is_none()));
}

#[test]
fn a_statement_that_only_names_the_key_adds_no_weight() {
    let mut s = demo();
    // Without captured plans, nothing shows the listings read every order: the text naming customer_id isn't evidence,
    // so the key's finding falls back to what its rows say, and claims no share of database time.
    for q in s.workload.as_mut().expect("workload").queries.iter_mut() {
        q.plan = None;
    }
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let fk =
        report.findings.iter().find(|f| f.id == "unindexed-fk:main.orders(customer_id)").expect("the key's finding");
    assert_eq!(fk.severity, Severity::Low, "{}", fk.summary);
    assert_eq!(fk.impact.db_time_share, None);
    assert!(!fk.summary.contains("of database time"), "{}", fk.summary);
}

// Row counts appear with or without statistics: what a scan after ANALYZE shows is sqlite_stat1.
#[test]
fn the_statistics_finding_is_verified_by_sqlite_stat1() {
    let report = {
        let snapshot = demo();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let f = report.findings.iter().find(|f| f.id == "config:sqlite-statistics").expect("no statistics");
    assert!(f.verify.iter().any(|v| v.contains("sqlite_stat1")), "{:?}", f.verify);
    assert!(!f.verify.iter().any(|v| v.contains("row count")), "{:?}", f.verify);
}

#[test]
fn definition_based_cleanup_does_not_claim_usage_counters() {
    let mut s = demo();
    s.workload = None;
    let mut narrow = s.indexes.iter().find(|i| !i.is_primary_key && !i.is_unique).unwrap().clone();
    narrow.name = "by_customer".into();
    narrow.columns = vec!["customer_id".into()];
    narrow.filter = None;
    let mut wide = narrow.clone();
    wide.name = "by_customer_date".into();
    wide.columns.push("created_at".into());
    s.indexes = vec![narrow, wide];
    let advice = {
        let report: &culprit_core::Report = &{
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        culprit_core::analysis::index_advice_in(&culprit_core::ResolvedReport::resolve(report, &roster).unwrap())
    };
    assert_eq!(advice.cleanups.len(), 1);
    assert_eq!(advice.cleanups[0].index, "by_customer");
    assert!(advice.counters.is_empty());
    assert!(advice.notes.iter().any(|n| n.contains("runtime impact of overlaps are unknown")));
    assert!(advice.notes.iter().any(|n| n.contains("use the recorded definitions")));
    assert!(!advice.notes.iter().any(|n| n.contains("overlapping indexes can't be judged")));
}

#[test]
fn virtual_table_sizes_do_not_turn_a_small_files_statistics_into_a_warning() {
    let mut s = demo();
    for t in &mut s.tables {
        t.rows = Some(100.0);
    }
    let mut virtual_table = s.tables[0].clone();
    virtual_table.name = "search".into();
    virtual_table.kind = Some("virtual".into());
    virtual_table.rows = None;
    s.tables.push(virtual_table);
    assert!(
        !{
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings
        .iter()
        .any(|f| f.id == "config:sqlite-statistics")
    );
}

// What repeated-request says, word for word, of a statement repeated within logged requests, with the sample whole and
// cut at its limit: its messages come from locales/en.json.
#[test]
fn repeated_requests_say_what_the_log_shows_in_english() {
    assert_eq!(
        crate::check_analysis::info("repeated-request"),
        "Repeated statements within logged requests\n\
        Repeated SQL shapes correlated by explicit request_id in structured logs. Repetition identifies a caller to inspect; it does not prove an N+1 bug or removable work."
    );
    let said = |sample_truncated: bool| {
        let mut s = demo();
        let q = &mut s.workload.as_mut().expect("the log's statements").queries[0];
        q.requests = Some(culprit_model::workload::RequestEvidence {
            requests: 1_500,
            repeated_requests: 1_200,
            most_calls: 42,
            sample_truncated,
        });
        let id = format!("repeated-request:{}", q.id);
        let engine = s.server.engine.clone();
        crate::check_analysis::words(
            &engine,
            {
                let snapshot = s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }
            .findings
            .iter()
            .find(|f| f.id.as_str() == id)
            .expect("a repeated statement"),
        )
    };
    assert_eq!(
        [said(false), said(true)],
        [
            "The same statement repeats at least 10 times in 1200 logged requests · Low · Medium\n\
            Explicit request_id values correlate this statement with 1500 recorded requests; one contains 42 timed SQL records. Repeated per-object loads, intentional batches or retries can explain this. The log does not prove an N+1 bug, network round trips or redundant work. Request identifiers are hashed during reading and are not stored in the report.\n\
            impact: 1200 repeated request groups\n\
            metric: Logged request groups\n\
            metric: Groups with at least 10 calls\n\
            metric: Most calls in one group\n\
            fix: Inspect the caller for the correlated request groups. If it loads one object at a time unnecessarily, test a set-based query or appropriate eager loading while preserving ordering, permissions, limits and result semantics. Keep required batches and retries. The database is a file that the application opens itself, so these calls cost no network round trip to a server.\n\
            verify: Compare equivalent request groups before and after: unnecessary SQL records and total time should fall while results, permission boundaries and retry correctness remain the same.",
            "The same statement repeats at least 10 times in 1200 logged requests · Low · Medium\n\
            Explicit request_id values correlate this statement with 1500 recorded requests; one contains 42 timed SQL records. Repeated per-object loads, intentional batches or retries can explain this. The log does not prove an N+1 bug, network round trips or redundant work. Request counting reached its bounded sample limit; these counts are a lower bound. Request identifiers are hashed during reading and are not stored in the report.\n\
            impact: 1200 repeated request groups\n\
            metric: Logged request groups\n\
            metric: Groups with at least 10 calls\n\
            metric: Most calls in one group\n\
            fix: Inspect the caller for the correlated request groups. If it loads one object at a time unnecessarily, test a set-based query or appropriate eager loading while preserving ordering, permissions, limits and result semantics. Keep required batches and retries. The database is a file that the application opens itself, so these calls cost no network round trip to a server.\n\
            verify: Compare equivalent request groups before and after: unnecessary SQL records and total time should fall while results, permission boundaries and retry correctness remain the same.",
        ]
    );
}

#[test]
fn request_support_keeps_absent_empty_and_repeated_observations_distinct() {
    use culprit_model::{check_evidence::CheckStatus, i18n, workload::RequestEvidence};
    let roster = culprit_portable_roster::builtin_subset(&[SQLITE]).unwrap();
    let owner = roster.require(&SQLITE).unwrap();
    let assess = |language, requests| {
        let mut snapshot = demo();
        let workload = snapshot.workload.as_mut().unwrap();
        for query in &mut workload.queries {
            query.requests = None;
        }
        let query = &mut workload.queries[0];
        let id = format!("repeated-request:{}", query.id);
        query.requests = requests;
        let report =
            i18n::scope(language, || culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap());
        let status =
            report.assessments.iter().find(|assessment| assessment.check == "repeated-request").unwrap().status;
        (status, report.findings.iter().any(|finding| finding.id.as_str() == id))
    };
    for language in ["en", "fr"] {
        assert_eq!(assess(language, None), (CheckStatus::InsufficientEvidence, false));
        let counts = |requests, repeated_requests, most_calls| {
            Some(RequestEvidence { requests, repeated_requests, most_calls, sample_truncated: false })
        };
        assert_eq!(assess(language, counts(0, 0, 0)), (CheckStatus::Assessed, false));
        assert_eq!(assess(language, counts(4, 3, 10)), (CheckStatus::Findings, true));
    }
}

#[test]
fn sqlite_catalog_links_cover_quoted_case_duplicate_schemas_missing_context_and_reversed_order() {
    use culprit_model::finding::CatalogObjectRef;
    use culprit_model::{Capability, PlanRelationName, SqlIdent};

    let analyze = |snapshot: Snapshot| {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
        let advice =
            culprit_core::analysis::index_advice_in(&culprit_core::ResolvedReport::resolve(&report, &roster).unwrap());
        (report, advice)
    };

    // 1. Quoted dotted table names, case-differing plan references, and ConfigCase::IndexStatistics catalog_refs.
    let mut quoted = demo();
    if !quoted.server.capabilities.contains(&Capability::Statistics) {
        quoted.server.capabilities.push(Capability::Statistics);
    }
    for table in &mut quoted.tables {
        if table.name == "orders" {
            table.name = "Orders.Archive".into();
        }
    }
    for col in &mut quoted.columns {
        if col.table == "orders" {
            col.table = "Orders.Archive".into();
        }
    }
    for idx in &mut quoted.indexes {
        if idx.table == "orders" {
            idx.table = "Orders.Archive".into();
            idx.base.has_statistics = Some(idx.name != "ix_orders_status");
        } else {
            idx.base.has_statistics = Some(true);
        }
    }
    for fk in &mut quoted.foreign_keys {
        if fk.table == "orders" {
            fk.table = "Orders.Archive".into();
        }
        if fk.ref_table == "orders" {
            fk.ref_table = "Orders.Archive".into();
        }
    }
    for query in &mut quoted.workload.as_mut().unwrap().queries {
        if let Some(plan) = query.plan.as_mut() {
            plan.edit_portable(|portable| {
                for node in [std::slice::from_mut(&mut portable.root)] {
                    let mut stack = vec![&mut node[0]];
                    while let Some(step) = stack.pop() {
                        if step.names.relation.as_ref().is_some_and(|r| r.relation.as_str() == "orders") {
                            step.names.relation = Some(PlanRelationName {
                                catalog: None,
                                schema: None,
                                relation: SqlIdent::new("ORDERS.ARCHIVE").unwrap(),
                            });
                            step.object = Some("display.only.ignored".into());
                        }
                        if step.names.index.as_ref().is_some_and(|i| i.as_str() == "ix_orders_status_again") {
                            step.names.index = Some(SqlIdent::new("IX_ORDERS_STATUS_AGAIN").unwrap());
                        }
                        stack.extend(&mut step.children);
                    }
                }
                Ok(())
            })
            .unwrap();
        }
    }

    let (report_fwd, advice_fwd) = analyze(quoted.clone());
    let mut quoted_rev = quoted.clone();
    quoted_rev.tables.reverse();
    quoted_rev.indexes.reverse();
    quoted_rev.columns.reverse();
    quoted_rev.foreign_keys.reverse();
    let (report_rev, advice_rev) = analyze(quoted_rev);

    for report in [&report_fwd, &report_rev] {
        let stats_finding = report
            .findings
            .iter()
            .find(|f| f.id == "config:sqlite-statistics:main.Orders.Archive")
            .expect("table-scoped SQLite index statistics finding");
        assert_eq!(
            stats_finding.facts.catalog_refs,
            [
                CatalogObjectRef::Table { schema: "main".into(), table: "Orders.Archive".into() },
                CatalogObjectRef::Index {
                    schema: "main".into(),
                    table: "Orders.Archive".into(),
                    index: "ix_orders_status".into(),
                },
            ]
        );
        assert_eq!(report.summary.index_usage.len(), 1);
        assert_eq!(report.summary.index_usage[0].schema, "main");
        assert_eq!(report.summary.index_usage[0].table, "Orders.Archive");
        assert_eq!(report.summary.index_usage[0].index, "ix_orders_status_again");

        let fk_finding = report
            .findings
            .iter()
            .find(|f| f.id == "unindexed-fk:main.Orders.Archive(customer_id)")
            .expect("foreign key finding matches case-folded unqualified SQLite plan steps");
        assert_eq!(fk_finding.queries.len(), 3);
    }
    assert_eq!(
        advice_fwd.candidates.iter().find(|c| c.table == "Orders.Archive").map(|c| (&c.schema, &c.finding_id)),
        advice_rev.candidates.iter().find(|c| c.table == "Orders.Archive").map(|c| (&c.schema, &c.finding_id)),
    );

    // 2. Duplicate schemas (`main` + `temp`) with unqualified plan steps stay unlinked in both catalog orders.
    let mut duplicate = quoted.clone();
    duplicate.foreign_keys.clear();
    let mut temp_orders = duplicate.tables.iter().find(|t| t.name == "Orders.Archive").unwrap().clone();
    temp_orders.schema = "temp".into();
    duplicate.tables.push(temp_orders);
    let mut temp_idx = duplicate.indexes.iter().find(|i| i.name == "ix_orders_status_again").unwrap().clone();
    temp_idx.schema = "temp".into();
    duplicate.indexes.push(temp_idx);

    let mut duplicate_rev = duplicate.clone();
    duplicate_rev.tables.reverse();
    duplicate_rev.indexes.reverse();
    for snap in [duplicate, duplicate_rev] {
        let (report, advice) = analyze(snap);
        assert!(report.summary.index_usage.is_empty(), "ambiguous unqualified index usage must stay unlinked");
        assert!(
            advice.candidates.iter().all(|c| c.table != "Orders.Archive"),
            "ambiguous unqualified automatic index across main and temp must not pick either schema"
        );
        let auto = report
            .findings
            .iter()
            .find(|f| f.id.starts_with("plan-insights:automatic-index:query-"))
            .expect("ambiguous automatic-index insight stays query-keyed without a catalog table ref");
        assert!(auto.facts.catalog_refs.is_empty());
    }

    // 3. Missing catalog context never invents links from display text (`node.object`).
    let mut missing = quoted;
    missing.tables.clear();
    missing.indexes.clear();
    missing.columns.clear();
    missing.foreign_keys.clear();
    let (missing_report, missing_advice) = analyze(missing);
    assert!(missing_report.summary.index_usage.is_empty());
    assert!(missing_advice.candidates.is_empty());
    assert!(missing_report.findings.iter().all(|f| f.facts.catalog_refs.is_empty()));
}
