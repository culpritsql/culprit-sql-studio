//! Bind admitted statement plans and catalog evidence for the run-variation check.

use super::{Category, CheckInfo, Finding, QueryStat, check_query_plan, log_lock_waits, t};
#[cfg(test)]
use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::unstable_query::UnstableDiagnosis;
use culprit_model::{CheckPlans, EngineId};

const ID: &str = "unstable-query";

pub fn unstable_query_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.unstable_query.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|_| true),
        requires: vec![],
        description: t!("check.unstable_query.info.description"),
    }
}

check!(
    UnstableQueryCheck: unstable_query_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Variance)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> UnstableDiagnosis {
    let snapshot = source.wire();
    let plans = source.plans();
    let workload_owner = scan.engine().spec().id;
    let plan_owners = scan
        .application_queries()
        .filter_map(|(position, _)| {
            Some((position, local_plan_owner(snapshot.queries().get(position)?, plans, workload_owner)?))
        })
        .collect();
    UnstableDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, scan.base()), plan_owners),
        log_lock_waits,
        super::recorded_waits::wait_source_label,
        crate::native_spec(source.engine()).waits().local_words,
        crate::native_spec(source.engine()).waits().history,
    )
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.scan()))
}

#[cfg(test)]
pub(crate) fn unstable_query(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&UnstableQueryCheck, snapshot)
}

/// Run variation belongs to the measured workload. A pasted plan remains
/// available to its own parser but cannot establish what this writer waited on.
fn local_plan_owner(query: &QueryStat, plans: CheckPlans<'_>, owner: &EngineId) -> Option<EngineId> {
    let plan = check_query_plan(query, Some(plans))?;
    (&plan.wire().engine == owner).then(|| owner.clone())
}

#[cfg(test)]
mod tests {
    use super::{Finding, bind, local_plan_owner, unstable_query};
    use crate::SnapshotDraft as Snapshot;

    fn fixture(name: &str) -> Snapshot {
        let text =
            std::fs::read_to_string(format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).expect("fixture");
        serde_json::from_str(&text).expect("snapshot")
    }

    #[test]
    fn refused_plan_values_write_matches_missing_plan() {
        let mut snapshot = unstable_insert("INSERT INTO public.order_items VALUES ($1, $2)");
        let queries = &mut snapshot.workload.as_mut().unwrap().queries;
        queries.retain(|q| q.id == "3432126458605143571");
        crate::analysis::plan_fixture::edit(queries[0].plan.as_mut().unwrap(), |plan| {
            plan.engine = culprit_portable_roster::engine_ids::MYSQL
        });
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        assert!(local_plan_owner(&snapshot.queries()[0], plans, &snapshot.server.engine).is_none());
        snapshot.workload.as_mut().unwrap().queries[0].plan = None;
        let findings = unstable_query(&snapshot);
        assert_eq!(findings.len(), 1);
    }

    /// The PostgreSQL demo with its query 3432126458605143571 made `text`, an insert of its values into
    /// order_items whose runs swing: 9,900 at 2 ms and 100 at 5 s. order_items gets a unique key on the order and
    /// the product, which the insert sets.
    #[test]
    fn admitted_foreign_values_plan_cannot_supply_local_waits_or_reject_workload_timing() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut snapshot = unstable_insert(SKIPS_EXISTING);
        let query =
            snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "3432126458605143571").unwrap();
        query.plan = Some(values_plan(&culprit_portable_roster::engine_ids::MYSQL, "public.order_items"));
        let diagnose = |input: &Snapshot| {
            let source = crate::ResolvedSnapshot::resolve(input, &roster).unwrap();
            let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
            let contributions = culprit_check_kit::Contributions::default();
            let scan = inputs.scan(&contributions).unwrap();
            super::run(&super::CheckContext::new(source, &scan).unwrap())
                .unwrap()
                .into_iter()
                .find(|f| f.id == "unstable-query:3432126458605143571")
                .expect("measured variation")
        };
        let observed = diagnose(&snapshot);
        snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "3432126458605143571").unwrap().plan =
            None;
        let absent = diagnose(&snapshot);
        assert_eq!(observed.summary, absent.summary);
        assert_eq!(observed.fix, absent.fix);
    }

    fn unstable_insert(text: &str) -> Snapshot {
        let mut s = fixture("postgres-demo.json");
        let (runs, slow) = (10_000.0, 100.0);
        let mean = (2.0 * (runs - slow) + 5_000.0 * slow) / runs;
        let variance = ((2.0f64 - mean).powi(2) * (runs - slow) + (5_000.0f64 - mean).powi(2) * slow) / runs;
        let q = s.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "3432126458605143571").unwrap();
        q.text = text.into();
        (q.executions, q.mean_time_ms, q.total_time_ms) = (runs, mean, mean * runs);
        (q.stddev_time_ms, q.max_time_ms, q.rows) = (Some(variance.sqrt()), Some(5_000.0), Some(runs * 0.25));
        q.plan = Some(values_plan(&s.server.engine, "public.order_items"));
        let total: f64 = s.workload.as_ref().unwrap().queries.iter().map(|q| q.total_time_ms).sum();
        s.workload.as_mut().unwrap().total_time_ms = total;
        let pkey = s.indexes.iter().find(|i| i.name == "order_items_pkey").cloned().expect("demo index");
        s.indexes.push({
            let mut derived_index = pkey;
            derived_index.base.filter_facts = None;
            derived_index.base.name = "order_items_order_product_key".into();
            derived_index.base.columns = vec!["order_id".into(), "product_id".into()];
            derived_index.base.is_primary_key = false;
            derived_index.mssql = None;
            derived_index
        });
        s
    }

    fn values_plan(engine: &culprit_model::EngineId, target: &str) -> culprit_portable_roster::BuiltinPlan {
        let (schema, table) = target.split_once('.').unwrap();
        let (plan_facts, node_facts) = (
            serde_json::to_value(culprit_model::plan::facts::PlanFacts::default()).unwrap(),
            serde_json::to_value(culprit_model::plan::facts::PlanNodeFacts::default()).unwrap(),
        );
        serde_json::from_value(serde_json::json!({
                "plan_version": 1, "engine": engine, "kind": "generic", "total_cost": 0.01, "warnings": [], "index_hints": [],
                "props": {}, "facts": plan_facts,
                "root": {
                    "id": 0, "op": "ModifyTable", "kind": "modify", "object": target,
                    "names": {"relation":{"schema": schema, "relation":table}},
                    "detail": "Insert", "est_rows": 0.0, "est_executions": 1.0, "subtree_cost": 0.01,
                    "self_cost": 0.0, "warnings": [], "props": {"Conflict Resolution": "NOTHING"}, "facts": node_facts.clone(),
                    "children": [{
                        "id": 1, "op": "Result", "kind": "compute", "est_rows": 1.0, "est_executions": 1.0,
                        "subtree_cost": 0.01, "self_cost": 0.01, "warnings": [], "props": {}, "facts": node_facts, "children": []
                    }]
                }
            }))
            .expect("plan")
    }

    fn unstable(s: Snapshot) -> Finding {
        {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings
        .into_iter()
        .find(|f| f.id == "unstable-query:3432126458605143571")
        .expect("an unstable insert")
    }

    const SKIPS_EXISTING: &str =
        "INSERT INTO order_items (order_id, product_id, quantity) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING";

    #[test]
    fn run_variation_caveat_and_referenced_key_wording_follow_the_original_engine() {
        for (engine, file, key_share, label) in [
            (culprit_portable_roster::engine_ids::POSTGRES, "postgres-demo.json", true, "PostgreSQL"),
            (culprit_portable_roster::engine_ids::YUGABYTE, "yugabyte-demo.json", true, "YugabyteDB"),
            (culprit_portable_roster::engine_ids::MSSQL, "mssql-demo.json", false, "SQL Server"),
        ] {
            let mut snapshot = fixture(file);
            let workload = snapshot.workload.as_mut().unwrap();
            let query = &mut workload.queries[0];
            query.executions = 10_000.0;
            query.total_time_ms = 520_000.0;
            query.mean_time_ms = 52.0;
            query.stddev_time_ms = Some(490.0);
            query.max_time_ms = Some(5_000.0);
            query.plans.truncate(1);
            workload.total_time_ms = query.total_time_ms;
            snapshot.foreign_keys.truncate(1);
            let source_key = &snapshot.foreign_keys[0];
            let target = format!("{}.{}", source_key.schema, source_key.table);
            query.text = format!("INSERT INTO {target} ({}) VALUES (1)", source_key.columns[0]);
            query.plan = Some(values_plan(&engine, &target));
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
            let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
            let inputs = crate::analysis::portable::ScanInputs::new(admitted).unwrap();
            let contributions = culprit_check_kit::Contributions::default();
            let scan = inputs.scan(&contributions).unwrap();
            let diagnosis = bind(admitted, &scan);
            let finding =
                culprit_model::i18n::scope("en", || super::CheckContext::new(admitted, &scan)?.evaluate(&diagnosis))
                    .unwrap()
                    .remove(0);
            assert!(finding.summary.contains("the referenced row is looked up and share-locked"), "{engine:?}");
            assert_eq!(finding.summary.contains("share-locked (FOR KEY SHARE)"), key_share, "{engine:?}");
            let caveat = finding
                .caveats
                .iter()
                .find(|line| line.contains("one minimum, average, maximum and standard deviation"));
            if key_share {
                assert!(caveat.unwrap().starts_with(label), "{engine:?}");
            } else {
                assert!(caveat.is_none(), "{engine:?}");
            }
        }
    }

    #[test]
    fn a_postgres_values_insert_cannot_supply_another_engines_run_variation_evidence() {
        for (id, engines) in [
            (
                culprit_portable_roster::engine_ids::MSSQL,
                [culprit_portable_roster::engine_ids::MSSQL, culprit_portable_roster::engine_ids::POSTGRES],
            ),
            (
                culprit_portable_roster::engine_ids::YUGABYTE,
                [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE],
            ),
        ] {
            let mut relabelled = unstable_insert(SKIPS_EXISTING);
            relabelled.server.engine = id.clone();
            let roster = culprit_portable_roster::builtin_subset(&engines).unwrap();
            assert_eq!(
                crate::ResolvedSnapshot::resolve(&relabelled, &roster).err(),
                Some(culprit_model::EngineRefusal::InvalidSource),
                "{id:?}"
            );
        }
    }

    // "Its plan reads no table (it writes the values it is given)" for an INSERT … ON CONFLICT
    // DO NOTHING that looks its key up in the primary key on every run, and finds it there 3 times in 4; and the
    // summary's "locks or deletes the referenced row" against the fix's "… or changes its key".
    #[test]
    fn an_insert_that_skips_existing_keys_says_what_each_run_reads() {
        let f = unstable(unstable_insert(SKIPS_EXISTING));
        assert!(
            f.summary.contains(
                "Its plan shows no read, but each run looks its key up in order_items_order_product_key to see whether a row already has it, and its foreign keys on product_id and order_id check each row it inserts against products and orders"
            ),
            "{}",
            f.summary
        );
        assert!(
            f.summary.contains(" 75% of its runs found their key already there and inserted nothing."),
            "{}",
            f.summary
        );
        assert!(!f.summary.contains("reads no table"), "{}", f.summary);
        // The same holders of the referenced row, in the same words, in the summary and the fix.
        let holders =
            "locks (SELECT … FOR UPDATE), deletes or changes the key of the referenced row of products and orders";
        assert!(f.summary.contains(&format!("waiting for a transaction that {holders}")), "{}", f.summary);
        let fix = &f.fix.as_ref().unwrap().summary;
        assert!(fix.contains(&format!("and so does one that {holders}: keep those transactions short")), "{fix}");
        // A plain insert of its values: nothing skipped, nothing said about it.
        let f = unstable(unstable_insert(
            "INSERT INTO order_items (order_id, product_id, quantity) VALUES ($1, $2, $3), ($4, $5, $6) ON CONFLICT DO NOTHING",
        ));
        assert!(!f.summary.contains("inserted nothing"), "two rows a run: {}", f.summary);
    }

    #[test]
    fn insert_values_and_comments_cannot_supply_a_conflict_clause() {
        for text in [
            "INSERT INTO order_items (order_id, product_id, quantity) VALUES ($1, $2, 'x ON CONFLICT DO NOTHING')",
            "INSERT INTO order_items (order_id, product_id, quantity) VALUES ($1, $2, $3) /* ON CONFLICT DO NOTHING */",
            "INSERT INTO order_items (order_id, product_id, quantity) VALUES ($1, $2, $3), ($4, $5, $6) ON CONFLICT DO NOTHING",
        ] {
            let finding = unstable(unstable_insert(text));
            assert!(!finding.summary.contains("inserted nothing"), "{}", finding.summary);
        }
    }

    // The aptabase reading: "Find what the slow runs wait for while they happen (Live…)" for slow runs that may number
    // 16 in 3.5 years. Too rare to catch live, the next ones are logged, the way settings are set on the server.
    #[test]
    fn slow_runs_too_rare_to_watch_are_logged_next_time() {
        // The demo's five hours: 100 slow runs, 20 an hour, are there to be watched.
        let f = unstable(unstable_insert(SKIPS_EXISTING));
        let fix = f.fix.as_ref().unwrap();
        assert!(fix.summary.starts_with("Find what the slow runs wait for while they happen (Live"), "{}", fix.summary);
        assert_eq!(fix.sql, None);
        // The same runs over three and a half years of counters.
        let rare = |platform: Option<culprit_model::platform::Platform>| {
            let mut s = unstable_insert(SKIPS_EXISTING);
            s.workload.as_mut().unwrap().window_hours = Some(30_000.0);
            {
                let server = &mut s.server;
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
                let owner = roster.require(&server.engine).unwrap();
                server.set_platform_in(platform, owner).unwrap()
            };
            unstable(s).base.fix.unwrap()
        };
        let fix = rare(None);
        assert!(
            fix.summary.starts_with(
                "The extra time can come from as few as 100 slow runs in the 1250 days since statistics were reset, too few to count on catching one while it happens. Have the next ones logged instead. Set log_lock_waits to on and log_min_duration_statement to 2s"
            ),
            "{}",
            fix.summary
        );
        assert!(fix.summary.contains("with the process holding the lock"), "{}", fix.summary);
        let sql = crate::test_support::granted_suggested(
            crate::analysis::test_access(&culprit_portable_roster::engine_ids::POSTGRES).profile(),
            fix.sql.as_ref(),
        )
        .unwrap();
        assert!(sql.contains("ALTER SYSTEM SET log_lock_waits") && sql.contains("pg_reload_conf()"), "{sql}");
        // A managed server sets them in its own control.
        let fix = rare(Some(culprit_model::platform::Platform::AmazonRds));
        assert!(fix.summary.contains("DB parameter group"), "{}", fix.summary);
        assert_eq!(fix.sql, None);
    }

    // The aptabase-us reading: "watch them (Live shows each session's wait…)" for the statement that replaced a stopped
    // insert, whose slowest run so far took 88 ms: there is nothing to catch live, and its next slow runs are logged,
    // the way unstable-query logs any too rare to watch.
    #[test]
    fn historical_outliers_do_not_change_logging_for_a_fast_replacement() {
        let mut s = unstable_insert(SKIPS_EXISTING);
        let w = s.workload.as_mut().unwrap();
        w.window_hours = Some(48.0);
        let q = w.queries.iter_mut().find(|q| q.id == "3432126458605143571").unwrap();
        (q.first_seen, q.last_seen) = (Some("2026-10-09T12:00:00Z".into()), Some("2026-10-10T08:00:00Z".into()));
        let next = w.queries.iter_mut().find(|q| q.id == "2885972271926804069").unwrap();
        next.text = "INSERT INTO order_items (order_id, product_id, quantity, note) VALUES ($1, $2, $3, $4)".into();
        (next.first_seen, next.last_seen) = (Some("2026-10-10T08:05:00Z".into()), Some("2026-10-11T11:50:00Z".into()));
        (next.executions, next.mean_time_ms, next.total_time_ms, next.max_time_ms) =
            (5_000.0, 0.5, 2_500.0, Some(88.0));
        next.plan = None;
        let f = unstable(s);
        assert!(f.inactive, "it stopped");
        let fix = f.fix.as_ref().unwrap();
        assert!(fix.summary.contains("This statement no longer runs."), "{}", fix.summary);
        assert!(fix.summary.contains("2885972271926804069") && fix.summary.contains("88 ms"));
        assert!(fix.summary.contains("do not establish a current problem"));
        assert!(!fix.summary.contains("Set log_") && !fix.summary.contains("Have the next ones logged"));
        assert_eq!(fix.sql, None, "a finding on a statement that stopped runs nothing for it");
    }

    fn unstable_read() -> Snapshot {
        let mut s = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let w = s.workload.as_mut().unwrap();
        let q = w.queries.iter_mut().find(|q| q.id == "10").expect("the demo's read of support_tickets");
        let (runs, slow) = (8_000.0, 10.0);
        let mean = (1.2 * (runs - slow) + 1_100.0 * slow) / runs;
        let variance = ((1.2f64 - mean).powi(2) * (runs - slow) + (1_100.0f64 - mean).powi(2) * slow) / runs;
        (q.executions, q.mean_time_ms, q.total_time_ms) = (runs, mean, mean * runs);
        (q.stddev_time_ms, q.max_time_ms) = (Some(variance.sqrt()), Some(1_100.0));
        q.plans.truncate(1);
        q.waits.clear();
        q.waits_coverage = None;
        q.spread = None;
        w.total_time_ms = w.queries.iter().map(|q| q.total_time_ms).sum();
        s
    }

    #[test]
    fn qualified_aggregates_describe_waits_without_assigning_them_to_the_slow_calls() {
        let mut s = unstable_read();
        let w = s.workload.as_mut().unwrap();
        let q = w.queries.iter_mut().find(|q| q.id == "10").unwrap();
        q.waits_coverage = Some(culprit_model::waits::QueryWaitCoverage {
            classes: vec![
                culprit_model::waits::WaitClass::Lock,
                culprit_model::waits::WaitClass::Network,
                culprit_model::waits::WaitClass::Memory,
                culprit_model::waits::WaitClass::Cpu,
            ],
            complete: true,
        });
        let wait = |category: &str, wait_type: &str, ms: f64| crate::WaitStat {
            mechanism: None,
            category: category.into(),
            wait_type: Some(wait_type.into()),
            wait_ms: Some(ms),
            tasks: None,
        };
        q.waits =
            vec![wait("Network", "Network IO", 3_406.0), wait("Memory", "Memory", 43.0), wait("CPU", "CPU", 11.0)];
        let total: f64 = w.queries.iter().map(|q| q.total_time_ms).sum();
        w.total_time_ms = total;
        let found =
            |s: Snapshot| unstable_query(&s).into_iter().find(|f| f.id == "unstable-query:10").expect("unstable");
        let f = found(s.clone());
        assert!(
            f.summary.contains("Query Store recorded no lock waits in this qualified observation")
                && f.summary.contains("Network IO (3.4 s)"),
            "{}",
            f.summary
        );
        assert!(!f.summary.contains("Check the waits"), "{}", f.summary);
        assert!(f.summary.contains("These totals do not identify which calls were slow."), "{}", f.summary);
        // Aggregate waits keep blocking and parameter sensitivity open even when the class is qualified.
        let q = s.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == "10").unwrap();
        q.waits = vec![wait("Lock", "Lock", 10_000.0)];
        let f = found(s);
        assert!(f.summary.contains("Query Store recorded 10.0 s of lock waits"), "{}", f.summary);
        assert!(
            f.summary.contains("do not identify which calls waited or exclude parameter-sensitive plans"),
            "{}",
            f.summary
        );
        let fix = f.fix.as_ref().unwrap();
        assert!(fix.summary.contains("equivalent input classes and work"), "{}", fix.summary);
        assert!(fix.summary.contains("Inspect the blocking transaction"), "{}", fix.summary);
        assert!(fix.sql.is_none());
        assert!(fix.cost.is_none());
    }

    #[test]
    fn incomplete_undeclared_and_malformed_wait_coverage_never_rule_out_locks() {
        use culprit_model::waits::{QueryWaitCoverage, WaitClass};
        for coverage in [
            None,
            Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true }),
            Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: false }),
            Some(QueryWaitCoverage { classes: vec![WaitClass::Lock, WaitClass::Lock], complete: true }),
        ] {
            let mut snapshot = unstable_read();
            let query = snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|query| query.id == "10").unwrap();
            query.waits_coverage = coverage;
            query.waits = vec![crate::WaitStat {
                mechanism: None,
                category: "IO".into(),
                wait_type: Some("native read wait".into()),
                wait_ms: Some(1000.0),
                tasks: None,
            }];
            let finding = unstable_query(&snapshot).into_iter().find(|f| f.id == "unstable-query:10").unwrap();
            assert!(finding.summary.contains("Wait coverage is incomplete"), "{}", finding.summary);
            assert!(!finding.summary.contains("recorded no lock waits"), "{}", finding.summary);
            assert!(!finding.summary.contains("locks weren't"), "{}", finding.summary);
        }
    }

    #[test]
    fn positive_partial_waits_keep_both_investigations_and_source_wording_follows_explicit_kind() {
        use culprit_model::waits::{QueryWaitCoverage, WaitClass};
        for coverage in [
            None,
            Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: false }),
            Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true }),
        ] {
            let mut snapshot = unstable_read();
            let workload = snapshot.workload.as_mut().unwrap();
            workload.kind = None;
            let query = workload.queries.iter_mut().find(|query| query.id == "10").unwrap();
            query.waits_coverage = coverage;
            query.waits = vec![crate::WaitStat {
                mechanism: None,
                category: "Lock".into(),
                wait_type: None,
                wait_ms: Some(10_000.0),
                tasks: None,
            }];
            let finding = unstable_query(&snapshot).into_iter().find(|f| f.id == "unstable-query:10").unwrap();
            assert!(
                finding.summary.contains("At least 10.0 s of lock waits were recorded by SQL Server"),
                "{}",
                finding.summary
            );
            assert!(!finding.summary.contains("recorded by Query Store"), "{}", finding.summary);
            assert!(
                finding.summary.contains("do not identify which calls waited or rule out parameter-sensitive plans"),
                "{}",
                finding.summary
            );
            let fix = finding.fix.as_ref().unwrap();
            assert!(fix.summary.contains("Inspect the blocking transaction"), "{}", fix.summary);
            assert!(
                fix.summary.contains("Establish the mechanism before changing parameterization"),
                "{}",
                fix.summary
            );
            assert!(fix.sql.is_none());
            assert!(fix.cost.is_none());
        }
    }

    #[test]
    fn verification_uses_new_runs_from_the_sources_own_periods() {
        for engine in ["postgres", "mysql"] {
            let s = fixture(&format!("{engine}-demo.json"));
            let step = {
                let base = s.checked_pair().unwrap();
                let access = crate::analysis::test_engine_access(&s);
                culprit_checks::unstable_query::verify_new_runs(
                    base.base().fields().workload.as_ref().unwrap(),
                    access.profile(),
                    crate::native_spec(access.resolved()).waits().history,
                )
            };
            assert!(step.contains("keeps running totals") && step.contains("use the new log samples"), "{step}");
            assert!(step.contains("same logging threshold"), "{step}");
        }
        let mut s = fixture("mssql-demo.json");
        let step = {
            let base = s.checked_pair().unwrap();
            let access = crate::analysis::test_engine_access(&s);
            culprit_checks::unstable_query::verify_new_runs(
                base.base().fields().workload.as_ref().unwrap(),
                access.profile(),
                crate::native_spec(access.resolved()).waits().history,
            )
        };
        assert!(step.contains("equal Query Store windows") && step.contains("only runs after it"), "{step}");
        assert!(step.contains("lock waits per run where recorded"), "{step}");
        let workload = s.workload.as_mut().unwrap();
        workload.kind = Some(culprit_model::WorkloadKind::PlanCache);
        workload.source = "Plan cache".into();
        workload.windowed = false;
        let step = {
            let base = s.checked_pair().unwrap();
            let access = crate::analysis::test_engine_access(&s);
            culprit_checks::unstable_query::verify_new_runs(
                base.base().fields().workload.as_ref().unwrap(),
                access.profile(),
                crate::native_spec(access.resolved()).waits().history,
            )
        };
        assert!(step.contains("actual execution plans") && step.contains("Plan cache keeps running totals"), "{step}");
        let s = fixture("sqlite-demo.json");
        let step = {
            let base = s.checked_pair().unwrap();
            let access = crate::analysis::test_engine_access(&s);
            culprit_checks::unstable_query::verify_new_runs(
                base.base().fields().workload.as_ref().unwrap(),
                access.profile(),
                crate::native_spec(access.resolved()).waits().history,
            )
        };
        assert!(step.contains("equal-length query-log samples") && step.contains("timestamps"), "{step}");
        assert!(!step.contains("server log") && !step.contains("keeps running totals"), "{step}");
        let mut s = fixture("mysql-demo.json");
        s.workload.as_mut().unwrap().kind = Some(culprit_model::WorkloadKind::SlowLog);
        assert!(
            {
                let base = s.checked_pair().unwrap();
                let access = crate::analysis::test_engine_access(&s);
                culprit_checks::unstable_query::verify_new_runs(
                    base.base().fields().workload.as_ref().unwrap(),
                    access.profile(),
                    crate::native_spec(access.resolved()).waits().history,
                )
            }
            .contains("equal-length query-log samples")
        );
    }
}
