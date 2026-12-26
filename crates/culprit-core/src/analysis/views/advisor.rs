//! The index advisor: one consolidated plan per database, built from a report with the same logic as the index checks
//! (so the advisor and the findings never disagree).

use culprit_checks::views::advisor::{self as portable, Advisor, CandidateSources, tables::ObservedTables};
#[cfg(test)]
use culprit_model::engine_access::EngineAccess;
use culprit_model::reports::advice::IndexAdvice;

use crate::analysis::{
    checks::own::requested_indexes,
    indexes::{diagnosis, foreign_key_coverage, scan_groups_in},
};

pub fn index_advice_in(report: &crate::ResolvedReport<'_>) -> IndexAdvice {
    index_advice_with(report, report.snapshot().plans())
}

pub(super) fn index_advice_with(
    report: &crate::ResolvedReport<'_>,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> IndexAdvice {
    let source = *report.snapshot();
    let report = report.wire();
    let s = source.wire();
    let engine = source.access();
    let profile = engine.profile();
    let incomplete = |reason| {
        portable::catalog_incomplete(s.connection.clone(), s.server.engine.clone(), s.taken_at.clone(), reason)
    };
    if let Some(reason) = crate::analysis::evidence::index_catalog_in(s, engine) {
        return incomplete(reason);
    }
    let catalog = diagnosis::catalog_review(s, profile);
    let candidates = || CandidateSources {
        scans: scan_groups_in(s, engine, Some(plans)),
        constraints: &s.constraints,
        catalog_for_key: foreign_key_coverage(source),
        plans,
    };
    let advisor = || Advisor {
        catalog: &catalog,
        connection: &s.connection,
        server: source.server(),
        policies: source.policies(),
        tables: ObservedTables::new(&s.tables),
        findings: &report.findings,
        workload: s.workload.as_ref(),
        sources: &s.sources,
        reading: diagnosis::index_usage_reading(s, engine),
    };
    let refused = std::cell::Cell::new(false);
    let advice = IndexAdvice::worded(|| {
        advisor().compose(candidates(), |links| {
            requested_indexes(source, plans, links).unwrap_or_else(|_| {
                refused.set(true);
                Vec::new()
            })
        })
    });
    // Rows that don't belong together give no advice, and never a shorter list without a word.
    if refused.get() { incomplete(culprit_model::message!("evidence.unmeasured").into()) } else { advice }
}

/// Whether a statement on the child table goes through the foreign key.
#[cfg(test)]
fn uses_foreign_key(engine: culprit_model::EngineId, text: &str, fk: &culprit_model::catalog::ForeignKey) -> bool {
    culprit_check_kit::index_findings::uses_foreign_key_in(
        {
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
            let owner = roster.require(&engine).unwrap();
            owner.grammar()
        },
        text,
        fk,
    )
}

#[cfg(test)]
mod tests {

    #[test]
    fn advisor_plan_selection_uses_the_admitted_owners_monitoring_rules() {
        use culprit_checks::views::advisor::application_plans;
        use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};

        let snapshot = crate::analysis::waits::snapshot_with(POSTGRES);
        let mut query = snapshot.queries().iter().find(|q| q.plan.is_some()).unwrap().clone();
        query.text = "SELECT * FROM sys.objects".into();
        let roster = culprit_portable_roster::builtin_roster();
        let plans = culprit_model::CheckPlans::new(&roster);
        let application = |q: &crate::QueryStat| application_plans(std::slice::from_ref(q), plans).count();
        assert_eq!(application(&query), 1);
        query.plan = Some(crate::analysis::plan_fixture::for_owner(query.plan.as_ref().unwrap(), MSSQL));
        assert_eq!(application(&query), 0);
        query.text = "SELECT * FROM shop.orders".into();
        assert_eq!(application(&query), 1);
        let local = culprit_portable_roster::builtin_subset(&[POSTGRES]).unwrap();
        assert_eq!(application_plans(&[query], culprit_model::CheckPlans::new(&local)).count(), 0);
    }

    #[test]
    fn engine_built_links_require_one_matching_finding_from_the_plan_check() {
        use culprit_checks::views::advisor::engine_built_finding_links;
        use culprit_model::finding::{FindingCause, FindingRole, SubjectKind};
        let mut findings = report("mssql-demo.report.json").findings;
        findings.truncate(2);
        for finding in &mut findings {
            finding.subject.kind = SubjectKind::Table;
            finding.subject.name = "main.Orders".into();
            finding.facts.catalog_refs =
                vec![culprit_model::finding::CatalogObjectRef::Table { schema: "main".into(), table: "Orders".into() }];
            finding.facts.refine_role = Some(FindingRole::PlanInsights);
            finding.facts.cause = Some(FindingCause::AutomaticIndex);
        }
        assert_eq!(engine_built_finding_links(&findings)("main", "orders"), None);
        findings[1].facts.cause = Some(FindingCause::Sort);
        assert_eq!(engine_built_finding_links(&findings)("main", "orders").as_deref(), Some(findings[0].id.as_str()));
        assert_eq!(engine_built_finding_links(&findings)("archive", "orders"), None);
        findings[0].facts.refine_role = Some(FindingRole::MissingIndex);
        assert_eq!(engine_built_finding_links(&findings)("main", "orders"), None);
        findings[0].facts.refine_role = Some(FindingRole::PlanInsights);
        let owners = std::mem::take(&mut findings[0].facts.catalog_refs);
        assert_eq!(engine_built_finding_links(&findings)("main", "orders"), None);
        findings[0].facts.catalog_refs = owners;
        findings[0].subject.kind = SubjectKind::Query;
        assert_eq!(engine_built_finding_links(&findings)("main", "orders"), None);
    }

    #[test]
    fn refused_plan_advisor_matches_missing_plan() {
        let mut r = report("mssql-demo.report.json");
        let s = &mut r.snapshot;
        let queries = &mut s.workload.as_mut().unwrap().queries;
        let mut q = queries.iter().find(|q| q.plan.is_some()).unwrap().clone();
        q.last_seen = None;
        q.executions = q.executions.max(2.0);
        let plan = q.plan.as_mut().unwrap();
        *plan = crate::analysis::plan_fixture::for_owner(plan, culprit_portable_roster::engine_ids::SQLITE);
        *queries = vec![q];

        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let access = EngineAccess::admitted(roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap());
        let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
        assert!(crate::analysis::evidence::index_catalog_in(s, access).is_none());
        // Stored report admission is strict. Exercise the same advisor after admission
        // with a plan reader that can only resolve the root engine.
        assert!(crate::ResolvedReport::resolve(&r, &roster).is_err());
        let all = culprit_portable_roster::builtin_roster();
        let admitted = crate::ResolvedReport::resolve(&r, &all).unwrap();
        let refused = super::index_advice_with(&admitted, plans);
        r.snapshot.workload.as_mut().unwrap().queries[0].plan = None;
        let absent = index_advice_in(&crate::ResolvedReport::resolve(&r, &roster).unwrap());
        assert!(!absent.cleanups.is_empty() || !absent.candidates.is_empty());
        assert_eq!(serde_json::to_value(refused).unwrap(), serde_json::to_value(absent).unwrap());
    }

    #[test]
    fn foreign_key_candidates_list_statements_that_use_the_key() {
        let fk = culprit_model::catalog::ForeignKey {
            name: "fk_items_order".into(),
            schema: "shop".into(),
            table: "order_items".into(),
            columns: vec!["order_id".into()],
            ref_schema: "shop".into(),
            ref_table: "orders".into(),
            ref_columns: vec!["id".into()],
            delete_rule: None,
        };
        let uses = |text: &str| super::uses_foreign_key(culprit_portable_roster::engine_ids::POSTGRES, text, &fk);
        assert!(uses("SELECT * FROM order_items WHERE order_id = $1"));
        // A character of more than one byte just before a comparison (a statement's text is anyone's) reads, not panics.
        assert!(!uses("SELECT * FROM orders o, order_items i WHERE «i.x»= o.id AND note\u{a0}= 'é'"));
        assert!(uses("DELETE FROM orders o USING order_items i WHERE i.x = o.id"));
        assert!(uses("DELETE FROM orders WHERE id = $1"));
        assert!(!uses("SELECT * FROM order_items WHERE product_id = $1"));
        assert!(!uses("SELECT suborder_id FROM order_items"));
        assert!(!uses("SELECT id, order_id FROM order_items WHERE sku = $1"));
        // Neither a line break in front of FROM nor the key's name in a literal or a comment makes it a use.
        assert!(!uses("SELECT id, order_id\nFROM order_items\nWHERE sku = $1"));
        assert!(!uses("SELECT id FROM order_items WHERE note = 'order_id' /* order_id */"));
        assert!(!uses("SELECT 'sent from', order_id FROM order_items"));
        assert!(uses("SELECT id\nFROM order_items\nWHERE \"order_id\" = $1"));
        assert!(uses("SELECT i.id FROM orders o JOIN order_items i ON i.order_id = o.id"));
        assert!(uses("SELECT i.id FROM orders o JOIN order_items i ON o.id = i.parent"));
        assert!(!uses("CREATE INDEX culprit_tmp ON order_items (order_id)"));
        assert!(!uses("EXPLAIN (ANALYZE) SELECT * FROM order_items WHERE order_id = 1"));
        // MS-6: a statement that counts both tables, each on its own, goes through no key.
        assert!(!uses(
            "SELECT $1||(SELECT count(*) FROM orders)||$2||(SELECT count(*) FROM order_items)||$3||(SELECT count(*) FROM products)"
        ));
        assert!(!uses("SELECT count(*) FROM order_items i WHERE i.quantity = (SELECT max(o.total) FROM orders o)"));
    }

    use super::{EngineAccess, index_advice_in};
    use std::collections::HashSet;

    fn engine_built<'a>(
        snapshot: &'a crate::SnapshotDraft,
        profile: &culprit_model::Profile,
        plans: culprit_model::CheckPlans<'_>,
    ) -> Vec<
        culprit_checks::views::advisor::EngineBuiltGroup<
            'a,
            culprit_portable_roster::BuiltinPlan,
            crate::QueryCosts,
            crate::PlanVariant,
            crate::WaitStat,
        >,
    > {
        use culprit_checks::views::advisor::{application_plans, group_engine_built};
        group_engine_built(
            &snapshot.server,
            profile.grammar(),
            &snapshot.tables,
            application_plans(snapshot.queries(), plans).map(|(query, plan)| (query, plan.wire())),
        )
    }
    use crate::Report;
    use culprit_model::reports::advice::{CandidateSource, IndexCandidate};

    fn report(name: &str) -> Report {
        let text =
            std::fs::read_to_string(format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).expect("fixture");
        serde_json::from_str(&text).expect("report")
    }

    #[test]
    fn advice_matches_the_findings_on_every_demo() {
        for name in ["mssql-demo.report.json", "pg-demo.report.json", "mysql-demo.report.json"] {
            let r = report(name);
            let advice = {
                let report: &crate::Report = &r;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
            };
            let ids: HashSet<&str> = r.findings.iter().map(|f| f.id.as_str()).collect();
            for c in &advice.candidates {
                assert!(
                    c.sql.is_some() || c.widens.is_some(),
                    "{name}: every candidate has DDL or names the index to widen"
                );
                if let Some(id) = &c.finding_id {
                    assert!(ids.contains(id.as_str()), "{name}: candidate links to a real finding");
                }
            }
            let mut reviewed = HashSet::new();
            for cleanup in &advice.cleanups {
                assert!(reviewed.insert((&cleanup.schema, &cleanup.table, &cleanup.index)), "{name}: repeated cleanup");
                if let Some(id) = &cleanup.finding_id {
                    assert!(ids.contains(id.as_str()), "{name}: cleanup links to a real finding");
                }
            }
            assert!(
                advice
                    .cleanups
                    .windows(2)
                    .all(|pair| { pair[0].size_bytes.unwrap_or(0.0) >= pair[1].size_bytes.unwrap_or(0.0) })
            );
            for w in advice.candidates.windows(2) {
                assert!(
                    w[0].db_time_share.unwrap_or(0.0) >= w[1].db_time_share.unwrap_or(0.0),
                    "{name}: ordered by DB time"
                );
            }
            assert!(!advice.candidates.is_empty() || !advice.cleanups.is_empty(), "{name}: the demos have index work");
        }
    }

    #[test]
    fn dropped_tables_and_stopped_queries_get_no_new_index() {
        let mut r = report("mssql-demo.report.json");
        let before = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
        };
        let first = before.candidates.first().expect("a candidate").clone();
        // Missing current catalog ownership excludes table-only advice before candidate lifecycle pruning.
        r.snapshot
            .tables
            .retain(|t| !(t.schema.eq_ignore_ascii_case(&first.schema) && t.name.eq_ignore_ascii_case(&first.table)));
        let after = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
        };
        assert!(after.candidates.iter().all(|c| !(c.schema == first.schema && c.table == first.table)));
        assert!(after.tables.iter().all(|table| !(table.schema == first.schema && table.table == first.table)));

        // Every query behind a candidate stopped running: left out too.
        let mut r = report("mssql-demo.report.json");
        let advice = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
        };
        let with_finding =
            advice.candidates.iter().find(|c| c.finding_id.is_some()).expect("a linked candidate").clone();
        let id = with_finding.finding_id.clone().unwrap();
        for f in r.findings.iter_mut().filter(|f| *f.id == *id) {
            f.inactive = true;
        }
        let after = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
        };
        assert!(after.candidates.iter().all(|c| c.finding_id.as_deref() != Some(id.as_str())));
    }

    fn advice_for(report: &Report) -> culprit_model::reports::advice::IndexAdvice {
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
    }

    #[test]
    fn foreign_key_advice_keeps_only_the_longest_unserved_lookup_on_a_root_table() {
        let mut r = report("pg-demo.report.json");
        r.snapshot.workload = None;
        r.findings.clear();
        let short = r
            .snapshot
            .foreign_keys
            .iter()
            .find(|key| key.table == "order_items" && key.columns == ["order_id"])
            .unwrap()
            .clone();
        let mut long = short.clone();
        long.name = "order_items_order_and_product".into();
        long.columns.push("product_id".into());
        long.ref_columns.push("product_id".into());
        let keys = |report: &Report| {
            advice_for(report)
                .candidates
                .into_iter()
                .filter(|candidate| candidate.source == CandidateSource::ForeignKey && candidate.table == "order_items")
                .map(|candidate| candidate.keys)
                .collect::<Vec<_>>()
        };
        r.snapshot.foreign_keys = vec![short.clone()];
        assert_eq!(keys(&r), [short.columns]);
        r.snapshot.foreign_keys.push(long.clone());
        for _ in 0..2 {
            let findings = crate::analysis::indexes::unindexed_fk(&r.snapshot);
            assert!(findings.iter().any(|finding| Some(&finding.id)
                == culprit_checks::indexes::foreign_keys::unindexed_fk_finding_id(&long).as_ref()));
            assert_eq!(keys(&r), [long.columns.clone()]);
            r.snapshot.foreign_keys.reverse();
        }
        let child = r.snapshot.tables.iter_mut().find(|table| table.name == long.table).unwrap();
        child.partition_of = Some("public.all_items".into());
        assert!(keys(&r).is_empty());
    }

    #[test]
    fn ambiguous_table_observations_cannot_authorize_advisor_changes_in_either_order() {
        let mut r = report("mssql-demo.report.json");
        let before = advice_for(&r);
        let target = before.candidates.first().expect("a candidate");
        let matches = |schema: &str, table: &str| schema == target.schema && table == target.table;
        let mut duplicate = r.snapshot.tables.iter().find(|row| matches(&row.schema, &row.name)).unwrap().clone();
        duplicate.rows = Some(1.0);
        r.snapshot.tables.push(duplicate);
        for _ in 0..2 {
            let after = advice_for(&r);
            assert!(after.candidates.iter().all(|c| !matches(&c.schema, &c.table)));
            assert!(after.tables.iter().all(|row| !matches(&row.schema, &row.table)));
            assert!(after.cleanups.iter().all(|row| !matches(&row.schema, &row.table)));
            for other in before.candidates.iter().filter(|c| !matches(&c.schema, &c.table)) {
                assert!(after.candidates.iter().any(|c| c.schema == other.schema && c.table == other.table));
            }
            r.snapshot.tables.reverse();
        }
    }

    #[test]
    fn only_a_single_typed_table_can_authorize_advice_when_display_names_collide() {
        use culprit_model::finding::CatalogObjectRef;
        let mut r = report("mysql-demo.report.json");
        r.findings.retain(|f| f.id == "scan-heavy:shop.orders");
        assert_eq!(r.findings.len(), 1);
        let label = "shop.eu.orders";
        r.findings[0].id = culprit_model::FindingId::parse(&format!("scan-heavy:{label}")).unwrap();
        r.findings[0].subject.name = label.into();
        r.snapshot.pressure.as_mut().unwrap().uptime_hours = Some(24.0);
        let mut observed = r.snapshot.tables.iter().find(|row| row.name == "orders").unwrap().clone();
        observed.schema = "shop.eu".into();
        observed.rows = Some(100_000.0);
        observed.seq_scans = Some(100.0);
        observed.seq_rows_read = Some(8_000_000.0);
        let mut other = observed.clone();
        other.schema = "shop".into();
        other.name = "eu.orders".into();
        let owner =
            |row: &crate::TableStat| CatalogObjectRef::Table { schema: row.schema.clone(), table: row.name.clone() };
        r.snapshot.tables = vec![other.clone(), observed.clone()];
        for _ in 0..2 {
            r.findings[0].facts.catalog_refs = vec![owner(&observed)];
            let advice = advice_for(&r);
            assert_eq!(advice.tables.len(), 1, "one table observation must produce exactly one recommendation");
            assert_eq!(advice.tables[0].schema, observed.schema);
            assert_eq!(advice.tables[0].table, observed.name);
            for owners in [Vec::new(), vec![owner(&other), owner(&observed)]] {
                r.findings[0].facts.catalog_refs = owners;
                assert!(advice_for(&r).tables.is_empty(), "an absent or ambiguous owner cannot authorize advice");
            }
            r.snapshot.tables.reverse();
        }
    }

    #[test]
    fn scan_advice_needs_a_matching_finding_and_observations_before_publishing_a_rate() {
        use culprit_model::reports::advice::TableAdviceKind;
        let mut r = report("mysql-demo.report.json");
        let primary = r.snapshot.indexes.iter_mut().find(|i| i.table == "orders" && i.is_primary_key).unwrap();
        primary.writes = Some(120.0);
        let table = r.snapshot.tables.iter_mut().find(|row| row.name == "orders").unwrap();
        table.inserts = Some(500.0);
        table.rows = Some(100_000.0);
        table.seq_scans = Some(100.0);
        table.seq_rows_read = Some(8_000_000.0);
        let server_started = r.snapshot.server.started_at.clone();
        let digests_started = r.snapshot.workload.as_ref().unwrap().window_start.clone();
        assert_ne!(digests_started, server_started);
        for (hours, counted_since, scans, writes) in [
            (1.0, &server_started, None, None),
            (19.0, &server_started, None, None),
            (20.0, &server_started, Some(96.0), Some(144.0)),
            // The digests started over after the server did, and the counters of the tables may have done so too.
            (20.0, &digests_started, None, None),
        ] {
            r.snapshot.workload.as_mut().unwrap().window_start = counted_since.clone();
            r.snapshot.pressure.as_mut().unwrap().uptime_hours = Some(hours);
            let advice = advice_for(&r);
            let row = advice.tables.iter().find(|row| row.kind == TableAdviceKind::ScanHeavy).unwrap();
            assert_eq!(row.finding_id.as_deref(), Some("scan-heavy:shop.orders"));
            assert_eq!(row.full_scans_per_day, scans);
            assert_eq!(row.writes_per_day, writes);
            assert_eq!(row.rows_scanned_per_day, scans.map(|n| n * 100_000.0));
        }
        r.snapshot.pressure.as_mut().unwrap().uptime_hours = Some(0.5);
        assert!(advice_for(&r).tables.is_empty());
        r.snapshot.pressure.as_mut().unwrap().uptime_hours = Some(24.0);
        let finding = r.findings.iter_mut().find(|f| f.id == "scan-heavy:shop.orders").unwrap();
        finding.subject.name = "another_schema.orders".into();
        assert!(advice_for(&r).tables.is_empty());
    }

    #[test]
    fn table_upkeep_uses_only_maintained_secondary_indexes_and_non_hot_updates() {
        use culprit_model::finding::FindingRole;
        use culprit_model::reports::advice::TableAdviceKind;
        let mut r = report("pg-demo.report.json");
        let finding = r.findings.iter_mut().find(|f| f.subject.name == "public.orders").unwrap();
        finding.facts.refine_role = Some(FindingRole::OverIndexed);
        finding.facts.catalog_refs =
            vec![culprit_model::finding::CatalogObjectRef::Table { schema: "public".into(), table: "orders".into() }];
        let s = &mut r.snapshot;
        s.pressure.as_mut().unwrap().uptime_hours = Some(24.0);
        let table = s.tables.iter_mut().find(|row| row.name == "orders").unwrap();
        table.inserts = Some(40_000.0);
        table.updates = Some(20_000.0);
        table.deletes = None;
        table.storage.as_mut().unwrap().hot_updates = Some(10_000.0);
        let mut secondary = s.indexes.iter().find(|i| i.name == "orders_status_idx").unwrap().clone();
        s.indexes.retain(|i| i.table != "orders" || i.is_primary_key);
        for ordinal in 1..=7 {
            secondary.name = format!("orders_status_{ordinal}");
            s.indexes.push(secondary.clone());
        }
        let advice = advice_for(&r);
        let row = advice.tables.iter().find(|row| row.kind == TableAdviceKind::OverIndexed).unwrap();
        assert_eq!(row.indexes, Some(7.0));
        assert_eq!(row.writes_per_day, Some(50_000.0));

        let orders = r.snapshot.tables.iter_mut().find(|row| row.name == "orders").unwrap();
        orders.storage.as_mut().unwrap().hot_updates = Some(10_001.0);
        assert!(advice_for(&r).tables.is_empty());
        let orders = r.snapshot.tables.iter_mut().find(|row| row.name == "orders").unwrap();
        orders.storage.as_mut().unwrap().hot_updates = Some(0.0);
        r.snapshot.indexes.last_mut().unwrap().maintained = Some(false);
        assert!(advice_for(&r).tables.is_empty());
    }

    #[test]
    fn a_foreign_optimizer_request_cannot_change_postgres_advice() {
        let mut postgres = report("pg-demo.report.json");
        let before = advice_for(&postgres);
        let mut request = report("mssql-demo.report.json").snapshot.missing_indexes.remove(0);
        request.schema = "public".into();
        request.table = "orders".into();
        request.query_hashes.clear();
        postgres.snapshot.missing_indexes.push(request);
        assert_eq!(advice_for(&postgres).candidates, before.candidates);
    }

    #[test]
    fn only_a_valid_same_key_request_can_revive_historical_optimizer_advice() {
        let mut snapshot = report("mssql-demo.report.json").snapshot;
        let request = snapshot.missing_indexes.iter_mut().find(|row| row.table == "order_items").unwrap();
        let recent = request.clone();
        request.last_used = Some("2026-08-01T09:00:00Z".into());
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let id = "missing-index:shop.order_items(order_id)";
        for (seeks, active) in [(f64::MAX, false), (4.0, true)] {
            let mut input = snapshot.clone();
            input.missing_indexes.push(culprit_model::catalog::MissingIndex { seeks, ..recent.clone() });
            let analyzed = crate::analysis::analyze_admitted(input, &[], &roster, owner).unwrap();
            let finding = analyzed.findings.iter().find(|f| f.id == id).unwrap();
            assert_eq!(finding.is_actionable(), active);
            assert_eq!(finding.fix.as_ref().and_then(|fix| fix.sql.as_ref()).is_some(), active);
            assert_eq!(
                advice_for(&analyzed).candidates.iter().any(|entry| entry.finding_id.as_deref() == Some(id)),
                active
            );
        }
    }

    #[test]
    fn live_optimizer_links_require_one_matching_table_and_the_original_request_keys() {
        use culprit_model::finding::CatalogObjectRef;
        use culprit_portable_roster::engine_ids::MSSQL;

        let roster = culprit_portable_roster::builtin_subset(&[MSSQL]).unwrap();
        let owner = roster.require(&MSSQL).unwrap();
        let snapshot = crate::analysis::waits::snapshot_with(MSSQL);
        let mut report = crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
        let finding_id = "missing-index:shop.orders(shipped_at)";
        let link = |report: &Report| {
            advice_for(report)
                .candidates
                .into_iter()
                .find(|entry| {
                    entry.source == CandidateSource::Optimizer && entry.schema == "shop" && entry.table == "orders"
                })
                .expect("the optimizer request remains present")
                .finding_id
        };
        let row = report.findings.iter().position(|finding| finding.id == finding_id).unwrap();
        let orders = CatalogObjectRef::Table { schema: "shop".into(), table: "orders".into() };
        let other = CatalogObjectRef::Table { schema: "archive".into(), table: "orders".into() };
        assert_eq!(report.findings[row].facts.catalog_refs.as_slice(), std::slice::from_ref(&orders));
        assert_eq!(link(&report).as_deref(), Some(finding_id));
        for references in
            [vec![], vec![other.clone()], vec![orders.clone(), other.clone()], vec![other, orders.clone()]]
        {
            report.findings[row].facts.catalog_refs = references;
            assert_eq!(link(&report), None);
        }
        report.findings[row].facts.catalog_refs = vec![orders];
        report.findings[row].facts.index_keys = vec!["created_at".into()];
        assert_eq!(link(&report), None);
    }

    #[test]
    fn optimizer_advice_preserves_the_selected_index_when_catalog_casing_differs() {
        let mut report = report("mssql-demo.report.json");
        let index = report.snapshot.indexes.iter_mut().find(|index| index.name == "ix_orders_channel").unwrap();
        index.schema = "SHOP".into();
        index.columns = vec!["shipped_at".into(), "created_at DESC".into()];
        index.include = vec!["customer_id".into()];
        let advice = advice_for(&report);
        let rebuilt = advice
            .candidates
            .iter()
            .find(|entry| {
                entry.source == CandidateSource::Optimizer && entry.widens.as_deref() == Some("ix_orders_channel")
            })
            .expect("the selected definition should be widened");
        assert!(rebuilt.sql.is_some());
        assert_eq!(rebuilt.keys, ["shipped_at", "created_at"]);
        assert_eq!(rebuilt.include, ["customer_id", "total"]);
        assert_eq!(rebuilt.finding_id.as_deref(), Some("missing-index:shop.orders(shipped_at)"));

        // The same evidence still warrants an index candidate. Altering the
        // existing definition requires the selected engine's policy.
        let roster = culprit_portable_roster::builtin_roster();
        let no_policies = culprit_check_kit::engine_policy::AnalysisPolicies::default();
        let source = crate::ResolvedReport::resolve(&report, &roster).unwrap().with_policies(&no_policies);
        let custom = index_advice_in(&source);
        let candidate = custom
            .candidates
            .iter()
            .find(|row| row.finding_id == rebuilt.finding_id)
            .expect("the optimizer request remains present");
        assert!(candidate.widens.is_none());
    }

    #[test]
    fn sql_server_candidates_carry_their_queries_and_requests() {
        let report = report("mssql-demo.report.json");
        let advice = advice_for(&report);
        let optimizer: Vec<&IndexCandidate> =
            advice.candidates.iter().filter(|c| c.source == CandidateSource::Optimizer).collect();
        assert!(!optimizer.is_empty());
        assert!(optimizer.iter().all(|c| !c.requests.is_empty()));
        for candidate in optimizer {
            let id = candidate.finding_id.as_deref().expect("an optimizer finding");
            let finding = report.findings.iter().find(|f| f.id == id).unwrap();
            assert_eq!(candidate.sql.as_ref(), finding.fix.as_ref().and_then(|fix| fix.sql.as_ref()));
            assert_eq!(candidate.lookups, Some(candidate.requests.iter().map(|request| request.lookups).sum()));
        }
        assert!(advice.notes.is_empty() || advice.notes.iter().all(|n| !n.contains("PostgreSQL")));
    }

    #[test]
    fn advisor_resolves_qualified_engine_built_tables_structured_filters_and_yugabyte_invalid_indexes() {
        let mut r = report("yugabyte-demo.report.json");
        r.snapshot.taken_at = "2026-10-25T12:00:00Z".into();
        let source = r
            .snapshot
            .sources
            .iter_mut()
            .find(|source| source.source == culprit_yugabyte_knowledge::scan_sources::INDEX_USAGE.name)
            .unwrap();
        source.state = culprit_model::coverage::SourceState::Collected;
        source.reason = None;
        let mut invalid =
            r.snapshot.indexes.iter().find(|index| index.table == "orders" && !index.is_primary_key).unwrap().clone();
        invalid.name = "idx_orders_unfinished_build".into();
        invalid.columns = vec!["status".into()];
        invalid.definition = None;
        invalid.native =
            Some(crate::NativeIndexFacts::from(culprit_yugabyte_knowledge::catalog_scan::DocdbIndex::default()));
        invalid.is_disabled = true;
        invalid.state = Some(culprit_model::IndexState::Invalid);
        invalid.maintained = Some(true);
        invalid.size_bytes = Some(8.0 * 1024.0 * 1024.0);
        invalid.counters_since = Some("2026-10-01T12:00:00Z".into());
        r.snapshot.indexes.push(invalid);
        r.snapshot.set_index_usage_scope(Some(culprit_model::catalog::IndexUsageScope::ObservedMembers));
        r.snapshot.server.missing.retain(|missing| missing.capability != culprit_model::Capability::IndexUsage);
        r.snapshot.server.capabilities.push(culprit_model::Capability::IndexUsage);
        assert!(
            !advice_for(&r).cleanups.iter().any(|c| c.index == "idx_orders_unfinished_build"),
            "an epoch without observed counters does not establish a week of evidence"
        );
        r.snapshot.indexes.last_mut().unwrap().reads = Some(0.0);
        let advice = advice_for(&r);
        assert!(
            advice.cleanups.iter().any(|c| c.index == "idx_orders_unfinished_build"),
            "YugabyteDB invalid indexes share IndexState::Invalid cleanup with PostgreSQL"
        );
        r.snapshot.indexes.last_mut().unwrap().state = Some(culprit_model::IndexState::MaybeBuilding);
        assert!(
            !advice_for(&r).cleanups.iter().any(|c| c.index == "idx_orders_unfinished_build"),
            "one node doesn't list the builds of the others, so nobody is told to drop it"
        );

        // Two schemas sharing a table name must not bind an unqualified engine-built plan object arbitrarily.
        let mut ambiguous = r.snapshot.clone();
        let mut duplicate = ambiguous.tables.iter().find(|t| t.name == "orders").unwrap().clone();
        duplicate.schema = "archive".into();
        ambiguous.tables.push(duplicate);
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&ambiguous.server.engine).unwrap();
        let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
        let mut plan = culprit_plans::read_plan_in(
            "QUERY PLAN\n`--SCAN orders",
            culprit_plans::PlanSource::Detect,
            true,
            crate::analysis::plan_presentation::scope(&roster),
            |_, _| {},
        )
        .unwrap();
        crate::analysis::plan_fixture::edit(&mut plan, |plan| {
            plan.root.facts.automatic_index = Some(culprit_model::plan::facts::PlanAutomaticIndex {
                on_catalog_table: Some(true),
                columns: vec!["customer_id".into()],
            });
            plan.root.names.relation = Some(culprit_model::PlanRelationName {
                catalog: None,
                schema: None,
                relation: culprit_model::SqlIdent::new("orders").unwrap(),
            });
        });
        assert!(plans.plan_view(&plan).unwrap().is_some());
        ambiguous.workload.as_mut().unwrap().queries[0].plan = Some(plan.clone());
        assert!(
            engine_built(&ambiguous, owner.spec(), plans).is_empty(),
            "ambiguous unqualified table names across schemas must not guess the first schema"
        );
        // Qualifying the object selects the exact schema.
        crate::analysis::plan_fixture::edit(&mut plan, |plan| {
            plan.root.names.relation.as_mut().unwrap().schema = Some(culprit_model::SqlIdent::new("archive").unwrap())
        });
        ambiguous.workload.as_mut().unwrap().queries[0].plan = Some(plan);
        let resolved = engine_built(&ambiguous, owner.spec(), plans);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].schema, "archive");
        let mut foreign = ambiguous.clone();
        crate::analysis::plan_fixture::edit(
            foreign.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap(),
            |plan| {
                plan.root.names.relation.as_mut().unwrap().catalog =
                    Some(culprit_model::SqlIdent::new("other_database").unwrap());
            },
        );
        assert!(engine_built(&foreign, owner.spec(), plans).is_empty());
        let mut duplicate =
            ambiguous.tables.iter().find(|t| t.name == "orders" && t.schema == "archive").unwrap().clone();
        duplicate.rows = Some(1.0);
        ambiguous.tables.push(duplicate);
        assert!(engine_built(&ambiguous, owner.spec(), plans).is_empty());
    }
}
