//! The index advisor: one consolidated plan per database, built from a report with the same logic as the index checks
//! (so the advisor and the findings never disagree).

use std::collections::HashSet;

use crate::{QueryStat, Report, SnapshotDraft as Snapshot};
use culprit_checks::views::advisor::{
    self as portable, AdvisorNotesInput, EngineBuiltCandidateInput, EngineBuiltGroup, ForeignKeyCandidateInput,
    PlanScanCandidateInput, PruneCandidatesContext, tables::TableActivity,
};
use culprit_model::finding::SubjectKind;
use culprit_model::reports::advice::IndexAdvice;
use culprit_model::{Capability, Profile};
use culprit_model::{FindingId, engine_access::EngineAccess};

use crate::analysis::indexes::{
    IndexCatalogRows, diagnosis, filtered_scan_finding_id, unindexed_fk_finding_id, writes_per_day,
};
use crate::analysis::support::*;

/// Every index the application's statements make the engine build for itself, by table and keys.
fn engine_built<'a>(
    s: &'a Snapshot,
    profile: &Profile,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<
    EngineBuiltGroup<'a, culprit_portable_roster::BuiltinPlan, crate::QueryCosts, crate::PlanVariant, crate::WaitStat>,
> {
    let tables: Vec<(&str, &str)> = s.tables.iter().map(|t| (t.schema.as_str(), t.name.as_str())).collect();
    let hints = app_queries_with_profile(s, profile).filter_map(|q| {
        let plan = check_query_plan(q, plans).map(|p| p.wire())?;
        Some((q, culprit_plans::insights::engine_built_indexes(plan)))
    });
    portable::group_engine_built(&tables, hints)
}

struct AdvisorScope<'a> {
    report: &'a Report,
    snapshot: &'a Snapshot,
    catalog: IndexCatalogRows<'a>,
    ids: HashSet<&'a FindingId>,
    profile: &'a Profile,
    engine: EngineAccess,
}

impl<'a> AdvisorScope<'a> {
    fn new(report: &'a Report, profile: &'a Profile, engine: EngineAccess) -> Self {
        let ids = report.findings.iter().map(|f| &f.id).collect();
        Self {
            report,
            snapshot: &report.snapshot,
            catalog: IndexCatalogRows::from_snapshot(&report.snapshot),
            ids,
            profile,
            engine,
        }
    }

    fn create_index(&self, schema: &str, table: &str, keys: &[String]) -> Option<culprit_model::SuggestedSql> {
        let online = if supports_online_index_in(self.snapshot, self.profile) {
            culprit_model::dialect::grammar::Online::Yes
        } else {
            culprit_model::dialect::grammar::Online::No
        };
        self.catalog.target(schema, table).create_index(self.profile, online, keys, &[], None).map(Into::into)
    }

    fn write_cost(&self, schema: &str, table: &str) -> Option<String> {
        crate::analysis::indexes::write_cost_in(self.snapshot, self.engine, schema, table)
    }

    fn link(&self, id: Option<FindingId>) -> Option<String> {
        let id = id?;
        self.ids.contains(&id).then(|| id.into_string())
    }
}

pub fn index_advice_in(
    report: &Report,
    engine: EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> culprit_model::error::Result<IndexAdvice> {
    engine.require_owner(report.snapshot.server.engine.clone())?;
    Ok(index_advice_with(report, engine.profile(), engine, plans))
}

fn index_advice_with(
    report: &Report,
    profile: &Profile,
    engine: EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> IndexAdvice {
    let s = &report.snapshot;
    if let Some(reason) = crate::analysis::evidence::index_catalog_in(s, engine) {
        return portable::catalog_incomplete(s.connection.clone(), s.server.engine.clone(), s.taken_at.clone(), reason);
    }
    let scope = AdvisorScope::new(report, profile, engine);
    let mut candidates = crate::native_spec(engine.resolved()).optimizer_candidates(s, engine, plans, &scope.ids);
    let plans = Some(plans);

    let plan_scans = collect_plan_scan_inputs(&scope, plans);
    portable::merge_plan_scan_candidates(&mut candidates, plan_scans);

    let engine_built_inputs = collect_engine_built_inputs(&scope, plans);
    portable::merge_engine_built_candidates(&mut candidates, engine_built_inputs, scope.profile.label());

    let fk_inputs = collect_foreign_key_inputs(&scope, plans);
    let is_query_history = |id: &str| {
        s.workload.as_ref().and_then(|w| w.query(id)).is_some_and(|q| crate::analysis::query_is_history(s, q))
    };
    let recompute_share = |ids: &[&str]| {
        let all: Vec<&QueryStat> = ids.iter().filter_map(|id| s.workload.as_ref()?.query(id)).collect();
        query_impact(s, &all).map(|i| i.share)
    };
    portable::merge_foreign_key_candidates(&mut candidates, fk_inputs, &is_query_history, &recompute_share);

    let tables: Vec<(&str, &str)> = s.tables.iter().map(|t| (t.schema.as_str(), t.name.as_str())).collect();
    let inactive: HashSet<&str> = report.findings.iter().filter(|f| f.inactive).map(|f| f.id.as_str()).collect();
    let is_finding_actionable = |id: &str| report.findings.iter().find(|f| f.id == id).map(|f| f.is_actionable());
    let work_is_material = |ids: &[&str]| {
        let measured: Vec<_> = ids.iter().filter_map(|id| s.workload.as_ref()?.query(id)).collect();
        index_work_is_material(s, &measured)
    };
    let skipped = portable::prune_and_rank_candidates(
        &PruneCandidatesContext {
            profile: scope.profile,
            database: &s.server.database,
            tables: &tables,
            inactive_findings: &inactive,
            is_finding_actionable: &is_finding_actionable,
            is_query_stopped: &is_query_history,
            share_of_queries: &recompute_share,
            work_is_material: &work_is_material,
        },
        &mut candidates,
    );

    let catalog = diagnosis::catalog_review(s, profile);
    let reading = diagnosis::counter_reading(s, engine);
    let since = reading.period.say();
    let cleanups = portable::cleanup::index_cleanups(
        &catalog,
        &s.server,
        &since,
        &candidates,
        |schema, table| scope.catalog.table(schema, table).and_then(|row| row.kind.as_deref()),
        |position, kind| scope.link(diagnosis::catalog_finding_id(&s.indexes[position], kind)),
    );
    let tables = s.tables.iter().filter(|t| t.partition_of.is_none()).map(|table| TableActivity {
        table,
        seq_scans: table.seq_scans,
        seq_rows_read: table.seq_rows_read,
        is_heap: table.is_heap,
        forwarded_fetches: table.forwarded_fetches,
        row_writes: culprit_check_kit::index_findings::table_row_writes(table.inserts, table.updates, table.deletes),
    });
    let table_advice =
        portable::tables::table_advice(&catalog, tables, &report.findings, s.workload.as_ref(), reading, &since);
    let notes = collect_advisor_notes(&scope, &catalog, skipped, plans);

    IndexAdvice {
        connection: s.connection.clone(),
        engine: Some(s.server.engine.clone()),
        taken_at: s.taken_at.clone(),
        counters: if s.server.has(Capability::IndexUsage) { since } else { String::new() },
        candidates,
        cleanups,
        tables: table_advice,
        notes,
    }
}

fn collect_plan_scan_inputs(
    scope: &AdvisorScope<'_>,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<PlanScanCandidateInput> {
    let s = scope.snapshot;
    let report = scope.report;
    crate::analysis::indexes::scan_groups_in(s, scope.engine, plans)
        .into_iter()
        .filter_map(|g| {
            let group_queries = diagnosis::native_queries(s, g.positions())?;
            let finding_id = scope.link(filtered_scan_finding_id(&g));
            let absorbed_by_finding_id = if finding_id.is_none() {
                report
                    .findings
                    .iter()
                    .find(|f| {
                        f.facts.refine_role == Some(culprit_model::finding::FindingRole::MissingIndex)
                            && g.queries.iter().all(|scan| {
                                f.queries.iter().any(|r| r.id == scan.query_id && r.plan_node == Some(scan.node.id))
                            })
                    })
                    .map(|f| f.id.to_string())
            } else {
                None
            };
            let disabled = crate::analysis::indexes::disabled_leading_index(s, &g).map(|(_, index)| index);
            let sql = match disabled {
                Some(i) => crate::analysis::indexes::widen_fix_in(s, scope.engine, i, &[]).sql,
                None => scope.create_index(&g.schema, &g.table, &g.keys),
            };
            let row_basis = g.row_basis(s.table(&g.schema, &g.table).and_then(|table| table.rows));
            let db_time_share = query_impact(s, &group_queries).map(|i| i.share);
            let queries = group_queries.iter().map(|q| portable::advice_query(s.workload.as_ref(), q)).collect();
            let table_rows = scope.catalog.rows(&g.schema, &g.table);
            let writes = writes_per_day(s, &g.schema, &g.table);
            let write_cost = scope.write_cost(&g.schema, &g.table);
            Some(PlanScanCandidateInput {
                schema: g.schema,
                table: g.table,
                keys: g.keys,
                predicate: g.predicate,
                row_basis,
                sql,
                filter: disabled.and_then(|i| i.filter.clone()),
                widens: disabled.map(|i| i.name.clone()),
                queries,
                db_time_share,
                table_rows,
                writes_per_day: writes,
                write_cost,
                finding_id,
                absorbed_by_finding_id,
            })
        })
        .collect()
}

fn collect_engine_built_inputs(
    scope: &AdvisorScope<'_>,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<EngineBuiltCandidateInput> {
    let s = scope.snapshot;
    let links = portable::engine_built_finding_links(&scope.report.findings);
    engine_built(s, scope.profile, plans)
        .into_iter()
        .filter(|g| {
            !g.keys.is_empty()
                && crate::analysis::indexes::leading_index(s, &g.schema, &g.table, &g.keys, &g.keys).is_none()
        })
        .map(|g| {
            let db_time_share = query_impact(s, &g.queries).map(|i| i.share);
            let sql = scope.create_index(&g.schema, &g.table, &g.keys);
            let table_rows = scope.catalog.rows(&g.schema, &g.table);
            let writes = writes_per_day(s, &g.schema, &g.table);
            let write_cost = scope.write_cost(&g.schema, &g.table);
            let finding_id = links(&g.plan_table);
            let queries = g.queries.iter().map(|q| portable::advice_query(s.workload.as_ref(), q)).collect();
            EngineBuiltCandidateInput {
                schema: g.schema,
                table: g.table,
                keys: g.keys,
                queries,
                db_time_share,
                sql,
                table_rows,
                writes_per_day: writes,
                write_cost,
                finding_id,
            }
        })
        .collect()
}

fn collect_foreign_key_inputs(
    scope: &AdvisorScope<'_>,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<ForeignKeyCandidateInput> {
    let s = scope.snapshot;
    culprit_check_kit::index_findings::enforced_foreign_keys(&s.foreign_keys, &s.constraints)
        .filter_map(|fk| {
            let rows = scope.catalog.rows(&fk.schema, &fk.table).unwrap_or(0.0);
            if rows < crate::analysis::indexes::FK_OWN_FINDING_ROWS || crate::analysis::indexes::fk_is_indexed(s, fk) {
                return None;
            }
            let through_key = plans.map_or_else(Vec::new, |plans| {
                crate::analysis::indexes::through_foreign_key_in(s, fk, scope.engine, plans)
            });
            let statement = |read: &culprit_checks::indexes::foreign_keys::KeyRead| {
                s.queries().get(read.position).map(|q| portable::advice_query(s.workload.as_ref(), q))
            };
            let slowed = through_key.iter().filter(|read| read.plan_reads_child).filter_map(statement).collect();
            Some(ForeignKeyCandidateInput {
                schema: fk.schema.clone(),
                table: fk.table.clone(),
                columns: fk.columns.clone(),
                ref_table: fk.ref_table.clone(),
                rows,
                slowed,
                through_key: through_key.iter().filter_map(statement).collect(),
                parent_never_deletes_note: crate::analysis::indexes::parent_never_deletes_in(s, fk, scope.engine),
                sql: scope.create_index(&fk.schema, &fk.table, &fk.columns),
                writes_per_day: writes_per_day(s, &fk.schema, &fk.table),
                write_cost: scope.write_cost(&fk.schema, &fk.table),
                finding_id: scope.link(unindexed_fk_finding_id(fk)),
            })
        })
        .collect()
}

fn collect_advisor_notes(
    scope: &AdvisorScope<'_>,
    catalog: &culprit_checks::indexes::catalog::CatalogReview<'_>,
    skipped: usize,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<String> {
    let s = scope.snapshot;
    let report = scope.report;
    let profile = scope.profile;
    let source_notes: Vec<String> = profile
        .server_policy(&s.server)
        .ok()
        .and_then(|policy| profile.index_advice_sources(policy, s.workload.is_some()))
        .into_iter()
        .collect();
    let mut rewrite_query_ids = Vec::new();
    for q in app_queries_with_profile(s, scope.profile).filter(|q| !crate::analysis::query_is_history(s, q)) {
        let Some(input) = check_query_plan(q, plans) else { continue };
        if crate::analysis::queries::late_filter_rewrite_in(s, q, input, Some(scope.engine)).is_some() {
            rewrite_query_ids.push(q.id.as_str());
        }
    }
    let small_foreign_keys = report
        .findings
        .iter()
        .find(|f| {
            f.facts.refine_role == Some(culprit_model::finding::FindingRole::UnindexedForeignKey)
                && f.subject.kind == SubjectKind::Database
        })
        .map(|f| {
            let threshold = crate::analysis::indexes::FK_OWN_FINDING_ROWS;
            let small = catalog.small_unindexed_key_count(
                culprit_check_kit::index_findings::enforced_foreign_keys(&s.foreign_keys, &s.constraints),
                |key| {
                    crate::analysis::evidence::index_catalog_for_table_in(s, &key.schema, &key.table, scope.engine)
                        .is_none()
                },
                |key| s.table(&key.schema, &key.table).map(|row| (row.partition_of.is_some(), row.rows)),
            );
            (small, threshold, f.title.as_str())
        });
    portable::collect_notes(
        catalog,
        AdvisorNotesInput {
            source_notes,
            rewrite_query_ids,
            has_index_usage: s.server.has(Capability::IndexUsage),
            counters_may_be_reset: crate::analysis::support::counters_may_be_reset_in(s, scope.profile),
            has_query_plans: s.server.has(Capability::QueryPlans),
            small_foreign_keys,
            skipped,
        },
    )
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
    fn engine_built_links_require_one_matching_finding_from_the_plan_check() {
        use culprit_checks::views::advisor::engine_built_finding_links;
        use culprit_model::finding::{FindingCause, FindingRole, SubjectKind};
        let mut findings = report("mssql-demo.report.json").findings;
        findings.truncate(2);
        for finding in &mut findings {
            finding.subject.kind = SubjectKind::Table;
            finding.subject.name = "main.Orders".into();
            finding.facts.refine_role = Some(FindingRole::PlanInsights);
            finding.facts.cause = Some(FindingCause::AutomaticIndex);
        }
        assert_eq!(engine_built_finding_links(&findings)("main.orders"), None);
        findings[1].facts.cause = Some(FindingCause::Sort);
        assert_eq!(engine_built_finding_links(&findings)("main.orders").as_deref(), Some(findings[0].id.as_str()));
        assert_eq!(engine_built_finding_links(&findings)("archive.orders"), None);
        findings[0].facts.refine_role = Some(FindingRole::MissingIndex);
        assert_eq!(engine_built_finding_links(&findings)("main.orders"), None);
        findings[0].facts.refine_role = Some(FindingRole::PlanInsights);
        findings[0].subject.kind = SubjectKind::Query;
        assert_eq!(engine_built_finding_links(&findings)("main.orders"), None);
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
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        assert!(crate::analysis::evidence::index_catalog_in(s, access).is_none());
        let refused = index_advice_in(&r, access, plans).unwrap();
        r.snapshot.workload.as_mut().unwrap().queries[0].plan = None;
        let absent = index_advice_in(&r, access, plans).unwrap();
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

    use super::{EngineAccess, HashSet, Report, engine_built, index_advice_in};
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
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                crate::analysis::index_advice_in(
                    report,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    crate::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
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
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::index_advice_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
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
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::index_advice_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert!(after.candidates.iter().all(|c| !(c.schema == first.schema && c.table == first.table)));
        assert!(after.tables.iter().all(|table| !(table.schema == first.schema && table.table == first.table)));

        // Every query behind a candidate stopped running: left out too.
        let mut r = report("mssql-demo.report.json");
        let advice = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::index_advice_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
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
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::index_advice_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert!(after.candidates.iter().all(|c| c.finding_id.as_deref() != Some(id.as_str())));
    }

    fn advice_for(report: &Report) -> culprit_model::reports::advice::IndexAdvice {
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        index_advice_in(report, EngineAccess::admitted(owner), crate::CheckEngines::Admitted(&roster).plans()).unwrap()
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
        for (hours, scans, writes) in [(1.0, None, None), (19.0, None, None), (20.0, Some(96.0), Some(144.0))] {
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
        let mut r = report("pg-demo.report.json");
        r.snapshot.server.engine = culprit_portable_roster::engine_ids::YUGABYTE;
        r.snapshot.server.product = "YugabyteDB 2.20.1.0".into();
        r.snapshot.taken_at = "2026-10-25T12:00:00Z".into();
        r.snapshot.sources.push(culprit_model::coverage::SourceOutcome {
            source: culprit_model::SourceId::parse(crate::source_id::DOCDB_INDEX_USAGE)
                .expect("a valid source identifier"),
            state: culprit_model::coverage::SourceState::Collected,
            reason: None,
        });
        let mut invalid = r.snapshot.indexes[0].clone();
        invalid.schema = "public".into();
        invalid.table = "orders".into();
        invalid.name = "idx_orders_unfinished_build".into();
        invalid.columns = vec!["status".into()];
        invalid.is_primary_key = false;
        invalid.is_unique = false;
        invalid.is_disabled = true;
        invalid.maintained = Some(true);
        invalid.size_bytes = Some(8.0 * 1024.0 * 1024.0);
        r.snapshot.indexes.push(invalid);
        for idx in &mut r.snapshot.indexes {
            idx.docdb = Some(culprit_yugabyte_knowledge::catalog_scan::DocdbIndex::default());
            idx.counters_since = Some("2026-10-01T12:00:00Z".into());
        }
        let advice = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::index_advice_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                crate::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert!(
            advice.cleanups.iter().any(|c| c.index == "idx_orders_unfinished_build"),
            "YugabyteDB invalid indexes share IndexState::Invalid cleanup with PostgreSQL"
        );

        // Two schemas sharing a table name must not bind an unqualified engine-built plan object arbitrarily.
        let mut ambiguous = r.snapshot.clone();
        let mut duplicate = ambiguous.tables.iter().find(|t| t.name == "orders").unwrap().clone();
        duplicate.schema = "archive".into();
        ambiguous.tables.push(duplicate);
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&ambiguous.server.engine).unwrap();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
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
                table: "orders".into(),
                columns: vec!["customer_id".into()],
            })
        });
        assert!(plans.plan_view(&plan).unwrap().is_some());
        ambiguous.workload.as_mut().unwrap().queries[0].plan = Some(plan.clone());
        assert!(
            engine_built(&ambiguous, owner.spec(), Some(plans)).is_empty(),
            "ambiguous unqualified table names across schemas must not guess the first schema"
        );
        // Qualifying the object selects the exact schema.
        crate::analysis::plan_fixture::edit(&mut plan, |plan| {
            plan.root.facts.automatic_index.as_mut().unwrap().table = "archive.orders".into()
        });
        ambiguous.workload.as_mut().unwrap().queries[0].plan = Some(plan);
        let resolved = engine_built(&ambiguous, owner.spec(), Some(plans));
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].schema, "archive");
    }
}
