//! The index advisor: one consolidated plan per database, built from a report with the same logic as the index checks
//! (so the advisor and the findings never disagree).

use std::collections::HashSet;

use crate::{
    AdviceQuery, CandidateSource, CleanupKind, IndexAdvice, IndexCandidate, IndexCleanup, MergedRequest, QueryStat,
    Report, SnapshotDraft as Snapshot, TableAdvice, TableAdviceKind,
};
use culprit_checks::views::advisor::{
    self as portable, AdviceQueryOutput, AdvisorNotesInput, CandidateSourceOutput, CleanupKindOutput,
    EngineBuiltCandidateInput, EngineBuiltGroup, ForeignKeyCandidateInput, ForwardedFetchesTableInput,
    IndexAdviceOutput, IndexCandidateOutput, IndexCleanupOutput, InvalidCleanupInput, MergedRequestOutput,
    OverIndexedTableInput, OverlapCleanupInput, PlanScanCandidateInput, PruneCandidatesContext, RedundantCleanupInput,
    ScanHeavyTableInput, TableAdviceKindOutput, TableAdviceOutput, UnusedCleanupInput,
};
use culprit_model::finding::SubjectKind;
use culprit_model::{Capability, Profile, format, t};
use culprit_model::{FindingId, engine_access::EngineAccess};

use crate::analysis::checks::identities::MISSING_INDEX_DECLARATION;
use crate::analysis::index_health::overlapping_index_finding_id;
use crate::analysis::indexes::{
    IndexCatalogRows, MAX_INCLUDE, backs_foreign_key, duplicate_index_finding_id, filtered_scan_finding_id,
    invalid_index_finding_id, is_unused_in, same_keys, unindexed_fk_finding_id, unused_index_finding_id,
    writes_per_day,
};
use crate::analysis::queries::automatic_index_finding_id;
use crate::analysis::support::*;

/// Every index the application's statements make the engine build for itself, by table and keys.
fn engine_built<'a>(
    s: &'a Snapshot,
    profile: &Profile,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<
    EngineBuiltGroup<
        'a,
        culprit_portable_roster::BuiltinPlan,
        crate::QueryCosts,
        crate::PlanVariant,
        crate::WaitStat,
        crate::StatementTemporaryWork,
    >,
> {
    let tables: Vec<(&str, &str)> = s.tables.iter().map(|t| (t.schema.as_str(), t.name.as_str())).collect();
    let hints = app_queries_with_profile(s, profile).filter_map(|q| {
        let plan = check_query_plan(q, plans).map(|p| p.wire())?;
        Some((q, culprit_plans::insights::engine_built_indexes(plan)))
    });
    portable::group_engine_built(&tables, hints)
}

fn advice_query(snapshot: &Snapshot, q: &QueryStat) -> AdviceQueryOutput {
    portable::advice_query(snapshot.workload.as_ref(), q)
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

    fn since(&self) -> String {
        since_phrase_in(self.snapshot, self.engine)
    }

    fn counted(&self, total: f64, days: f64, noun: &str) -> String {
        how_many_in(self.snapshot, total, days, noun, self.engine)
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

    fn hide_index(&self, index: &crate::IndexStat) -> Option<culprit_model::AdviceSql> {
        crate::analysis::index_health::hide_index_sql_in(self.snapshot, index, self.engine)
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
    let plans = Some(plans);
    let s = &report.snapshot;
    if let Some(reason) = crate::analysis::evidence::index_catalog_in(s, engine) {
        return map_advice(portable::catalog_incomplete(
            s.connection.clone(),
            s.server.engine.clone(),
            s.taken_at.clone(),
            reason,
        ));
    }
    let scope = AdvisorScope::new(report, profile, engine);
    let mut candidates = Vec::new();
    collect_optimizer_candidates(&scope, &mut candidates, plans);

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

    let cleanups = collect_cleanups(&scope, &candidates);
    let table_advice = collect_table_advice(&scope);
    let notes = collect_advisor_notes(&scope, skipped, plans);

    map_advice(IndexAdviceOutput {
        connection: s.connection.clone(),
        engine: Some(s.server.engine.clone()),
        taken_at: s.taken_at.clone(),
        counters: if s.server.has(Capability::IndexUsage) { scope.since() } else { String::new() },
        candidates,
        cleanups,
        tables: table_advice,
        notes,
    })
}

/// What SQL Server's optimizer asked for, merged.
fn collect_optimizer_candidates(
    scope: &AdvisorScope<'_>,
    candidates: &mut Vec<IndexCandidateOutput>,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) {
    let s = scope.snapshot;
    let queries = s.queries();
    let native = crate::native_spec(scope.engine.resolved());
    let requests = culprit_mssql::optimizer_requests::merge_candidates(
        s.missing_indexes
            .iter()
            .filter(|request| native.permits_table_index_advice(s, &request.schema, &request.table)),
    );
    for mut c in requests {
        let keys = c.keys();
        let table_name = format!("{}.{}", c.schema, c.table);
        let asking = c.linked_queries(
            queries,
            |query| &query.id,
            |query| query.query_hash.as_deref(),
            |query| Some(check_query_plan(query, plans)?.wire().index_hints.as_slice()),
        );
        let parameterized = crate::analysis::indexes::ParameterizedFilter::select(s, &c, &asking);
        let share = query_impact(s, &asking).map(|i| i.share);
        if parameterized.is_none()
            && culprit_mssql::optimizer_requests::too_small_to_index(
                s.table(&c.schema, &c.table).and_then(|table| table.rows),
                || {
                    culprit_mssql::optimizer_index_check::request_severity(
                        &c,
                        share,
                        |share| severity_for_statement_share(s, &asking, share),
                        |lookups| counter_rate_per_day(s, lookups),
                    )
                },
                || {
                    s.tuning
                        .as_ref()
                        .and_then(|tuning| {
                            culprit_mssql::workload_advice::tuning::recommended_create(
                                tuning, &c.schema, &c.table, &keys,
                            )
                        })
                        .is_some()
                },
            )
        {
            continue;
        }
        let lookups = c.seeks + c.scans;
        let mut reason = vec![t!(
            "view.advisor.optimizer.asked",
            lookups = format::count(lookups),
            since = scope.since(),
            improvement = t!("common.percent", n = format!("{:.0}", c.impact_pct))
        )];
        if let Some(share) = share {
            reason.push(t!(
                "view.advisor.optimizer.share",
                n = asking.len(),
                count = asking.len().to_string(),
                share = format::percent(share)
            ));
        }
        let mut notes = Vec::new();
        if let Some(note) =
            crate::analysis::indexes::drop_large_includes_in(s, scope.engine.id(), &c.schema, &c.table, &mut c.include)
        {
            notes.push(note);
        }
        if c.include.len() > MAX_INCLUDE {
            notes.push(t!("view.advisor.optimizer.too_many_includes", count = c.include.len().to_string()));
            c.include.clear();
        }
        let (index_keys, include, sql, filter, widens, mut verify) = match &parameterized {
            Some(p) => {
                let remainder = p.remainder(&c.include);
                let sql = p.remainder_sql_in(s, &remainder, scope.engine);
                let Some((sql, widens)) = sql else { continue };
                let filter = p.index.filter.clone();
                let columns = format::list(&p.columns());
                let verify = vec![
                    t!(
                        "view.advisor.optimizer.verify_literal",
                        literals = culprit_mssql::optimizer_index_check::condition_literals(&p.conditions)
                    ),
                    match widens.as_deref() {
                        Some(index) => t!("view.advisor.optimizer.verify_seek", index = index),
                        None => t!("view.advisor.optimizer.verify_seek_new"),
                    },
                ];
                match remainder {
                    crate::analysis::indexes::Remainder::Index { keys, include } => {
                        reason.push(t!(
                            "view.advisor.optimizer.parameter_finds",
                            n = asking.len(),
                            columns = &columns,
                            index = &p.index.name,
                            literals = culprit_mssql::optimizer_index_check::condition_literals(&p.conditions),
                            keys = format::list(&keys[..keys.len() - p.missing_range.len()]),
                            range = format::list(&p.missing_range)
                        ));
                        reason.push(t!("view.advisor.optimizer.rest_filtered"));
                        (keys, include, Some(sql), filter, widens, verify)
                    }
                    crate::analysis::indexes::Remainder::Include(missing) => {
                        reason.push(t!(
                            "view.advisor.optimizer.parameter_serves",
                            n = asking.len(),
                            columns = &columns,
                            index = &p.index.name,
                            literals = culprit_mssql::optimizer_index_check::condition_literals(&p.conditions),
                            missing = format::list(&missing)
                        ));
                        reason.push(t!("view.advisor.optimizer.rest_included", n = missing.len()));
                        let keys = p.index.key_names().iter().map(|k| k.to_string()).collect();
                        (keys, missing, Some(sql), filter, widens, verify)
                    }
                    crate::analysis::indexes::Remainder::Nothing => continue,
                }
            }
            None => {
                let fix = crate::analysis::indexes::optimizer_catalog::fix(s, &c, &asking, scope.engine);
                let rebuilt = fix.fix.sql.as_ref().and(fix.widens.as_ref()).and_then(|name| {
                    s.indexes.iter().find(|i| i.schema == c.schema && i.table == c.table && &i.name == name)
                });
                match rebuilt {
                    Some(i) => {
                        let held = |col: &String| {
                            i.key_names()
                                .into_iter()
                                .chain(i.include.iter().map(String::as_str))
                                .any(|h| h.eq_ignore_ascii_case(col))
                        };
                        let mut include = i.include.clone();
                        for col in keys.iter().chain(&c.include) {
                            if !held(col) && !include.iter().any(|h| h.eq_ignore_ascii_case(col)) {
                                include.push(col.clone());
                            }
                        }
                        let keys = i.key_names().iter().map(|k| k.to_string()).collect();
                        (keys, include, fix.fix.sql, i.filter.clone(), fix.widens, Vec::new())
                    }
                    None => (keys.clone(), c.include.clone(), fix.fix.sql, None, fix.widens, Vec::new()),
                }
            }
        };
        if parameterized.is_none() {
            verify = vec![
                t!("view.advisor.optimizer.verify_plan"),
                match widens.as_deref() {
                    Some(index) => t!("view.advisor.optimizer.verify_uses", index = index),
                    None => t!("view.advisor.optimizer.verify_uses_new"),
                },
            ];
        }
        if asking.is_empty() {
            verify.remove(1);
        }
        verify.extend(notes);
        let cost = sql.as_ref().and_then(|_| scope.write_cost(&c.schema, &c.table));
        let requests = c
            .requests
            .iter()
            .map(|m| MergedRequestOutput {
                equality: m.equality.clone(),
                inequality: m.inequality.clone(),
                include: m.include.clone(),
                lookups: m.seeks + m.scans,
                improvement: m.avg_impact_pct / 100.0,
            })
            .collect();
        candidates.push(IndexCandidateOutput {
            schema: c.schema.clone(),
            table: c.table.clone(),
            keys: index_keys,
            include,
            source: CandidateSourceOutput::Optimizer,
            reason: reason.join(" "),
            sql,
            filter,
            widens,
            queries: asking.iter().map(|q| advice_query(s, q)).collect(),
            requests,
            db_time_share: share,
            lookups: Some(lookups),
            estimated_improvement: Some(c.impact_pct / 100.0),
            table_rows: scope.catalog.rows(&c.schema, &c.table),
            writes_per_day: writes_per_day(s, &c.schema, &c.table),
            write_cost: cost,
            verify,
            finding_id: scope.link(
                culprit_model::FindingId::new(
                    &MISSING_INDEX_DECLARATION.id,
                    &culprit_check_kit::index_columns_subject_key(&table_name, &keys),
                )
                .ok(),
            ),
        });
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
        .map(|g| {
            let group_queries: Vec<&QueryStat> = g.queries.iter().map(|(q, _)| *q).collect();
            let finding_id = scope.link(filtered_scan_finding_id(&g));
            let absorbed_by_finding_id = if finding_id.is_none() {
                report
                    .findings
                    .iter()
                    .find(|f| {
                        f.facts.refine_role == Some(culprit_model::finding::FindingRole::MissingIndex)
                            && g.queries
                                .iter()
                                .all(|(q, node)| f.queries.iter().any(|r| r.id == q.id && r.plan_node == Some(*node)))
                    })
                    .map(|f| f.id.to_string())
            } else {
                None
            };
            let disabled = crate::analysis::indexes::disabled_leading_index(s, &g);
            let sql = match disabled {
                Some(i) => crate::analysis::indexes::widen_fix_in(s, scope.engine, i, &[]).sql,
                None => scope.create_index(&g.schema, &g.table, &g.keys),
            };
            let row_basis = g.row_basis(s.table(&g.schema, &g.table).and_then(|table| table.rows));
            let db_time_share = query_impact(s, &group_queries).map(|i| i.share);
            let queries = group_queries.iter().map(|q| advice_query(s, q)).collect();
            let table_rows = scope.catalog.rows(&g.schema, &g.table);
            let writes = writes_per_day(s, &g.schema, &g.table);
            let write_cost = scope.write_cost(&g.schema, &g.table);
            PlanScanCandidateInput {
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
            }
        })
        .collect()
}

fn collect_engine_built_inputs(
    scope: &AdvisorScope<'_>,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<EngineBuiltCandidateInput> {
    let s = scope.snapshot;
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
            let finding_id = scope.link(automatic_index_finding_id(&g.plan_table));
            let queries = g.queries.iter().map(|q| advice_query(s, q)).collect();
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
    crate::analysis::indexes::enforced_foreign_keys(s)
        .filter_map(|fk| {
            let rows = scope.catalog.rows(&fk.schema, &fk.table).unwrap_or(0.0);
            if rows < crate::analysis::indexes::FK_OWN_FINDING_ROWS || crate::analysis::indexes::fk_is_indexed(s, fk) {
                return None;
            }
            let through_key = plans.map_or_else(Vec::new, |plans| {
                crate::analysis::indexes::through_foreign_key_in(s, fk, scope.engine, plans)
            });
            let slowed: Vec<AdviceQueryOutput> = through_key
                .iter()
                .copied()
                .filter(|q| {
                    plans.map_or_else(
                        || crate::analysis::indexes::plan_reads_whole(s, q, &fk.table, &fk.columns),
                        |plans| crate::analysis::indexes::plan_reads_whole_in(s, q, &fk.table, &fk.columns, plans),
                    )
                })
                .map(|q| advice_query(s, q))
                .collect();
            Some(ForeignKeyCandidateInput {
                schema: fk.schema.clone(),
                table: fk.table.clone(),
                columns: fk.columns.clone(),
                ref_table: fk.ref_table.clone(),
                rows,
                slowed,
                through_key: through_key.iter().map(|q| advice_query(s, q)).collect(),
                parent_never_deletes_note: crate::analysis::indexes::parent_never_deletes_in(s, fk, scope.engine),
                sql: scope.create_index(&fk.schema, &fk.table, &fk.columns),
                writes_per_day: writes_per_day(s, &fk.schema, &fk.table),
                write_cost: scope.write_cost(&fk.schema, &fk.table),
                finding_id: scope.link(unindexed_fk_finding_id(fk)),
            })
        })
        .collect()
}

fn collect_cleanups(scope: &AdvisorScope<'_>, candidates: &[IndexCandidateOutput]) -> Vec<IndexCleanupOutput> {
    let s = scope.snapshot;
    let redundant: Vec<RedundantCleanupInput> = crate::analysis::indexes::redundant_indexes_in(s, scope.engine)
        .into_iter()
        .map(|(a, b)| RedundantCleanupInput {
            schema: a.schema.clone(),
            table: a.table.clone(),
            index: a.name.clone(),
            keys: a.columns.clone(),
            other: b.name.clone(),
            other_keys: b.columns.clone(),
            size_bytes: a.size_bytes,
            reads: a.reads,
            writes: a.writes,
            exact_same_keys: same_keys(a, b),
            both_unused: is_unused_in(s, b, scope.profile) && a.reads.is_none_or(|r| r == 0.0),
            hide_sql: scope.hide_index(a),
            drop_sql: drop_index_for_snapshot_in(s, &a.schema, &a.table, &a.name, scope.profile),
            finding_id: scope.link(duplicate_index_finding_id(a)),
        })
        .collect();
    let overlapping: Vec<OverlapCleanupInput> = crate::analysis::index_health::overlapping_pairs_in(s, scope.engine)
        .into_iter()
        .map(|(a, b)| OverlapCleanupInput {
            schema: a.schema.clone(),
            table: a.table.clone(),
            index: a.name.clone(),
            keys: a.columns.clone(),
            leading_key: a.key_names().first().copied().unwrap_or("").to_string(),
            other: b.name.clone(),
            other_keys: b.columns.clone(),
            other_reads: b.reads,
            size_bytes: a.size_bytes,
            reads: a.reads,
            writes: a.writes,
            hide_sql: scope.hide_index(a),
            finding_id: scope.link(overlapping_index_finding_id(a)),
        })
        .collect();
    let requires_fk_index = scope.profile.foreign_key_requires_backing_index();
    let unused: Vec<UnusedCleanupInput> = s
        .indexes
        .iter()
        .filter(|i| is_unused_in(s, i, scope.profile))
        .filter(|i| !(requires_fk_index && backs_foreign_key(s, i).is_some()))
        .map(|i| UnusedCleanupInput {
            schema: i.schema.clone(),
            table: i.table.clone(),
            index: i.name.clone(),
            keys: i.columns.clone(),
            size_bytes: i.size_bytes,
            reads: i.reads,
            writes: i.writes,
            hide_sql: scope.hide_index(i),
            backing_fk_name: backs_foreign_key(s, i).map(|fk| fk.name.clone()),
            finding_id: scope.link(unused_index_finding_id(i)),
        })
        .collect();
    let profile = scope.profile;
    let invalid: Vec<InvalidCleanupInput> = if profile
        .server_policy(&s.server)
        .is_ok_and(|policy| profile.inactive_index_state(policy) == culprit_model::IndexState::Invalid)
        && crate::analysis::indexes::watched_long_enough_in(s, scope.profile)
    {
        s.indexes
            .iter()
            .filter(|i| i.is_disabled && !i.is_primary_key && !crate::analysis::indexes::is_partition_copy(i))
            .map(|i| InvalidCleanupInput {
                schema: i.schema.clone(),
                table: i.table.clone(),
                index: i.name.clone(),
                keys: i.columns.clone(),
                size_bytes: i.size_bytes,
                reads: i.reads,
                writes: i.writes,
                maintained_not_false: i.maintained != Some(false),
                drop_sql: drop_index_for_snapshot_in(s, &i.schema, &i.table, &i.name, scope.profile),
                finding_id: scope.link(invalid_index_finding_id(i)),
            })
            .collect()
    } else {
        Vec::new()
    };
    portable::assemble_cleanups(&scope.since(), redundant, overlapping, unused, invalid, candidates)
}

fn collect_table_advice(scope: &AdvisorScope<'_>) -> Vec<TableAdviceOutput> {
    let s = scope.snapshot;
    let report = scope.report;
    let counted = |total: f64, days: f64, noun: &str| scope.counted(total, days, noun);
    let since = scope.since();
    let mut tables = Vec::new();
    for t in s.tables.iter().filter(|t| t.partition_of.is_none()) {
        let table_name = t.qualified();
        if let Some(f) = report.findings.iter().find(|f| {
            f.facts.refine_role == Some(culprit_model::finding::FindingRole::ScanHeavy)
                && f.subject.kind == SubjectKind::Table
                && f.subject.name == table_name
        }) && let Some((scans_total, read_total, days)) = crate::analysis::index_health::full_scans_measured(s, t)
        {
            let listed: Vec<AdviceQueryOutput> = f
                .queries
                .iter()
                .filter_map(|r| s.workload.as_ref()?.query(&r.id))
                .map(|q| advice_query(s, q))
                .collect();
            tables.push(portable::build_scan_heavy_table(
                ScanHeavyTableInput {
                    schema: t.schema.clone(),
                    table: t.name.clone(),
                    rows: t.rows,
                    indexes: s.indexes_on(&t.schema, &t.name).count() as f64,
                    writes_per_day: writes_per_day(s, &t.schema, &t.name),
                    scans_total,
                    read_total,
                    days,
                    queries: listed,
                    finding_id: f.id.to_string(),
                },
                &counted,
            ));
        }
        if t.is_heap == Some(true)
            && let Some(forwarded) = t.forwarded_fetches.filter(|f| *f > 0.0)
            && let Some(f) = report.findings.iter().find(|f| {
                f.facts.refine_role == Some(culprit_model::finding::FindingRole::HeapTable)
                    && f.subject.kind == SubjectKind::Table
                    && f.subject.name == table_name
            })
        {
            let per_day = counter_days(s).filter(|d| *d * 24.0 >= 20.0).map(|d| forwarded / d);
            tables.push(portable::build_forwarded_fetches_table(
                ForwardedFetchesTableInput {
                    schema: t.schema.clone(),
                    table: t.name.clone(),
                    rows: t.rows,
                    indexes: s.indexes_on(&t.schema, &t.name).count() as f64,
                    writes_per_day: writes_per_day(s, &t.schema, &t.name),
                    forwarded,
                    per_day,
                    finding_id: f.id.to_string(),
                },
                &since,
            ));
        }
        let secondary = s
            .indexes_on(&t.schema, &t.name)
            .filter(|i| !i.is_primary_key && !i.is_clustered && i.maintained.unwrap_or(!i.is_disabled))
            .count();
        if secondary >= crate::analysis::index_health::MANY_INDEXES
            && let Some(w) = crate::analysis::index_health::index_writes_in(s, t, scope.profile)
            && w.total / w.days >= crate::analysis::index_health::MANY_WRITES_A_DAY
            && let Some(f) = report.findings.iter().find(|f| {
                f.facts.refine_role == Some(culprit_model::finding::FindingRole::OverIndexed)
                    && f.subject.kind == SubjectKind::Table
                    && f.subject.name == table_name
            })
        {
            tables.push(portable::build_over_indexed_table(
                OverIndexedTableInput {
                    schema: t.schema.clone(),
                    table: t.name.clone(),
                    rows: t.rows,
                    secondary_indexes: secondary,
                    writes_total: w.total,
                    writes_days: w.days,
                    writes_unit: w.unit(),
                    finding_id: f.id.to_string(),
                },
                &counted,
            ));
        }
    }
    tables
}

fn collect_advisor_notes(
    scope: &AdvisorScope<'_>,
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
    let partition_copies = s.indexes.iter().filter(|i| crate::analysis::indexes::is_partition_copy(i)).count();
    let small_foreign_keys = report
        .findings
        .iter()
        .find(|f| {
            f.facts.refine_role == Some(culprit_model::finding::FindingRole::UnindexedForeignKey)
                && f.subject.kind == SubjectKind::Database
        })
        .map(|f| {
            let threshold = crate::analysis::indexes::FK_OWN_FINDING_ROWS;
            let small = crate::analysis::indexes::unindexed_foreign_keys_in(s, scope.engine)
                .iter()
                .filter(|(_, rows)| rows.is_some_and(|r| r < threshold))
                .count();
            (small, threshold, f.title.as_str())
        });
    portable::collect_notes(AdvisorNotesInput {
        source_notes,
        rewrite_query_ids,
        has_index_usage: s.server.has(Capability::IndexUsage),
        watched_long_enough: crate::analysis::indexes::watched_long_enough_in(s, scope.profile),
        watched_days: crate::analysis::support::watched_days_in(s, scope.profile),
        counters_may_be_reset: crate::analysis::support::counters_may_be_reset_in(s, scope.profile),
        has_query_plans: s.server.has(Capability::QueryPlans),
        partition_copies,
        small_foreign_keys,
        skipped,
    })
}

fn map_advice_query(q: AdviceQueryOutput) -> AdviceQuery {
    AdviceQuery { id: q.id, text: q.text, share: q.share, runs_per_day: q.runs_per_day }
}

fn map_advice(out: IndexAdviceOutput) -> IndexAdvice {
    IndexAdvice {
        connection: out.connection,
        engine: out.engine,
        taken_at: out.taken_at,
        counters: out.counters,
        candidates: out
            .candidates
            .into_iter()
            .map(|c| IndexCandidate {
                schema: c.schema,
                table: c.table,
                keys: c.keys,
                include: c.include,
                source: match c.source {
                    CandidateSourceOutput::Optimizer => CandidateSource::Optimizer,
                    CandidateSourceOutput::PlanScan => CandidateSource::PlanScan,
                    CandidateSourceOutput::ForeignKey => CandidateSource::ForeignKey,
                    CandidateSourceOutput::EngineBuilt => CandidateSource::EngineBuilt,
                },
                reason: c.reason,
                sql: c.sql,
                filter: c.filter,
                widens: c.widens,
                queries: c.queries.into_iter().map(map_advice_query).collect(),
                requests: c
                    .requests
                    .into_iter()
                    .map(|m| MergedRequest {
                        equality: m.equality,
                        inequality: m.inequality,
                        include: m.include,
                        lookups: m.lookups,
                        improvement: m.improvement,
                    })
                    .collect(),
                db_time_share: c.db_time_share,
                lookups: c.lookups,
                estimated_improvement: c.estimated_improvement,
                table_rows: c.table_rows,
                writes_per_day: c.writes_per_day,
                write_cost: c.write_cost,
                verify: c.verify,
                finding_id: c.finding_id,
            })
            .collect(),
        cleanups: out
            .cleanups
            .into_iter()
            .map(|c| IndexCleanup {
                kind: match c.kind {
                    CleanupKindOutput::Duplicate => CleanupKind::Duplicate,
                    CleanupKindOutput::Prefix => CleanupKind::Prefix,
                    CleanupKindOutput::Overlap => CleanupKind::Overlap,
                    CleanupKindOutput::Unused => CleanupKind::Unused,
                },
                schema: c.schema,
                table: c.table,
                index: c.index,
                keys: c.keys,
                other: c.other,
                other_keys: c.other_keys,
                size_bytes: c.size_bytes,
                reads: c.reads,
                writes: c.writes,
                reason: c.reason,
                sql: c.sql,
                caveats: c.caveats,
                finding_id: c.finding_id,
            })
            .collect(),
        tables: out
            .tables
            .into_iter()
            .map(|t| TableAdvice {
                kind: match t.kind {
                    TableAdviceKindOutput::ScanHeavy => TableAdviceKind::ScanHeavy,
                    TableAdviceKindOutput::ForwardedFetches => TableAdviceKind::ForwardedFetches,
                    TableAdviceKindOutput::OverIndexed => TableAdviceKind::OverIndexed,
                },
                schema: t.schema,
                table: t.table,
                reason: t.reason,
                rows: t.rows,
                indexes: t.indexes,
                writes_per_day: t.writes_per_day,
                full_scans_per_day: t.full_scans_per_day,
                rows_scanned_per_day: t.rows_scanned_per_day,
                forwarded_per_day: t.forwarded_per_day,
                sql: t.sql,
                queries: t.queries.into_iter().map(map_advice_query).collect(),
                finding_id: t.finding_id,
            })
            .collect(),
        notes: out.notes,
    }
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

    use super::{CandidateSource, EngineAccess, HashSet, IndexCandidate, Report, engine_built, index_advice_in};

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

    #[test]
    fn sql_server_candidates_carry_their_queries_and_requests() {
        let advice = {
            let report: &crate::Report = &report("mssql-demo.report.json");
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
        let optimizer: Vec<&IndexCandidate> =
            advice.candidates.iter().filter(|c| c.source == CandidateSource::Optimizer).collect();
        assert!(!optimizer.is_empty());
        assert!(optimizer.iter().all(|c| !c.requests.is_empty()));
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
