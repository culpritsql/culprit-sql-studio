//! The index advisor: one consolidated plan per database, built from a report with the same logic as the index checks
//! (so the advisor and the findings never disagree). Indexes to add, ordered by the database time of the queries that
//! need them; indexes to clean up; and tables whose shape costs reads or writes.

use std::collections::HashSet;

use crate::{
    AdviceQuery, CandidateSource, CleanupKind, EngineAccess, FindingId, IndexAdvice, IndexCandidate, IndexCleanup,
    MergedRequest, QueryStat, Report, SnapshotDraft as Snapshot, TableAdvice, TableAdviceKind,
};
use culprit_model::finding::SubjectKind;
use culprit_model::{Capability, Profile, format, t};

use crate::analysis::checks::identities::MISSING_INDEX_DECLARATION;
use crate::analysis::index_health::overlapping_index_finding_id;
use crate::analysis::indexes::{
    backs_foreign_key, duplicate_index_finding_id, filtered_scan_finding_id, invalid_index_finding_id, is_unused_in,
    same_keys, unindexed_fk_finding_id, unused_index_finding_id, writes_per_day,
};
use crate::analysis::queries::automatic_index_finding_id;
use crate::analysis::support::*;

use crate::analysis::indexes::{IndexCatalogRows, MAX_INCLUDE};

/// An index the engine builds for itself (`culprit_plans::insights::engine_built_indexes`), with the statements whose
/// plans build it.
struct EngineBuiltGroup<'a> {
    schema: String,
    table: String,
    /// The table as the plan named it, which the plan-insights finding's id uses.
    plan_table: String,
    keys: Vec<String>,
    queries: Vec<&'a QueryStat>,
}

/// Every index the application's statements make the engine build for itself, by table and keys.
fn engine_built<'a>(
    s: &'a Snapshot,
    profile: &Profile,
    plans: Option<crate::CheckPlans<'_>>,
) -> Vec<EngineBuiltGroup<'a>> {
    let mut out: Vec<EngineBuiltGroup> = Vec::new();
    for q in app_queries_with_profile(s, profile) {
        let Some(plan) = check_query_plan(q, plans).map(|p| p.wire()) else { continue };
        for built in culprit_plans::insights::engine_built_indexes(plan) {
            let table = if let Some((schema, leaf)) = built.table.rsplit_once('.') {
                let schema = crate::sql::unquote_identifier(schema);
                let leaf = crate::sql::unquote_identifier(leaf);
                s.tables.iter().find(|t| same_table(&t.schema, &t.name, &schema, &leaf))
            } else {
                let leaf = crate::sql::unquote_identifier(&built.table);
                let mut matches = s.tables.iter().filter(|t| t.name.eq_ignore_ascii_case(&leaf));
                let first = matches.next();
                if matches.next().is_some() { None } else { first }
            };
            let Some(table) = table else { continue };
            match out.iter_mut().find(|g| {
                same_table(&g.schema, &g.table, &table.schema, &table.name)
                    && lower_set(&g.keys) == lower_set(&built.keys)
            }) {
                Some(g) if !g.queries.iter().any(|x| x.id == q.id) => g.queries.push(q),
                Some(_) => {}
                None => out.push(EngineBuiltGroup {
                    schema: table.schema.clone(),
                    table: table.name.clone(),
                    plan_table: built.table.clone(),
                    keys: built.keys.clone(),
                    queries: vec![q],
                }),
            }
        }
    }
    out
}

fn advice_query(snapshot: &Snapshot, q: &QueryStat) -> AdviceQuery {
    let text: String = q.text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(240).collect();
    AdviceQuery {
        id: q.id.clone(),
        text,
        // As every surface states them: over Culprit's scans where they measured it.
        share: snapshot.workload.as_ref().map(|w| w.statement_share(q)),
        // A day's worth only where its runs came that way: none for a burst or fewer runs than days.
        runs_per_day: snapshot.workload.as_ref().and_then(|w| {
            match w.scans_of(q).filter(|_| !w.cadence(q).is_burst()) {
                Some(s) => Some(s.per_day(s.runs)),
                None => w.runs_per_day_of(q),
            }
        }),
    }
}

fn same_table(a_schema: &str, a_table: &str, b_schema: &str, b_table: &str) -> bool {
    a_schema.eq_ignore_ascii_case(b_schema) && a_table.eq_ignore_ascii_case(b_table)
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

    fn create_index(&self, schema: &str, table: &str, keys: &[String]) -> Option<String> {
        let online =
            if supports_online_index_in(self.snapshot, self.profile) { crate::Online::Yes } else { crate::Online::No };
        self.catalog.target(schema, table).create_index(self.profile, online, keys, &[], None)
    }

    fn write_cost(&self, schema: &str, table: &str) -> Option<String> {
        crate::analysis::indexes::write_cost_in(self.snapshot, self.engine, schema, table)
    }

    fn hide_index(&self, index: &crate::IndexStat) -> String {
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
    plans: crate::CheckPlans<'_>,
) -> crate::Result<IndexAdvice> {
    engine.require_owner(report.snapshot.server.engine.clone())?;
    Ok(index_advice_with(report, engine.profile(), engine, plans))
}

fn index_advice_with(
    report: &Report,
    profile: &Profile,
    engine: EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> IndexAdvice {
    let plans = Some(plans);
    let s = &report.snapshot;
    let catalog = crate::analysis::evidence::index_catalog_in(s, engine);
    if let Some(reason) = catalog {
        return IndexAdvice {
            connection: s.connection.clone(),
            engine: Some(s.server.engine.clone()),
            taken_at: s.taken_at.clone(),
            counters: String::new(),
            candidates: vec![],
            cleanups: vec![],
            tables: vec![],
            notes: vec![t!("view.advisor.note.catalog_incomplete", reason = reason)],
        };
    }
    let scope = AdvisorScope::new(report, profile, engine);
    let mut candidates = Vec::new();
    collect_optimizer_candidates(&scope, &mut candidates, plans);
    collect_plan_scan_candidates(&scope, &mut candidates, plans);
    collect_engine_built_candidates(&scope, &mut candidates, plans);
    collect_foreign_key_candidates(&scope, &mut candidates, plans);
    let skipped = prune_and_rank_candidates(&scope, &mut candidates);
    let cleanups = collect_cleanups(&scope, &candidates);
    let tables = collect_table_advice(&scope);
    let notes = collect_advisor_notes(&scope, skipped, plans);

    IndexAdvice {
        connection: s.connection.clone(),
        engine: Some(s.server.engine.clone()),
        taken_at: s.taken_at.clone(),
        counters: if s.server.has(Capability::IndexUsage) { scope.since() } else { String::new() },
        candidates,
        cleanups,
        tables,
        notes,
    }
}

/// What SQL Server's optimizer asked for, merged.
fn collect_optimizer_candidates(
    scope: &AdvisorScope<'_>,
    candidates: &mut Vec<IndexCandidate>,
    plans: Option<crate::CheckPlans<'_>>,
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
        // An index the table has would serve these queries if they wrote its filter as a literal: only what it can't do
        // then is left to create, filtered like it.
        let parameterized = crate::analysis::indexes::ParameterizedFilter::select(s, &c, &asking);
        // A table too small for an index to pay: the missing-index finding says there's nothing to create.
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
        // What else a person should know about its columns, after the steps that verify it.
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
                // The same fix the missing-index finding gives: widen or bring back the index with these keys, or
                // create one.
                let fix = crate::analysis::indexes::optimizer_catalog::fix(s, &c, &asking, scope.engine);
                // A fix that rebuilds an existing index keeps that index's keys and adds the rest as included columns:
                // the candidate shows what its statement builds.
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
        // A widen rebuilds an existing index under its own name: the queries seek that one. With no query behind the
        // request, there is no list to look at.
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
        // What "this index" costs the table's writes, said only beside the SQL that creates it.
        let cost = sql.as_ref().and_then(|_| scope.write_cost(&c.schema, &c.table));
        let requests = c
            .requests
            .iter()
            .map(|m| MergedRequest {
                equality: m.equality.clone(),
                inequality: m.inequality.clone(),
                include: m.include.clone(),
                lookups: m.seeks + m.scans,
                improvement: m.avg_impact_pct / 100.0,
            })
            .collect();
        candidates.push(IndexCandidate {
            schema: c.schema.clone(),
            table: c.table.clone(),
            keys: index_keys,
            include,
            source: CandidateSource::Optimizer,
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
                crate::FindingId::new(
                    &MISSING_INDEX_DECLARATION.id,
                    &culprit_check_kit::index_columns_subject_key(&table_name, &keys),
                )
                .ok(),
            ),
        });
    }
}

/// Plans that read a whole table to keep a few rows (every engine with captured plans), as the refined findings
/// have them: a scan the refine stage folded into a missing-index request lends that candidate its queries, and one
/// a rewrite fixes instead (a function or a leading wildcard on the column) gets no index of its own.
fn collect_plan_scan_candidates(
    scope: &AdvisorScope<'_>,
    candidates: &mut Vec<IndexCandidate>,
    plans: Option<crate::CheckPlans<'_>>,
) {
    let s = scope.snapshot;
    let report = scope.report;
    let groups = crate::analysis::indexes::scan_groups_in(s, scope.engine, plans);
    for g in groups {
        let table_name = format!("{}.{}", g.schema, g.table);
        let group_queries: Vec<&QueryStat> = g.queries.iter().map(|(q, _)| *q).collect();
        let Some(finding_id) = scope.link(filtered_scan_finding_id(&g)) else {
            let absorbed_by = report.findings.iter().find(|f| {
                f.facts.refine_role == Some(crate::FindingRole::MissingIndex)
                    && g.queries
                        .iter()
                        .all(|(q, node)| f.queries.iter().any(|r| r.id == q.id && r.plan_node == Some(*node)))
            });
            if let Some(existing) =
                absorbed_by.and_then(|f| candidates.iter_mut().find(|c| c.finding_id.as_deref() == Some(&f.id)))
            {
                for q in &group_queries {
                    if !existing.queries.iter().any(|x| x.id == q.id) {
                        existing.queries.push(advice_query(s, q));
                    }
                }
            }
            continue;
        };
        let share = query_impact(s, &group_queries).map(|i| i.share);
        // A disabled index with these keys is brought back rather than built twice.
        let disabled = crate::analysis::indexes::disabled_leading_index(s, &g);
        candidates.push(IndexCandidate {
            schema: g.schema.clone(),
            table: g.table.clone(),
            keys: g.keys.clone(),
            include: Vec::new(),
            source: CandidateSource::PlanScan,
            reason: t!(
                "view.advisor.plan_scan.reason",
                n = group_queries.len(),
                count = group_queries.len().to_string(),
                table = &table_name,
                predicate = g.predicate.trim(),
                keys = format::list(&g.keys),
                rows = g.row_basis(s.table(&g.schema, &g.table).and_then(|table| table.rows))
            )
            .replace("  ", " "),
            sql: match disabled {
                Some(i) => crate::analysis::indexes::widen_fix_in(s, scope.engine, i, &[]).sql,
                None => scope.create_index(&g.schema, &g.table, &g.keys),
            },
            filter: disabled.and_then(|i| i.filter.clone()),
            widens: disabled.map(|i| i.name.clone()),
            queries: group_queries.iter().map(|q| advice_query(s, q)).collect(),
            requests: Vec::new(),
            db_time_share: share,
            lookups: None,
            estimated_improvement: None,
            table_rows: scope.catalog.rows(&g.schema, &g.table),
            writes_per_day: writes_per_day(s, &g.schema, &g.table),
            write_cost: scope.write_cost(&g.schema, &g.table),
            verify: vec![
                t!("view.advisor.plan_scan.verify_plan", table = &g.table),
                t!("view.advisor.plan_scan.verify_compare"),
            ],
            finding_id: Some(finding_id),
        });
    }
}

/// Indexes the engine builds for itself on every run because none fits (SQLite's automatic index): its own verdict,
/// like the optimizer's requests, weighed by the statements that make it build one. Never one an index already leads
/// with (the engine had another reason), and merged into a candidate with the same keys.
fn collect_engine_built_candidates(
    scope: &AdvisorScope<'_>,
    candidates: &mut Vec<IndexCandidate>,
    plans: Option<crate::CheckPlans<'_>>,
) {
    let s = scope.snapshot;
    for g in engine_built(s, scope.profile, plans) {
        let table_name = format!("{}.{}", g.schema, g.table);
        if g.keys.is_empty()
            || crate::analysis::indexes::leading_index(s, &g.schema, &g.table, &g.keys, &g.keys).is_some()
        {
            continue;
        }
        if let Some(existing) = candidates.iter_mut().find(|c| {
            same_table(&c.schema, &c.table, &g.schema, &g.table)
                && c.keys.len() >= g.keys.len()
                && lower_set(&c.keys[..g.keys.len()]) == lower_set(&g.keys)
        }) {
            for q in &g.queries {
                if !existing.queries.iter().any(|x| x.id == q.id) {
                    existing.queries.push(advice_query(s, q));
                }
            }
            continue;
        }
        let share = query_impact(s, &g.queries).map(|i| i.share);
        let mut reason = vec![t!(
            "view.advisor.engine_built.reason",
            n = g.queries.len(),
            count = g.queries.len().to_string(),
            engine = scope.profile.label(),
            keys = format::list(&g.keys),
            table = &table_name
        )];
        if let Some(share) = share {
            reason.push(t!("view.advisor.engine_built.share", n = g.queries.len(), share = format::percent(share)));
        }
        candidates.push(IndexCandidate {
            schema: g.schema.clone(),
            table: g.table.clone(),
            keys: g.keys.clone(),
            include: Vec::new(),
            source: CandidateSource::EngineBuilt,
            reason: reason.join(" "),
            sql: scope.create_index(&g.schema, &g.table, &g.keys),
            filter: None,
            widens: None,
            queries: g.queries.iter().map(|q| advice_query(s, q)).collect(),
            requests: Vec::new(),
            db_time_share: share,
            lookups: None,
            estimated_improvement: None,
            table_rows: scope.catalog.rows(&g.schema, &g.table),
            writes_per_day: writes_per_day(s, &g.schema, &g.table),
            write_cost: scope.write_cost(&g.schema, &g.table),
            verify: vec![
                t!("view.advisor.engine_built.verify_explain", table = &g.table),
                t!("view.advisor.engine_built.verify_rescan"),
            ],
            finding_id: scope.link(automatic_index_finding_id(&g.plan_table)),
        });
    }
}

/// Foreign keys no index leads with, among those the database checks.
fn collect_foreign_key_candidates(
    scope: &AdvisorScope<'_>,
    candidates: &mut Vec<IndexCandidate>,
    plans: Option<crate::CheckPlans<'_>>,
) {
    let s = scope.snapshot;
    for fk in crate::analysis::indexes::enforced_foreign_keys(s) {
        let rows = scope.catalog.rows(&fk.schema, &fk.table).unwrap_or(0.0);
        if rows < crate::analysis::indexes::FK_OWN_FINDING_ROWS {
            continue;
        }
        if crate::analysis::indexes::fk_is_indexed(s, fk) {
            continue;
        }
        // The finding's own list: a statement whose plan shows the index wouldn't serve it isn't listed (MS-5).
        let through_key = plans.map_or_else(Vec::new, |plans| {
            crate::analysis::indexes::through_foreign_key_in(s, fk, scope.engine, plans)
        });
        // Weight comes only from statements whose plan shows no index serving the key (see `plan_reads_whole`).
        let slowed: Vec<&QueryStat> = through_key
            .iter()
            .copied()
            .filter(|q| {
                plans.map_or_else(
                    || crate::analysis::indexes::plan_reads_whole(s, q, &fk.table, &fk.columns),
                    |plans| crate::analysis::indexes::plan_reads_whole_in(s, q, &fk.table, &fk.columns, plans),
                )
            })
            .collect();
        // A candidate that already leads with the key serves it: its statements are this key's too, and so is its weight.
        // Not a filtered one (it can't serve a delete on the parent), nor one whose statements all stopped (it leaves
        // the list, and the key's index would go with it).
        let history = |c: &IndexCandidate| {
            !c.queries.is_empty()
                && c.queries.iter().all(|a| {
                    s.workload
                        .as_ref()
                        .and_then(|w| w.query(&a.id))
                        .is_some_and(|q| crate::analysis::query_is_history(s, q))
                })
        };
        if let Some(planned) = candidates.iter_mut().find(|c| {
            same_table(&c.schema, &c.table, &fk.schema, &fk.table)
                && c.keys.len() >= fk.columns.len()
                && lower_set(&c.keys[..fk.columns.len()]) == lower_set(&fk.columns)
                && c.filter.is_none()
                && !history(c)
        }) {
            let added = slowed.iter().filter(|q| !planned.queries.iter().any(|x| x.id == q.id)).count();
            if added > 0 {
                for q in &slowed {
                    if !planned.queries.iter().any(|x| x.id == q.id) {
                        planned.queries.push(advice_query(s, q));
                    }
                }
                let all: Vec<&QueryStat> =
                    planned.queries.iter().filter_map(|a| s.workload.as_ref()?.query(&a.id)).collect();
                planned.db_time_share = query_impact(s, &all).map(|i| i.share).or(planned.db_time_share);
                let also = match planned.db_time_share {
                    Some(share) => t!(
                        "view.advisor.foreign_key.also_share",
                        n = added,
                        count = added.to_string(),
                        parent = &fk.ref_table,
                        share = format::percent(share)
                    ),
                    None => t!(
                        "view.advisor.foreign_key.also",
                        n = added,
                        count = added.to_string(),
                        parent = &fk.ref_table
                    ),
                };
                planned.reason.push(' ');
                planned.reason.push_str(&also);
            }
            // The refine stage folds an engine-built index's finding into the key's: link to the one that's left.
            if planned.finding_id.is_none() {
                planned.finding_id = scope.link(unindexed_fk_finding_id(fk));
            }
            continue;
        }
        let child = format!("{}.{}", fk.schema, fk.table);
        candidates.push(IndexCandidate {
            schema: fk.schema.clone(),
            table: fk.table.clone(),
            keys: fk.columns.clone(),
            include: Vec::new(),
            source: CandidateSource::ForeignKey,
            reason: std::iter::once(t!(
                "view.advisor.foreign_key.reason",
                columns = format::list(&fk.columns),
                parent = &fk.ref_table,
                rows = format::count(rows),
                child = &child
            ))
            .chain(crate::analysis::indexes::parent_never_deletes_in(s, fk, scope.engine))
            .collect::<Vec<_>>()
            .join(" "),
            sql: scope.create_index(&fk.schema, &fk.table, &fk.columns),
            filter: None,
            widens: None,
            queries: through_key.iter().take(5).map(|q| advice_query(s, q)).collect(),
            requests: Vec::new(),
            db_time_share: None,
            lookups: None,
            estimated_improvement: None,
            table_rows: Some(rows),
            writes_per_day: writes_per_day(s, &fk.schema, &fk.table),
            write_cost: scope.write_cost(&fk.schema, &fk.table),
            verify: vec![t!("view.advisor.foreign_key.verify", parent = &fk.ref_table, table = &fk.table)],
            finding_id: scope.link(unindexed_fk_finding_id(fk)),
        });
    }
}

/// Filter out candidates for dropped tables or stopped queries and sort by DB time share, lookups, and table rows.
fn prune_and_rank_candidates(scope: &AdvisorScope<'_>, candidates: &mut Vec<IndexCandidate>) -> usize {
    let s = scope.snapshot;
    let report = scope.report;
    let inactive: HashSet<&str> = report.findings.iter().filter(|f| f.inactive).map(|f| f.id.as_str()).collect();
    let stopped = |id: &str| {
        s.workload.as_ref().and_then(|w| w.query(id)).is_some_and(|q| crate::analysis::query_is_history(s, q))
    };
    for c in candidates.iter_mut() {
        // A query that stopped running, or ran once, doesn't need the index; keep the list to the ones that still run. A
        // foreign key's index is for deletes on the parent, so it stays when the queries naming it all stopped. Their
        // time leaves the candidate's share with them.
        if c.source == CandidateSource::ForeignKey || c.queries.iter().any(|q| !stopped(&q.id)) {
            let gone: Vec<&QueryStat> =
                c.queries.iter().filter(|q| stopped(&q.id)).filter_map(|q| s.workload.as_ref()?.query(&q.id)).collect();
            c.queries.retain(|q| !stopped(&q.id));
            if let (Some(share), Some(gone)) = (c.db_time_share, query_impact(s, &gone)) {
                c.db_time_share = Some((share - gone.share).max(0.0)).filter(|s| *s > 0.0);
            }
        }
    }
    let before = candidates.len();
    candidates.retain(|c| {
        if c.source != CandidateSource::ForeignKey {
            if c.finding_id
                .as_deref()
                .and_then(|id| report.findings.iter().find(|f| f.id == id))
                .is_some_and(|f| !f.is_actionable())
            {
                return false;
            }
            let measured: Vec<_> = c.queries.iter().filter_map(|q| s.workload.as_ref()?.query(&q.id)).collect();
            if !index_work_is_material(s, &measured) {
                return false;
            }
        }
        let table_known =
            s.tables.is_empty() || s.tables.iter().any(|t| same_table(&t.schema, &t.name, &c.schema, &c.table));
        let all_stopped = c.finding_id.as_deref().is_some_and(|id| inactive.contains(id))
            || (!c.queries.is_empty() && c.queries.iter().all(|q| stopped(&q.id)));
        table_known && !all_stopped
    });
    let skipped = before - candidates.len();
    if scope.profile.advisor_strips_database_prefix() {
        for c in candidates.iter_mut() {
            c.reason = crate::analysis::without_database(&c.reason, &s.server.database);
        }
    }

    candidates.sort_by(|a, b| {
        b.db_time_share
            .unwrap_or(0.0)
            .total_cmp(&a.db_time_share.unwrap_or(0.0))
            .then(b.lookups.unwrap_or(0.0).total_cmp(&a.lookups.unwrap_or(0.0)))
            .then(b.table_rows.unwrap_or(0.0).total_cmp(&a.table_rows.unwrap_or(0.0)))
    });
    skipped
}

/// Cleanups: duplicates and prefixes, overlaps, then indexes nothing reads.
fn collect_cleanups(scope: &AdvisorScope<'_>, candidates: &[IndexCandidate]) -> Vec<IndexCleanup> {
    let s = scope.snapshot;
    let mut cleanups: Vec<IndexCleanup> = Vec::new();
    let redundant = crate::analysis::indexes::redundant_indexes_in(s, scope.engine);
    for (a, b) in redundant {
        let exact = same_keys(a, b);
        // Neither is read: both go, so say "unused" rather than "keep the other one".
        if is_unused_in(s, b, scope.profile) && a.reads.is_none_or(|r| r == 0.0) {
            cleanups.push(IndexCleanup {
                kind: CleanupKind::Unused,
                schema: a.schema.clone(),
                table: a.table.clone(),
                index: a.name.clone(),
                keys: a.columns.clone(),
                other: Some(b.name.clone()),
                other_keys: b.columns.clone(),
                size_bytes: a.size_bytes,
                reads: a.reads,
                writes: a.writes,
                reason: if exact {
                    t!("view.advisor.cleanup.unused_same_keys", since = scope.since(), other = &b.name)
                } else {
                    t!("view.advisor.cleanup.unused_prefix", since = scope.since(), other = &b.name)
                },
                sql: Some(scope.hide_index(a)),
                caveats: Vec::new(),
                finding_id: scope.link(duplicate_index_finding_id(a)),
            });
            continue;
        }
        cleanups.push(IndexCleanup {
            kind: if exact { CleanupKind::Duplicate } else { CleanupKind::Prefix },
            schema: a.schema.clone(),
            table: a.table.clone(),
            index: a.name.clone(),
            keys: a.columns.clone(),
            other: Some(b.name.clone()),
            other_keys: b.columns.clone(),
            size_bytes: a.size_bytes,
            reads: a.reads,
            writes: a.writes,
            reason: if exact {
                t!("view.advisor.cleanup.duplicate", other = &b.name)
            } else {
                t!("view.advisor.cleanup.prefix", other = &b.name)
            },
            sql: Some(drop_index_for_snapshot_in(s, &a.schema, &a.table, &a.name, scope.profile)),
            caveats: if exact { Vec::new() } else { vec![t!("view.advisor.cleanup.prefix_caveat", index = &a.name)] },
            finding_id: scope.link(duplicate_index_finding_id(a)),
        });
    }
    let overlapping = crate::analysis::index_health::overlapping_pairs_in(s, scope.engine);
    for (a, b) in overlapping {
        cleanups.push(IndexCleanup {
            kind: CleanupKind::Overlap,
            schema: a.schema.clone(),
            table: a.table.clone(),
            index: a.name.clone(),
            keys: a.columns.clone(),
            other: Some(b.name.clone()),
            other_keys: b.columns.clone(),
            size_bytes: a.size_bytes,
            reads: a.reads,
            writes: a.writes,
            reason: t!(
                "view.advisor.cleanup.overlap",
                reads = format::count(a.reads.unwrap_or(0.0)),
                other = &b.name,
                other_reads = format::count(b.reads.unwrap_or(0.0)),
                key = a.key_names().first().copied().unwrap_or("")
            ),
            sql: Some(scope.hide_index(a)),
            caveats: vec![t!("view.advisor.cleanup.overlap_caveat", index = &a.name)],
            finding_id: scope.link(overlapping_index_finding_id(a)),
        });
    }
    // By table and name: MySQL and SQL Server index names are unique only within a table.
    let listed: Vec<(String, String, String)> =
        cleanups.iter().map(|c| (c.schema.clone(), c.table.clone(), c.index.clone())).collect();
    let requires_fk_index = scope.profile.foreign_key_requires_backing_index();
    for i in s
        .indexes
        .iter()
        .filter(|i| {
            is_unused_in(s, i, scope.profile) && !listed.contains(&(i.schema.clone(), i.table.clone(), i.name.clone()))
        })
        .filter(|i| !(requires_fk_index && backs_foreign_key(s, i).is_some()))
    {
        let table_name = format!("{}.{}", i.schema, i.table);
        let fk = backs_foreign_key(s, i);
        cleanups.push(IndexCleanup {
            kind: CleanupKind::Unused,
            schema: i.schema.clone(),
            table: i.table.clone(),
            index: i.name.clone(),
            keys: i.columns.clone(),
            other: None,
            other_keys: Vec::new(),
            size_bytes: i.size_bytes,
            reads: i.reads,
            writes: i.writes,
            reason: match i.writes.filter(|w| *w > 0.0) {
                Some(writes) => t!(
                    "view.advisor.cleanup.unused_maintained",
                    since = scope.since(),
                    writes = format::count(writes),
                    table = &table_name
                ),
                None => t!("view.advisor.cleanup.unused", since = scope.since(), table = &table_name),
            },
            sql: Some(scope.hide_index(i)),
            caveats: fk
                .map(|fk| vec![t!("view.advisor.cleanup.foreign_key_caveat", key = &fk.name)])
                .unwrap_or_default(),
            finding_id: scope.link(unused_index_finding_id(i)),
        });
    }
    let profile = scope.profile;
    if profile.inactive_index_state(profile.server_policy(&s.server)) == crate::IndexState::Invalid
        && crate::analysis::indexes::watched_long_enough_in(s, scope.profile)
    {
        for i in s.indexes.iter().filter(|i| {
            i.is_disabled
                && !i.is_primary_key
                && !crate::analysis::indexes::is_partition_copy(i)
                && !listed.contains(&(i.schema.clone(), i.table.clone(), i.name.clone()))
                && !candidates.iter().any(|c| {
                    same_table(&c.schema, &c.table, &i.schema, &i.table)
                        && c.widens.as_deref().is_some_and(|w| w.eq_ignore_ascii_case(&i.name))
                })
        }) {
            let table_name = format!("{}.{}", i.schema, i.table);
            cleanups.push(IndexCleanup {
                kind: CleanupKind::Unused,
                schema: i.schema.clone(),
                table: i.table.clone(),
                index: i.name.clone(),
                keys: i.columns.clone(),
                other: None,
                other_keys: Vec::new(),
                size_bytes: i.size_bytes,
                reads: i.reads,
                writes: i.writes,
                reason: if i.maintained != Some(false) {
                    t!("view.advisor.cleanup.invalid_maintained", table = &table_name)
                } else {
                    t!("view.advisor.cleanup.invalid")
                },
                sql: Some(drop_index_for_snapshot_in(s, &i.schema, &i.table, &i.name, scope.profile)),
                caveats: Vec::new(),
                finding_id: scope.link(invalid_index_finding_id(i)),
            });
        }
    }
    cleanups.sort_by(|a, b| b.size_bytes.unwrap_or(0.0).total_cmp(&a.size_bytes.unwrap_or(0.0)));
    cleanups
}

/// Tables whose shape costs reads or writes.
fn collect_table_advice(scope: &AdvisorScope<'_>) -> Vec<TableAdvice> {
    let s = scope.snapshot;
    let report = scope.report;
    let mut tables: Vec<TableAdvice> = Vec::new();
    // A partition carries its parent's indexes and is read with it: the findings judge the parent, and so does this.
    for t in s.tables.iter().filter(|t| t.partition_of.is_none()) {
        let table_name = t.qualified();
        // Listed where the scan-heavy check found it worth a finding (its bars, and full reads that aren't all from
        // statements that read every row on purpose), with the statements that finding lists, so the two agree.
        if let Some(f) = report.findings.iter().find(|f| {
            f.facts.refine_role == Some(crate::FindingRole::ScanHeavy)
                && f.subject.kind == SubjectKind::Table
                && f.subject.name == table_name
        }) && let Some((scans_total, read_total, days)) = crate::analysis::index_health::full_scans_measured(s, t)
        {
            let (scans, rows_read) = (scans_total / days, read_total / days);
            let listed: Vec<&QueryStat> = f.queries.iter().filter_map(|r| s.workload.as_ref()?.query(&r.id)).collect();
            tables.push(TableAdvice {
                kind: TableAdviceKind::ScanHeavy,
                schema: t.schema.clone(),
                table: t.name.clone(),
                reason: [
                    t!(
                        "view.advisor.table.scan_heavy",
                        how_many = scope.counted(scans_total, days, crate::key!("common.noun.time")),
                        rows = format::count(read_total)
                    ),
                    match listed.len() {
                        0 => t!("view.advisor.table.scan_heavy_unexplained"),
                        1 => t!("view.advisor.table.scan_heavy_explain_one"),
                        _ => t!("view.advisor.table.scan_heavy_explain_many"),
                    },
                ]
                .join(" "),
                rows: t.rows,
                indexes: Some(s.indexes_on(&t.schema, &t.name).count() as f64),
                writes_per_day: writes_per_day(s, &t.schema, &t.name),
                full_scans_per_day: per_day_is_measured(days).then_some(scans),
                rows_scanned_per_day: per_day_is_measured(days).then_some(rows_read),
                forwarded_per_day: None,
                sql: None,
                queries: listed.iter().map(|q| advice_query(s, q)).collect(),
                finding_id: Some(f.id.to_string()),
            });
        }
        // Listed where the heap-table check found it worth a finding (its size and rate bars), so the two agree.
        if t.is_heap == Some(true)
            && let Some(forwarded) = t.forwarded_fetches.filter(|f| *f > 0.0)
            && let Some(f) = report.findings.iter().find(|f| {
                f.facts.refine_role == Some(crate::FindingRole::HeapTable)
                    && f.subject.kind == SubjectKind::Table
                    && f.subject.name == table_name
            })
        {
            // A per-day rate only from a day's worth of counters (20 hours): less would be an extrapolation.
            let per_day = counter_days(s).filter(|d| *d * 24.0 >= 20.0).map(|d| forwarded / d);
            tables.push(TableAdvice {
                kind: TableAdviceKind::ForwardedFetches,
                schema: t.schema.clone(),
                table: t.name.clone(),
                reason: t!("view.advisor.table.forwarded", count = format::count(forwarded), since = scope.since()),
                rows: t.rows,
                indexes: Some(s.indexes_on(&t.schema, &t.name).count() as f64),
                writes_per_day: writes_per_day(s, &t.schema, &t.name),
                full_scans_per_day: None,
                rows_scanned_per_day: None,
                forwarded_per_day: per_day,
                sql: None,
                queries: Vec::new(),
                finding_id: Some(f.id.to_string()),
            });
        }
        let secondary = s
            .indexes_on(&t.schema, &t.name)
            .filter(|i| !i.is_primary_key && !i.is_clustered && i.maintained.unwrap_or(!i.is_disabled))
            .count();
        // As the over-indexed finding judges it: writes that maintain indexes (PostgreSQL's HOT updates write none), in
        // the engine's unit, a day.
        if secondary >= crate::analysis::index_health::MANY_INDEXES
            && let Some(w) = crate::analysis::index_health::index_writes_in(s, t, scope.profile)
            && w.total / w.days >= crate::analysis::index_health::MANY_WRITES_A_DAY
            && let Some(f) = report.findings.iter().find(|f| {
                f.facts.refine_role == Some(crate::FindingRole::OverIndexed)
                    && f.subject.kind == SubjectKind::Table
                    && f.subject.name == table_name
            })
        {
            let writes = w.total / w.days;
            tables.push(TableAdvice {
                kind: TableAdviceKind::OverIndexed,
                schema: t.schema.clone(),
                table: t.name.clone(),
                reason: t!(
                    "view.advisor.table.over_indexed",
                    count = secondary.to_string(),
                    how_many = scope.counted(w.total, w.days, w.unit())
                ),
                rows: t.rows,
                indexes: Some(secondary as f64),
                // A number a day only over a day's worth of counters.
                writes_per_day: per_day_is_measured(w.days).then_some(writes),
                full_scans_per_day: None,
                rows_scanned_per_day: None,
                forwarded_per_day: None,
                sql: None,
                queries: Vec::new(),
                finding_id: Some(f.id.to_string()),
            });
        }
    }
    tables
}

fn collect_advisor_notes(
    scope: &AdvisorScope<'_>,
    skipped: usize,
    plans: Option<crate::CheckPlans<'_>>,
) -> Vec<String> {
    let s = scope.snapshot;
    let report = scope.report;
    let mut notes = Vec::new();
    // Where candidates come from on this engine, as the engine says it (no missing-index requests, no history…).
    let profile = scope.profile;
    notes.extend(profile.index_advice_sources(profile.server_policy(&s.server), s.workload.is_some()));
    let mut rewrites = Vec::new();
    for q in app_queries_with_profile(s, scope.profile).filter(|q| !crate::analysis::query_is_history(s, q)) {
        let Some(input) = check_query_plan(q, plans) else { continue };
        let rewrite = crate::analysis::queries::late_filter_rewrite_in(s, q, input, Some(scope.engine));
        if rewrite.is_some() {
            rewrites.push(q.id.as_str());
        }
    }
    if !rewrites.is_empty() {
        notes.push(t!("view.advisor.note.rewrites", queries = rewrites.join(", ")));
    }

    if !s.server.has(Capability::IndexUsage) {
        notes.push(t!("view.advisor.note.no_index_usage"));
    } else if !crate::analysis::indexes::watched_long_enough_in(s, scope.profile) {
        let counted =
            crate::analysis::support::watched_days_in(s, scope.profile).map(|d| format::duration(d * 86_400_000.0));
        // Reset with the statements, the counters are as old as the statement digests, whatever the uptime.
        notes.push(match (crate::analysis::support::counters_may_be_reset_in(s, scope.profile), counted) {
            (true, Some(span)) => t!("view.advisor.note.counted_maybe_reset", span = span),
            (true, None) => t!("view.advisor.note.counted_maybe_reset_unknown"),
            (false, Some(span)) => t!("view.advisor.note.counted", span = span),
            (false, None) => t!("view.advisor.note.counted_unknown"),
        });
    }
    if !s.server.has(Capability::QueryPlans) {
        notes.push(t!("view.advisor.note.no_plans"));
    }
    let partition_copies = s.indexes.iter().filter(|i| crate::analysis::indexes::is_partition_copy(i)).count();
    if partition_copies > 0 {
        notes.push(t!(
            "view.advisor.note.partition_copies",
            n = partition_copies,
            count = partition_copies.to_string()
        ));
    }
    if let Some(f) = report.findings.iter().find(|f| {
        f.facts.refine_role == Some(crate::FindingRole::UnindexedForeignKey) && f.subject.kind == SubjectKind::Database
    }) {
        let threshold = crate::analysis::indexes::FK_OWN_FINDING_ROWS;
        let access = scope.engine;
        let small = crate::analysis::indexes::unindexed_foreign_keys_in(s, access)
            .iter()
            .filter(|(_, rows)| rows.is_some_and(|r| r < threshold))
            .count();
        notes.push(t!(
            "view.advisor.note.small_foreign_keys",
            count = small.to_string(),
            rows = format::count(threshold),
            finding = &f.title
        ));
    }
    if skipped > 0 {
        notes.push(t!("view.advisor.note.skipped", n = skipped, count = skipped.to_string()));
    }
    notes
}

/// Whether a statement on the child table goes through the foreign key: it names a key column, deletes from or
/// updates the parent (the database checks the key then), or joins the two tables (a column of one compared with a
/// column of the other). Naming the parent alone isn't enough: `SELECT (SELECT count(*) FROM orders), (SELECT count(*)
/// FROM order_items)` uses no key. Utility statements (DDL, EXPLAIN, maintenance) never count, even when they mention
/// them.
#[cfg(test)]
fn uses_foreign_key(engine: crate::EngineId, text: &str, fk: &crate::ForeignKey) -> bool {
    uses_foreign_key_in(
        {
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
            let owner = roster.require(&engine).unwrap();
            owner.grammar()
        },
        text,
        fk,
    )
}

pub(crate) fn uses_foreign_key_in(
    grammar: &crate::dialect::GrammarProfile,
    text: &str,
    fk: &crate::ForeignKey,
) -> bool {
    let lower = text.to_lowercase();
    let first = lower.trim_start().split(|c: char| !c.is_alphanumeric()).next().unwrap_or("");
    if matches!(first, "create" | "alter" | "drop" | "explain" | "vacuum" | "analyze" | "copy" | "truncate" | "reindex")
    {
        return false;
    }
    // A read that only returns the key column doesn't search by it: look from FROM on (joins, filters, subqueries).
    let searched = match first {
        "select" | "with" => lower.find(" from ").map_or(lower.as_str(), |at| &lower[at..]),
        _ => lower.as_str(),
    };
    if fk.columns.iter().any(|c| has_word(searched, &c.to_lowercase())) {
        return true;
    }
    let leaf = |name: &str| name.rsplit('.').next().unwrap_or(name).to_string();
    let (parent, child) = (fk.ref_table.to_lowercase(), fk.table.to_lowercase());
    let tables = crate::sql::tables_in_for_grammar(text, grammar);
    // A delete or an update whose target is the parent.
    let main = crate::analysis::support::main_statement(text).trim_start().to_lowercase();
    if (main.starts_with("delete") || main.starts_with("update") || main.starts_with("merge"))
        && tables.first().is_some_and(|t| leaf(t) == parent)
    {
        return true;
    }
    // A column of the parent compared with a column of the child (`i.order_id = o.id`), each qualified by its table or
    // an alias the statement gives it.
    let aliases = crate::sql::table_aliases_for_grammar(text, grammar);
    let table_of = |column: &str| -> Option<String> {
        let (qualifier, _) = column.rsplit_once('.')?;
        let qualifier = leaf(qualifier);
        Some(aliases.iter().find(|(alias, _)| *alias == qualifier).map_or(qualifier, |(_, name)| leaf(name)))
    };
    let plain: String = lower.chars().filter(|c| !matches!(c, '"' | '`' | '[' | ']')).collect();
    let name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '$');
    plain.match_indices('=').any(|(at, _)| {
        let before = plain[..at].trim_end();
        if before.ends_with(['<', '>', '!']) {
            return false;
        }
        let after = plain[at + 1..].trim_start();
        // Past the whole character that ends the name: a byte past its start can land inside a multi-byte one.
        let left = &before[before.char_indices().rev().find(|(_, c)| !name(*c)).map_or(0, |(p, c)| p + c.len_utf8())..];
        let right = &after[..after.find(|c: char| !name(c)).unwrap_or(after.len())];
        match (table_of(left), table_of(right)) {
            (Some(a), Some(b)) => (a == parent && b == child) || (a == child && b == parent),
            _ => false,
        }
    })
}

/// `word` appears in `text` as a whole identifier, not inside a longer one (`order_id` is not in `suborder_id`).
fn has_word(text: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(ident) && !after.is_some_and(ident)
    })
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
        *plan = crate::analysis::plan_fixture::for_owner(plan, culprit_core::engine_ids::SQLITE);
        *queries = vec![q];

        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
        let access = EngineAccess::admitted(roster.require(&crate::engine_ids::MSSQL).unwrap());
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
        let fk = crate::ForeignKey {
            name: "fk_items_order".into(),
            schema: "shop".into(),
            table: "order_items".into(),
            columns: vec!["order_id".into()],
            ref_schema: "shop".into(),
            ref_table: "orders".into(),
            ref_columns: vec!["id".into()],
            delete_rule: None,
        };
        let uses = |text: &str| super::uses_foreign_key(crate::engine_ids::POSTGRES, text, &fk);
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

    use super::{
        AdviceQuery, AdvisorScope, CandidateSource, Capability, CleanupKind, EngineAccess, EngineBuiltGroup, FindingId,
        HashSet, IndexAdvice, IndexCandidate, IndexCatalogRows, IndexCleanup, MAX_INCLUDE, MISSING_INDEX_DECLARATION,
        MergedRequest, Profile, QueryStat, Report, Snapshot, SubjectKind, TableAdvice, TableAdviceKind, advice_query,
        app_queries_with_profile, automatic_index_finding_id, backs_foreign_key, check_query_plan,
        collect_advisor_notes, collect_cleanups, collect_engine_built_candidates, collect_foreign_key_candidates,
        collect_optimizer_candidates, collect_plan_scan_candidates, collect_table_advice, counter_days,
        counter_rate_per_day, counters_may_be_reset_in, drop_index_for_snapshot_in, drop_large_includes_in,
        duplicate_index_finding_id, engine_built, filtered_scan_finding_id, format, has_word, how_many_in,
        index_advice_in, index_advice_with, index_work_is_material, invalid_index_finding_id, is_unused_in, lower_set,
        main_statement, overlapping_index_finding_id, per_day_is_measured, prune_and_rank_candidates, query_impact,
        same_keys, same_table, severity_for_statement_share, since_phrase_in, supports_online_index_in, t,
        unindexed_fk_finding_id, unused_index_finding_id, uses_foreign_key, uses_foreign_key_in, watched_days_in,
        writes_per_day,
    };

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
                    crate::EngineAccess::admitted(owner),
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
                crate::EngineAccess::admitted(owner),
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
                crate::EngineAccess::admitted(owner),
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
                crate::EngineAccess::admitted(owner),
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
                crate::EngineAccess::admitted(owner),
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
                crate::EngineAccess::admitted(owner),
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
        r.snapshot.server.engine = crate::engine_ids::YUGABYTE;
        r.snapshot.server.product = "YugabyteDB 2.20.1.0".into();
        r.snapshot.taken_at = "2026-10-25T12:00:00Z".into();
        r.snapshot.sources.push(crate::SourceOutcome {
            source: crate::coverage::SourceId::parse(crate::source_id::DOCDB_INDEX_USAGE)
                .expect("a valid source identifier"),
            state: crate::SourceState::Collected,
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
            idx.docdb = Some(crate::signals::DocdbIndex::default());
            idx.counters_since = Some("2026-10-01T12:00:00Z".into());
        }
        let advice = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            crate::analysis::index_advice_in(
                report,
                crate::EngineAccess::admitted(owner),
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
            plan.root.facts.automatic_index =
                Some(crate::PlanAutomaticIndex { table: "orders".into(), columns: vec!["customer_id".into()] })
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
