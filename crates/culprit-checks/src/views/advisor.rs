//! Portable index advisor: merges engine-built, plan-scan, and foreign-key candidates alongside
//! engine-supplied optimizer candidates, prunes dropped/stopped items, ranks candidates, assembles
//! cleanups, table advice, and advisor notes.

use std::collections::HashSet;

use culprit_check_kit::index_findings::lower_set;
use culprit_check_kit::settings::per_day_is_measured;
use culprit_model::dialect::lexical::unquote_identifier;
use culprit_model::{
    Capability, EngineId, Profile, format, key, t,
    workload::{QueryStat, Workload},
};
use culprit_plans::insights::EngineBuiltIndex;

use crate::refine::without_database;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateSourceOutput {
    Optimizer,
    PlanScan,
    ForeignKey,
    EngineBuilt,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AdviceQueryOutput {
    pub id: String,
    pub text: String,
    pub share: Option<f64>,
    pub runs_per_day: Option<f64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MergedRequestOutput {
    pub equality: Vec<String>,
    pub inequality: Vec<String>,
    pub include: Vec<String>,
    pub lookups: f64,
    pub improvement: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IndexCandidateOutput {
    pub schema: String,
    pub table: String,
    pub keys: Vec<String>,
    pub include: Vec<String>,
    pub source: CandidateSourceOutput,
    pub reason: String,
    pub sql: Option<culprit_model::SuggestedSql>,
    pub filter: Option<String>,
    pub widens: Option<String>,
    pub queries: Vec<AdviceQueryOutput>,
    pub requests: Vec<MergedRequestOutput>,
    pub db_time_share: Option<f64>,
    pub lookups: Option<f64>,
    pub estimated_improvement: Option<f64>,
    pub table_rows: Option<f64>,
    pub writes_per_day: Option<f64>,
    pub write_cost: Option<String>,
    pub verify: Vec<String>,
    pub finding_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupKindOutput {
    Duplicate,
    Prefix,
    Overlap,
    Unused,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IndexCleanupOutput {
    pub kind: CleanupKindOutput,
    pub schema: String,
    pub table: String,
    pub index: String,
    pub keys: Vec<String>,
    pub other: Option<String>,
    pub other_keys: Vec<String>,
    pub size_bytes: Option<f64>,
    pub reads: Option<f64>,
    pub writes: Option<f64>,
    pub reason: String,
    pub sql: Option<culprit_model::SuggestedSql>,
    pub caveats: Vec<String>,
    pub finding_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableAdviceKindOutput {
    ScanHeavy,
    ForwardedFetches,
    OverIndexed,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TableAdviceOutput {
    pub kind: TableAdviceKindOutput,
    pub schema: String,
    pub table: String,
    pub reason: String,
    pub rows: Option<f64>,
    pub indexes: Option<f64>,
    pub writes_per_day: Option<f64>,
    pub full_scans_per_day: Option<f64>,
    pub rows_scanned_per_day: Option<f64>,
    pub forwarded_per_day: Option<f64>,
    pub sql: Option<culprit_model::SuggestedSql>,
    pub queries: Vec<AdviceQueryOutput>,
    pub finding_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IndexAdviceOutput {
    pub connection: String,
    pub engine: Option<EngineId>,
    pub taken_at: String,
    pub counters: String,
    pub candidates: Vec<IndexCandidateOutput>,
    pub cleanups: Vec<IndexCleanupOutput>,
    pub tables: Vec<TableAdviceOutput>,
    pub notes: Vec<String>,
}

/// An index the engine builds for itself (`culprit_plans::insights::engine_built_indexes`), with the statements whose
/// plans build it.
pub struct EngineBuiltGroup<'a, P, C, V, W, T> {
    pub schema: String,
    pub table: String,
    /// The table as the plan named it, which the plan-insights finding's id uses.
    pub plan_table: String,
    pub keys: Vec<String>,
    pub queries: Vec<&'a QueryStat<P, C, V, W, T>>,
}

pub fn same_table(a_schema: &str, a_table: &str, b_schema: &str, b_table: &str) -> bool {
    a_schema.eq_ignore_ascii_case(b_schema) && a_table.eq_ignore_ascii_case(b_table)
}

/// Resolve and group engine-built index hints across application statements against catalog table names.
pub fn group_engine_built<'a, P, C, V, W, T>(
    tables: &[(&str, &str)],
    query_hints: impl IntoIterator<Item = (&'a QueryStat<P, C, V, W, T>, Vec<EngineBuiltIndex>)>,
) -> Vec<EngineBuiltGroup<'a, P, C, V, W, T>> {
    let mut out: Vec<EngineBuiltGroup<'a, P, C, V, W, T>> = Vec::new();
    for (q, built_list) in query_hints {
        for built in built_list {
            let table = if let Some((schema, leaf)) = built.table.rsplit_once('.') {
                let schema = unquote_identifier(schema);
                let leaf = unquote_identifier(leaf);
                tables.iter().find(|(ts, tn)| same_table(ts, tn, &schema, &leaf)).copied()
            } else {
                let leaf = unquote_identifier(&built.table);
                let mut matches = tables.iter().filter(|(_, tn)| tn.eq_ignore_ascii_case(&leaf)).copied();
                let first = matches.next();
                if matches.next().is_some() { None } else { first }
            };
            let Some((t_schema, t_name)) = table else { continue };
            match out.iter_mut().find(|g| {
                same_table(&g.schema, &g.table, t_schema, t_name) && lower_set(&g.keys) == lower_set(&built.keys)
            }) {
                Some(g) if !g.queries.iter().any(|x| x.id == q.id) => g.queries.push(q),
                Some(_) => {}
                None => out.push(EngineBuiltGroup {
                    schema: t_schema.to_string(),
                    table: t_name.to_string(),
                    plan_table: built.table.clone(),
                    keys: built.keys.clone(),
                    queries: vec![q],
                }),
            }
        }
    }
    out
}

pub fn advice_query<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    q: &QueryStat<P, C, V, W, T>,
) -> AdviceQueryOutput {
    AdviceQueryOutput {
        id: q.id.clone(),
        // Keep the entire private statement through analysis. A partial relation can make a database
        // look like a table to the disclosure scanner. Each public preview is bounded after projection.
        text: q.text.clone(),
        share: workload.map(|w| w.statement_share(q)),
        runs_per_day: workload.and_then(|w| match w.scans_of(q).filter(|_| !w.cadence(q).is_burst()) {
            Some(s) => Some(s.per_day(s.runs)),
            None => w.runs_per_day_of(q),
        }),
    }
}

pub fn catalog_incomplete(connection: String, engine: EngineId, taken_at: String, reason: String) -> IndexAdviceOutput {
    IndexAdviceOutput {
        connection,
        engine: Some(engine),
        taken_at,
        counters: String::new(),
        candidates: Vec::new(),
        cleanups: Vec::new(),
        tables: Vec::new(),
        notes: vec![t!("view.advisor.note.catalog_incomplete", reason = reason)],
    }
}

pub struct PlanScanCandidateInput {
    pub schema: String,
    pub table: String,
    pub keys: Vec<String>,
    pub predicate: String,
    pub row_basis: String,
    pub sql: Option<culprit_model::SuggestedSql>,
    pub filter: Option<String>,
    pub widens: Option<String>,
    pub queries: Vec<AdviceQueryOutput>,
    pub db_time_share: Option<f64>,
    pub table_rows: Option<f64>,
    pub writes_per_day: Option<f64>,
    pub write_cost: Option<String>,
    pub finding_id: Option<String>,
    pub absorbed_by_finding_id: Option<String>,
}

/// Merge plan-scan candidates: scans folded into a missing-index finding lend their queries to that candidate.
pub fn merge_plan_scan_candidates(candidates: &mut Vec<IndexCandidateOutput>, scans: Vec<PlanScanCandidateInput>) {
    for g in scans {
        let Some(finding_id) = g.finding_id else {
            if let Some(absorbed_id) = g.absorbed_by_finding_id.as_deref()
                && let Some(existing) = candidates.iter_mut().find(|c| c.finding_id.as_deref() == Some(absorbed_id))
            {
                for q in g.queries {
                    if !existing.queries.iter().any(|x| x.id == q.id) {
                        existing.queries.push(q);
                    }
                }
            }
            continue;
        };
        let table_name = format!("{}.{}", g.schema, g.table);
        let query_count = g.queries.len();
        candidates.push(IndexCandidateOutput {
            reason: t!(
                "view.advisor.plan_scan.reason",
                n = query_count,
                count = query_count.to_string(),
                table = &table_name,
                predicate = g.predicate.trim(),
                keys = format::list(&g.keys),
                rows = g.row_basis
            )
            .replace("  ", " "),
            verify: vec![
                t!("view.advisor.plan_scan.verify_plan", table = &g.table),
                t!("view.advisor.plan_scan.verify_compare"),
            ],
            schema: g.schema,
            table: g.table,
            keys: g.keys,
            include: Vec::new(),
            source: CandidateSourceOutput::PlanScan,
            sql: g.sql,
            filter: g.filter,
            widens: g.widens,
            queries: g.queries,
            requests: Vec::new(),
            db_time_share: g.db_time_share,
            lookups: None,
            estimated_improvement: None,
            table_rows: g.table_rows,
            writes_per_day: g.writes_per_day,
            write_cost: g.write_cost,
            finding_id: Some(finding_id),
        });
    }
}

pub struct EngineBuiltCandidateInput {
    pub schema: String,
    pub table: String,
    pub keys: Vec<String>,
    pub queries: Vec<AdviceQueryOutput>,
    pub db_time_share: Option<f64>,
    pub sql: Option<culprit_model::SuggestedSql>,
    pub table_rows: Option<f64>,
    pub writes_per_day: Option<f64>,
    pub write_cost: Option<String>,
    pub finding_id: Option<String>,
}

/// Merge engine-built index candidates into matching candidates or append new entries.
pub fn merge_engine_built_candidates(
    candidates: &mut Vec<IndexCandidateOutput>,
    groups: Vec<EngineBuiltCandidateInput>,
    engine_label: &str,
) {
    for g in groups {
        if g.keys.is_empty() {
            continue;
        }
        if let Some(existing) = candidates.iter_mut().find(|c| {
            same_table(&c.schema, &c.table, &g.schema, &g.table)
                && c.keys.len() >= g.keys.len()
                && lower_set(&c.keys[..g.keys.len()]) == lower_set(&g.keys)
        }) {
            for q in g.queries {
                if !existing.queries.iter().any(|x| x.id == q.id) {
                    existing.queries.push(q);
                }
            }
            continue;
        }
        let table_name = format!("{}.{}", g.schema, g.table);
        let query_count = g.queries.len();
        let mut reason = vec![t!(
            "view.advisor.engine_built.reason",
            n = query_count,
            count = query_count.to_string(),
            engine = engine_label,
            keys = format::list(&g.keys),
            table = &table_name
        )];
        if let Some(share) = g.db_time_share {
            reason.push(t!("view.advisor.engine_built.share", n = query_count, share = format::percent(share)));
        }
        candidates.push(IndexCandidateOutput {
            verify: vec![
                t!("view.advisor.engine_built.verify_explain", table = &g.table),
                t!("view.advisor.engine_built.verify_rescan"),
            ],
            schema: g.schema,
            table: g.table,
            keys: g.keys,
            include: Vec::new(),
            source: CandidateSourceOutput::EngineBuilt,
            reason: reason.join(" "),
            sql: g.sql,
            filter: None,
            widens: None,
            queries: g.queries,
            requests: Vec::new(),
            db_time_share: g.db_time_share,
            lookups: None,
            estimated_improvement: None,
            table_rows: g.table_rows,
            writes_per_day: g.writes_per_day,
            write_cost: g.write_cost,
            finding_id: g.finding_id,
        });
    }
}

pub struct ForeignKeyCandidateInput {
    pub schema: String,
    pub table: String,
    pub columns: Vec<String>,
    pub ref_table: String,
    pub rows: f64,
    pub slowed: Vec<AdviceQueryOutput>,
    pub through_key: Vec<AdviceQueryOutput>,
    pub parent_never_deletes_note: Option<String>,
    pub sql: Option<culprit_model::SuggestedSql>,
    pub writes_per_day: Option<f64>,
    pub write_cost: Option<String>,
    pub finding_id: Option<String>,
}

/// Merge unindexed foreign keys into existing matching candidates or append standalone foreign-key candidates.
pub fn merge_foreign_key_candidates(
    candidates: &mut Vec<IndexCandidateOutput>,
    foreign_keys: Vec<ForeignKeyCandidateInput>,
    is_query_history: &dyn Fn(&str) -> bool,
    recompute_share: &dyn Fn(&[&str]) -> Option<f64>,
) {
    let history = |c: &IndexCandidateOutput| !c.queries.is_empty() && c.queries.iter().all(|a| is_query_history(&a.id));
    for fk in foreign_keys {
        if let Some(planned) = candidates.iter_mut().find(|c| {
            same_table(&c.schema, &c.table, &fk.schema, &fk.table)
                && c.keys.len() >= fk.columns.len()
                && lower_set(&c.keys[..fk.columns.len()]) == lower_set(&fk.columns)
                && c.filter.is_none()
                && !history(c)
        }) {
            let added = fk.slowed.iter().filter(|q| !planned.queries.iter().any(|x| x.id == q.id)).count();
            if added > 0 {
                for q in fk.slowed {
                    if !planned.queries.iter().any(|x| x.id == q.id) {
                        planned.queries.push(q);
                    }
                }
                let ids: Vec<&str> = planned.queries.iter().map(|q| q.id.as_str()).collect();
                planned.db_time_share = recompute_share(&ids).or(planned.db_time_share);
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
            if planned.finding_id.is_none() {
                planned.finding_id = fk.finding_id;
            }
            continue;
        }
        let child = format!("{}.{}", fk.schema, fk.table);
        candidates.push(IndexCandidateOutput {
            reason: std::iter::once(t!(
                "view.advisor.foreign_key.reason",
                columns = format::list(&fk.columns),
                parent = &fk.ref_table,
                rows = format::count(fk.rows),
                child = &child
            ))
            .chain(fk.parent_never_deletes_note)
            .collect::<Vec<_>>()
            .join(" "),
            verify: vec![t!("view.advisor.foreign_key.verify", parent = &fk.ref_table, table = &fk.table)],
            schema: fk.schema,
            table: fk.table,
            keys: fk.columns,
            include: Vec::new(),
            source: CandidateSourceOutput::ForeignKey,
            sql: fk.sql,
            filter: None,
            widens: None,
            queries: fk.through_key.into_iter().take(5).collect(),
            requests: Vec::new(),
            db_time_share: None,
            lookups: None,
            estimated_improvement: None,
            table_rows: Some(fk.rows),
            writes_per_day: fk.writes_per_day,
            write_cost: fk.write_cost,
            finding_id: fk.finding_id,
        });
    }
}

pub struct PruneCandidatesContext<'a> {
    pub profile: &'a Profile,
    pub database: &'a str,
    pub tables: &'a [(&'a str, &'a str)],
    pub inactive_findings: &'a HashSet<&'a str>,
    pub is_finding_actionable: &'a dyn Fn(&str) -> Option<bool>,
    pub is_query_stopped: &'a dyn Fn(&str) -> bool,
    pub share_of_queries: &'a dyn Fn(&[&str]) -> Option<f64>,
    pub work_is_material: &'a dyn Fn(&[&str]) -> bool,
}

/// Filter out candidates for dropped tables, inactive findings, or stopped/immaterial queries, and rank by DB time share.
pub fn prune_and_rank_candidates(
    ctx: &PruneCandidatesContext<'_>,
    candidates: &mut Vec<IndexCandidateOutput>,
) -> usize {
    for c in candidates.iter_mut() {
        if c.source == CandidateSourceOutput::ForeignKey || c.queries.iter().any(|q| !(ctx.is_query_stopped)(&q.id)) {
            let gone_ids: Vec<String> =
                c.queries.iter().filter(|q| (ctx.is_query_stopped)(&q.id)).map(|q| q.id.clone()).collect();
            let gone_refs: Vec<&str> = gone_ids.iter().map(String::as_str).collect();
            c.queries.retain(|q| !(ctx.is_query_stopped)(&q.id));
            if let (Some(share), Some(gone_share)) = (c.db_time_share, (ctx.share_of_queries)(&gone_refs)) {
                c.db_time_share = Some((share - gone_share).max(0.0)).filter(|s| *s > 0.0);
            }
        }
    }
    let before = candidates.len();
    candidates.retain(|c| {
        if c.source != CandidateSourceOutput::ForeignKey {
            if c.finding_id
                .as_deref()
                .and_then(|id| (ctx.is_finding_actionable)(id))
                .is_some_and(|actionable| !actionable)
            {
                return false;
            }
            let ids: Vec<&str> = c.queries.iter().map(|q| q.id.as_str()).collect();
            if !(ctx.work_is_material)(&ids) {
                return false;
            }
        }
        let table_known =
            ctx.tables.is_empty() || ctx.tables.iter().any(|(ts, tn)| same_table(ts, tn, &c.schema, &c.table));
        let all_stopped = c.finding_id.as_deref().is_some_and(|id| ctx.inactive_findings.contains(id))
            || (!c.queries.is_empty() && c.queries.iter().all(|q| (ctx.is_query_stopped)(&q.id)));
        table_known && !all_stopped
    });
    let skipped = before - candidates.len();
    if ctx.profile.advisor_strips_database_prefix() {
        for c in candidates.iter_mut() {
            c.reason = without_database(&c.reason, ctx.database, ctx.profile.grammar());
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

pub struct RedundantCleanupInput {
    pub schema: String,
    pub table: String,
    pub index: String,
    pub keys: Vec<String>,
    pub other: String,
    pub other_keys: Vec<String>,
    pub size_bytes: Option<f64>,
    pub reads: Option<f64>,
    pub writes: Option<f64>,
    pub exact_same_keys: bool,
    pub both_unused: bool,
    pub hide_sql: Option<culprit_model::AdviceSql>,
    pub drop_sql: Option<culprit_model::AdviceSql>,
    pub finding_id: Option<String>,
}

pub struct OverlapCleanupInput {
    pub schema: String,
    pub table: String,
    pub index: String,
    pub keys: Vec<String>,
    pub leading_key: String,
    pub other: String,
    pub other_keys: Vec<String>,
    pub other_reads: Option<f64>,
    pub size_bytes: Option<f64>,
    pub reads: Option<f64>,
    pub writes: Option<f64>,
    pub hide_sql: Option<culprit_model::AdviceSql>,
    pub finding_id: Option<String>,
}

pub struct UnusedCleanupInput {
    pub schema: String,
    pub table: String,
    pub index: String,
    pub keys: Vec<String>,
    pub size_bytes: Option<f64>,
    pub reads: Option<f64>,
    pub writes: Option<f64>,
    pub hide_sql: Option<culprit_model::AdviceSql>,
    pub backing_fk_name: Option<String>,
    pub finding_id: Option<String>,
}

pub struct InvalidCleanupInput {
    pub schema: String,
    pub table: String,
    pub index: String,
    pub keys: Vec<String>,
    pub size_bytes: Option<f64>,
    pub reads: Option<f64>,
    pub writes: Option<f64>,
    pub maintained_not_false: bool,
    pub drop_sql: Option<culprit_model::AdviceSql>,
    pub finding_id: Option<String>,
}

/// Assemble and rank index cleanups: duplicates/prefixes, overlaps, unused, and invalid indexes.
pub fn assemble_cleanups(
    since: &str,
    redundant: Vec<RedundantCleanupInput>,
    overlapping: Vec<OverlapCleanupInput>,
    unused: Vec<UnusedCleanupInput>,
    invalid: Vec<InvalidCleanupInput>,
    candidates: &[IndexCandidateOutput],
) -> Vec<IndexCleanupOutput> {
    let mut cleanups: Vec<IndexCleanupOutput> = Vec::new();
    for r in redundant {
        if r.both_unused {
            let reason = if r.exact_same_keys {
                t!("view.advisor.cleanup.unused_same_keys", since = since, other = &r.other)
            } else {
                t!("view.advisor.cleanup.unused_prefix", since = since, other = &r.other)
            };
            cleanups.push(IndexCleanupOutput {
                kind: CleanupKindOutput::Unused,
                schema: r.schema,
                table: r.table,
                index: r.index,
                keys: r.keys,
                other: Some(r.other),
                other_keys: r.other_keys,
                size_bytes: r.size_bytes,
                reads: r.reads,
                writes: r.writes,
                reason,
                sql: r.hide_sql.map(Into::into),
                caveats: Vec::new(),
                finding_id: r.finding_id,
            });
            continue;
        }
        let reason = if r.exact_same_keys {
            t!("view.advisor.cleanup.duplicate", other = &r.other)
        } else {
            t!("view.advisor.cleanup.prefix", other = &r.other)
        };
        let caveats = if r.exact_same_keys {
            Vec::new()
        } else {
            vec![t!("view.advisor.cleanup.prefix_caveat", index = &r.index)]
        };
        cleanups.push(IndexCleanupOutput {
            kind: if r.exact_same_keys { CleanupKindOutput::Duplicate } else { CleanupKindOutput::Prefix },
            schema: r.schema,
            table: r.table,
            index: r.index,
            keys: r.keys,
            other: Some(r.other),
            other_keys: r.other_keys,
            size_bytes: r.size_bytes,
            reads: r.reads,
            writes: r.writes,
            reason,
            sql: r.drop_sql.map(Into::into),
            caveats,
            finding_id: r.finding_id,
        });
    }
    for o in overlapping {
        let reason = t!(
            "view.advisor.cleanup.overlap",
            reads = format::count(o.reads.unwrap_or(0.0)),
            other = &o.other,
            other_reads = format::count(o.other_reads.unwrap_or(0.0)),
            key = &o.leading_key
        );
        let caveats = vec![t!("view.advisor.cleanup.overlap_caveat", index = &o.index)];
        cleanups.push(IndexCleanupOutput {
            kind: CleanupKindOutput::Overlap,
            schema: o.schema,
            table: o.table,
            index: o.index,
            keys: o.keys,
            other: Some(o.other),
            other_keys: o.other_keys,
            size_bytes: o.size_bytes,
            reads: o.reads,
            writes: o.writes,
            reason,
            sql: o.hide_sql.map(Into::into),
            caveats,
            finding_id: o.finding_id,
        });
    }
    let listed: Vec<(String, String, String)> =
        cleanups.iter().map(|c| (c.schema.clone(), c.table.clone(), c.index.clone())).collect();
    for u in unused {
        if listed.contains(&(u.schema.clone(), u.table.clone(), u.index.clone())) {
            continue;
        }
        let table_name = format!("{}.{}", u.schema, u.table);
        let reason = match u.writes.filter(|w| *w > 0.0) {
            Some(writes) => t!(
                "view.advisor.cleanup.unused_maintained",
                since = since,
                writes = format::count(writes),
                table = &table_name
            ),
            None => t!("view.advisor.cleanup.unused", since = since, table = &table_name),
        };
        cleanups.push(IndexCleanupOutput {
            kind: CleanupKindOutput::Unused,
            schema: u.schema,
            table: u.table,
            index: u.index,
            keys: u.keys,
            other: None,
            other_keys: Vec::new(),
            size_bytes: u.size_bytes,
            reads: u.reads,
            writes: u.writes,
            reason,
            sql: u.hide_sql.map(Into::into),
            caveats: u
                .backing_fk_name
                .map(|fk| vec![t!("view.advisor.cleanup.foreign_key_caveat", key = fk)])
                .unwrap_or_default(),
            finding_id: u.finding_id,
        });
    }
    for inv in invalid {
        if listed.contains(&(inv.schema.clone(), inv.table.clone(), inv.index.clone()))
            || candidates.iter().any(|c| {
                same_table(&c.schema, &c.table, &inv.schema, &inv.table)
                    && c.widens.as_deref().is_some_and(|w| w.eq_ignore_ascii_case(&inv.index))
            })
        {
            continue;
        }
        let table_name = format!("{}.{}", inv.schema, inv.table);
        let reason = if inv.maintained_not_false {
            t!("view.advisor.cleanup.invalid_maintained", table = &table_name)
        } else {
            t!("view.advisor.cleanup.invalid")
        };
        cleanups.push(IndexCleanupOutput {
            kind: CleanupKindOutput::Unused,
            schema: inv.schema,
            table: inv.table,
            index: inv.index,
            keys: inv.keys,
            other: None,
            other_keys: Vec::new(),
            size_bytes: inv.size_bytes,
            reads: inv.reads,
            writes: inv.writes,
            reason,
            sql: inv.drop_sql.map(Into::into),
            caveats: Vec::new(),
            finding_id: inv.finding_id,
        });
    }
    cleanups.sort_by(|a, b| b.size_bytes.unwrap_or(0.0).total_cmp(&a.size_bytes.unwrap_or(0.0)));
    cleanups
}

pub struct ScanHeavyTableInput {
    pub schema: String,
    pub table: String,
    pub rows: Option<f64>,
    pub indexes: f64,
    pub writes_per_day: Option<f64>,
    pub scans_total: f64,
    pub read_total: f64,
    pub days: f64,
    pub queries: Vec<AdviceQueryOutput>,
    pub finding_id: String,
}

pub struct ForwardedFetchesTableInput {
    pub schema: String,
    pub table: String,
    pub rows: Option<f64>,
    pub indexes: f64,
    pub writes_per_day: Option<f64>,
    pub forwarded: f64,
    pub per_day: Option<f64>,
    pub finding_id: String,
}

pub struct OverIndexedTableInput {
    pub schema: String,
    pub table: String,
    pub rows: Option<f64>,
    pub secondary_indexes: usize,
    pub writes_total: f64,
    pub writes_days: f64,
    pub writes_unit: &'static str,
    pub finding_id: String,
}

pub fn build_scan_heavy_table(
    input: ScanHeavyTableInput,
    counted: &dyn Fn(f64, f64, &str) -> String,
) -> TableAdviceOutput {
    let (scans, rows_read) = (input.scans_total / input.days, input.read_total / input.days);
    let reason = [
        t!(
            "view.advisor.table.scan_heavy",
            how_many = counted(input.scans_total, input.days, key!("common.noun.time")),
            rows = format::count(input.read_total)
        ),
        match input.queries.len() {
            0 => t!("view.advisor.table.scan_heavy_unexplained"),
            1 => t!("view.advisor.table.scan_heavy_explain_one"),
            _ => t!("view.advisor.table.scan_heavy_explain_many"),
        },
    ]
    .join(" ");
    TableAdviceOutput {
        kind: TableAdviceKindOutput::ScanHeavy,
        schema: input.schema,
        table: input.table,
        reason,
        rows: input.rows,
        indexes: Some(input.indexes),
        writes_per_day: input.writes_per_day,
        full_scans_per_day: per_day_is_measured(input.days).then_some(scans),
        rows_scanned_per_day: per_day_is_measured(input.days).then_some(rows_read),
        forwarded_per_day: None,
        sql: None,
        queries: input.queries,
        finding_id: Some(input.finding_id),
    }
}

pub fn build_forwarded_fetches_table(input: ForwardedFetchesTableInput, since: &str) -> TableAdviceOutput {
    TableAdviceOutput {
        kind: TableAdviceKindOutput::ForwardedFetches,
        schema: input.schema,
        table: input.table,
        reason: t!("view.advisor.table.forwarded", count = format::count(input.forwarded), since = since),
        rows: input.rows,
        indexes: Some(input.indexes),
        writes_per_day: input.writes_per_day,
        full_scans_per_day: None,
        rows_scanned_per_day: None,
        forwarded_per_day: input.per_day,
        sql: None,
        queries: Vec::new(),
        finding_id: Some(input.finding_id),
    }
}

pub fn build_over_indexed_table(
    input: OverIndexedTableInput,
    counted: &dyn Fn(f64, f64, &str) -> String,
) -> TableAdviceOutput {
    let writes = input.writes_total / input.writes_days;
    TableAdviceOutput {
        kind: TableAdviceKindOutput::OverIndexed,
        schema: input.schema,
        table: input.table,
        reason: t!(
            "view.advisor.table.over_indexed",
            count = input.secondary_indexes.to_string(),
            how_many = counted(input.writes_total, input.writes_days, input.writes_unit)
        ),
        rows: input.rows,
        indexes: Some(input.secondary_indexes as f64),
        writes_per_day: per_day_is_measured(input.writes_days).then_some(writes),
        full_scans_per_day: None,
        rows_scanned_per_day: None,
        forwarded_per_day: None,
        sql: None,
        queries: Vec::new(),
        finding_id: Some(input.finding_id),
    }
}

pub struct AdvisorNotesInput<'a> {
    pub source_notes: Vec<String>,
    pub rewrite_query_ids: Vec<&'a str>,
    pub has_index_usage: bool,
    pub watched_long_enough: bool,
    pub watched_days: Option<f64>,
    pub counters_may_be_reset: bool,
    pub has_query_plans: bool,
    pub partition_copies: usize,
    pub small_foreign_keys: Option<(usize, f64, &'a str)>,
    pub skipped: usize,
}

pub fn collect_notes(input: AdvisorNotesInput<'_>) -> Vec<String> {
    let mut notes = input.source_notes;
    if !input.rewrite_query_ids.is_empty() {
        notes.push(t!("view.advisor.note.rewrites", queries = input.rewrite_query_ids.join(", ")));
    }
    if !input.has_index_usage {
        notes.push(t!("view.advisor.note.no_index_usage"));
    } else if !input.watched_long_enough {
        let counted = input.watched_days.map(|d| format::duration(d * 86_400_000.0));
        notes.push(match (input.counters_may_be_reset, counted) {
            (true, Some(span)) => t!("view.advisor.note.counted_maybe_reset", span = span),
            (true, None) => t!("view.advisor.note.counted_maybe_reset_unknown"),
            (false, Some(span)) => t!("view.advisor.note.counted", span = span),
            (false, None) => t!("view.advisor.note.counted_unknown"),
        });
    }
    if !input.has_query_plans {
        notes.push(t!("view.advisor.note.no_plans"));
    }
    if input.partition_copies > 0 {
        notes.push(t!(
            "view.advisor.note.partition_copies",
            n = input.partition_copies,
            count = input.partition_copies.to_string()
        ));
    }
    if let Some((small, threshold, finding_title)) = input.small_foreign_keys {
        notes.push(t!(
            "view.advisor.note.small_foreign_keys",
            count = small.to_string(),
            rows = format::count(threshold),
            finding = finding_title
        ));
    }
    if input.skipped > 0 {
        notes.push(t!("view.advisor.note.skipped", n = input.skipped, count = input.skipped.to_string()));
    }
    notes
}

pub fn has_capability(capabilities: &[Capability], cap: Capability) -> bool {
    capabilities.contains(&cap)
}
