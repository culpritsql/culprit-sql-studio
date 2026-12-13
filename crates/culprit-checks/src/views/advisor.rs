//! Portable index advisor: merges engine-built, plan-scan, and foreign-key candidates alongside
//! engine-supplied optimizer candidates, prunes dropped/stopped items, ranks candidates, assembles
//! cleanups, table advice, and advisor notes.

use crate::indexes::{
    CounterReading,
    catalog::{CatalogReview, IndexFinding},
    foreign_keys::FK_OWN_FINDING_ROWS,
};
use crate::refine::RefinableFinding;
use crate::workload_evidence::RecordedStatements;
use culprit_model::finding::{FindingRole, SubjectKind};
use culprit_model::{Capability, ServerInfo, SourceOutcome};

use culprit_check_kit::index_findings::lower_set;
use culprit_model::dialect::lexical::unquote_identifier;
use culprit_model::{
    EngineId, format, t,
    workload::{QueryStat, Workload},
};
use culprit_plans::insights::EngineBuiltIndex;

use culprit_model::reports::advice::{AdviceQuery, CandidateSource, IndexAdvice, IndexCandidate};

mod admission;
mod cleanup;
pub mod tables;

/// An index the engine builds for itself, with the statements whose
/// plans build it.
pub struct EngineBuiltGroup<'a, P, C, V, W> {
    pub schema: String,
    pub table: String,
    /// The table as the plan named it, which the plan-insights finding's id uses.
    pub plan_table: String,
    pub keys: Vec<String>,
    pub queries: Vec<&'a QueryStat<P, C, V, W>>,
}

pub fn same_table(a_schema: &str, a_table: &str, b_schema: &str, b_table: &str) -> bool {
    a_schema.eq_ignore_ascii_case(b_schema) && a_table.eq_ignore_ascii_case(b_table)
}

/// Link to the exact finding emitted by the selected rule, including out-of-tree owners.
/// A table with conflicting findings has no unambiguous link.
pub fn engine_built_finding_links(
    findings: &[impl crate::refine::RefinableFinding],
) -> impl Fn(&str) -> Option<String> + '_ {
    use culprit_model::finding::FindingCause;
    let mut by_table = std::collections::HashMap::new();
    for item in findings {
        let finding = item.finding();
        if item.facts().refine_role == Some(FindingRole::PlanInsights)
            && item.facts().cause == Some(FindingCause::AutomaticIndex)
            && finding.subject.kind == SubjectKind::Table
        {
            by_table
                .entry(finding.subject.name.to_ascii_lowercase())
                .and_modify(|link| *link = None)
                .or_insert(Some(&finding.id));
        }
    }
    move |table| by_table.get(&table.to_ascii_lowercase()).copied().flatten().map(ToString::to_string)
}

/// Resolve and group engine-built index hints across application statements against catalog table names.
pub fn group_engine_built<'a, P, C, V, W>(
    tables: &[(&str, &str)],
    query_hints: impl IntoIterator<Item = (&'a QueryStat<P, C, V, W>, Vec<EngineBuiltIndex>)>,
) -> Vec<EngineBuiltGroup<'a, P, C, V, W>> {
    let mut out: Vec<EngineBuiltGroup<'a, P, C, V, W>> = Vec::new();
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

pub fn advice_query<P, C, V, W>(workload: Option<&Workload<P, C, V, W>>, q: &QueryStat<P, C, V, W>) -> AdviceQuery {
    AdviceQuery {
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

pub fn catalog_incomplete(connection: String, engine: EngineId, taken_at: String, reason: String) -> IndexAdvice {
    IndexAdvice {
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
    pub queries: Vec<AdviceQuery>,
    pub db_time_share: Option<f64>,
    pub table_rows: Option<f64>,
    pub writes_per_day: Option<f64>,
    pub write_cost: Option<String>,
    pub finding_id: Option<String>,
    pub absorbed_by_finding_id: Option<String>,
}

/// Merge plan-scan candidates: scans folded into a missing-index finding lend their queries to that candidate.
fn merge_plan_scan_candidates(candidates: &mut Vec<IndexCandidate>, scans: Vec<PlanScanCandidateInput>) {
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
        candidates.push(IndexCandidate {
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
            source: CandidateSource::PlanScan,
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
    pub queries: Vec<AdviceQuery>,
    pub db_time_share: Option<f64>,
    pub sql: Option<culprit_model::SuggestedSql>,
    pub table_rows: Option<f64>,
    pub writes_per_day: Option<f64>,
    pub write_cost: Option<String>,
    pub finding_id: Option<String>,
}

/// Merge engine-built index candidates into matching candidates or append new entries.
fn merge_engine_built_candidates(
    candidates: &mut Vec<IndexCandidate>,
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
        candidates.push(IndexCandidate {
            verify: vec![
                t!("view.advisor.engine_built.verify_explain", table = &g.table),
                t!("view.advisor.engine_built.verify_rescan"),
            ],
            schema: g.schema,
            table: g.table,
            keys: g.keys,
            include: Vec::new(),
            source: CandidateSource::EngineBuilt,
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
    pub slowed: Vec<AdviceQuery>,
    pub through_key: Vec<AdviceQuery>,
    pub parent_never_deletes_note: Option<String>,
    pub sql: Option<culprit_model::SuggestedSql>,
    pub writes_per_day: Option<f64>,
    pub write_cost: Option<String>,
    pub finding_id: Option<String>,
}

/// Merge unindexed foreign keys into existing matching candidates or append standalone foreign-key candidates.
fn merge_foreign_key_candidates<P, C, V, W>(
    candidates: &mut Vec<IndexCandidate>,
    foreign_keys: Vec<ForeignKeyCandidateInput>,
    statements: &RecordedStatements<'_, P, C, V, W>,
) {
    for fk in foreign_keys {
        if let Some(planned) = candidates.iter_mut().find(|c| {
            same_table(&c.schema, &c.table, &fk.schema, &fk.table)
                && c.keys.len() >= fk.columns.len()
                && lower_set(&c.keys[..fk.columns.len()]) == lower_set(&fk.columns)
                && c.filter.is_none()
                && !admission::all_historical(c, statements)
        }) {
            let added = fk.slowed.iter().filter(|q| !planned.queries.iter().any(|x| x.id == q.id)).count();
            if added > 0 {
                for q in fk.slowed {
                    if !planned.queries.iter().any(|x| x.id == q.id) {
                        planned.queries.push(q);
                    }
                }
                planned.db_time_share =
                    statements.share(planned.queries.iter().map(|q| q.id.as_str())).or(planned.db_time_share);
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
        candidates.push(IndexCandidate {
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
            source: CandidateSource::ForeignKey,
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

/// Candidate evidence before merges, in the order the advisor considers each source.
pub struct CandidateSources {
    pub optimizer: Vec<IndexCandidate>,
    pub scans: Vec<PlanScanCandidateInput>,
    pub engine_built: Vec<EngineBuiltCandidateInput>,
    pub foreign_keys: Vec<ForeignKeyCandidateInput>,
}

/// A single catalog and workload observation window underpin every action in this report.
pub struct Advisor<'a, F, P, C, V, W> {
    pub catalog: &'a CatalogReview<'a>,
    pub connection: &'a str,
    pub server: &'a ServerInfo,
    pub findings: &'a [F],
    pub workload: Option<&'a Workload<P, C, V, W>>,
    pub sources: &'a [SourceOutcome],
    pub reading: CounterReading,
    pub counters_may_be_reset: bool,
    pub rewrite_query_ids: Vec<&'a str>,
}

impl<F: RefinableFinding, P, C, V, W> Advisor<'_, F, P, C, V, W> {
    pub fn compose(
        self,
        sources: CandidateSources,
        rows: Vec<tables::TableActivity<'_>>,
        cleanup_link: impl Fn(usize, IndexFinding) -> Option<String>,
        small_foreign_keys: impl FnOnce() -> usize,
    ) -> IndexAdvice {
        let statements = RecordedStatements::new(self.workload, self.sources);
        let observed = admission::ObservedTables::new(rows);
        let profile = self.catalog.profile;
        let mut candidates = sources.optimizer;
        merge_plan_scan_candidates(&mut candidates, sources.scans);
        merge_engine_built_candidates(&mut candidates, sources.engine_built, profile.label());
        merge_foreign_key_candidates(&mut candidates, sources.foreign_keys, &statements);
        let skipped = admission::prune_and_rank(
            profile,
            &self.server.database,
            &observed,
            self.findings,
            &statements,
            &mut candidates,
        );
        let since = self.reading.period.say();
        let mut cleanups = cleanup::index_cleanups(
            self.catalog,
            self.server,
            &since,
            &candidates,
            |schema, table| observed.unique(schema, table).and_then(|row| row.kind),
            cleanup_link,
        );
        cleanups.retain(|row| !observed.ambiguous(&row.schema, &row.table));
        let tables =
            tables::table_advice(self.catalog, observed.roots(), self.findings, &statements, self.reading, &since);
        IndexAdvice {
            connection: self.connection.to_owned(),
            engine: Some(self.server.engine.clone()),
            taken_at: self.catalog.taken_at.to_owned(),
            counters: if self.server.has(Capability::IndexUsage) { since } else { String::new() },
            candidates,
            cleanups,
            tables,
            notes: self.notes(skipped, small_foreign_keys),
        }
    }

    fn notes(&self, skipped: usize, small_foreign_keys: impl FnOnce() -> usize) -> Vec<String> {
        let catalog = self.catalog;
        let profile = catalog.profile;
        let mut notes: Vec<String> = profile
            .server_policy(self.server)
            .ok()
            .and_then(|policy| profile.index_advice_sources(policy, self.workload.is_some()))
            .into_iter()
            .collect();
        if !self.rewrite_query_ids.is_empty() {
            notes.push(t!("view.advisor.note.rewrites", queries = self.rewrite_query_ids.join(", ")));
        }
        if !self.server.has(Capability::IndexUsage) {
            notes.push(t!("view.advisor.note.no_index_usage"));
        } else if !catalog.usage.covers_week() {
            let counted = catalog.usage.watched_days.map(|d| format::duration(d * 86_400_000.0));
            notes.push(match (self.counters_may_be_reset, counted) {
                (true, Some(span)) => t!("view.advisor.note.counted_maybe_reset", span = span),
                (true, None) => t!("view.advisor.note.counted_maybe_reset_unknown"),
                (false, Some(span)) => t!("view.advisor.note.counted", span = span),
                (false, None) => t!("view.advisor.note.counted_unknown"),
            });
        }
        if !self.server.has(Capability::QueryPlans) {
            notes.push(t!("view.advisor.note.no_plans"));
        }
        // A partition's copy can remain unread because the engine prunes it.
        // Assess the parent instead of recommending individual copies for removal.
        let partition_copies = catalog.rows.iter().filter(|row| row.index.partition_of.is_some()).count();
        if partition_copies > 0 {
            notes.push(t!(
                "view.advisor.note.partition_copies",
                n = partition_copies,
                count = partition_copies.to_string()
            ));
        }
        if let Some(aggregate) = self.findings.iter().find(|f| {
            f.facts().refine_role == Some(FindingRole::UnindexedForeignKey)
                && f.finding().subject.kind == SubjectKind::Database
        }) {
            let small = small_foreign_keys();
            notes.push(t!(
                "view.advisor.note.small_foreign_keys",
                count = small.to_string(),
                rows = format::count(FK_OWN_FINDING_ROWS),
                finding = aggregate.finding().title.as_str()
            ));
        }
        if skipped > 0 {
            notes.push(t!("view.advisor.note.skipped", n = skipped, count = skipped.to_string()));
        }
        notes
    }
}
