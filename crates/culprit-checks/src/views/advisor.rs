//! Portable index advisor: merges engine-built, plan-scan, and foreign-key candidates alongside
//! engine-supplied optimizer candidates, prunes dropped/stopped items, ranks candidates, assembles
//! cleanups, table advice, and advisor notes.

use crate::indexes::{
    catalog::{CatalogReview, IndexFinding},
    filter_groups::ScanGroup,
    foreign_keys::{FK_OWN_FINDING_ROWS, Measurements},
};
use crate::refine::{RefinableFinding, RefineTable};
use crate::table_catalog::TableCatalogIndex;
use crate::workload_evidence::RecordedStatements;
use culprit_model::finding::{FindingRole, SubjectKind};
use culprit_model::{Capability, ServerInfo, SourceOutcome};

use culprit_check_kit::counter_period::CounterWindow;
use culprit_check_kit::index_findings::lower_set;
use culprit_model::catalog::{ConstraintIssue, ForeignKey};
use culprit_model::plan::PortablePlan;
use culprit_model::{
    EngineId, format, t,
    workload::{QueryStat, Workload},
};

use culprit_model::reports::advice::{AdviceQuery, IndexAdvice, IndexCandidate};

mod admission;
mod candidates;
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
    server: &ServerInfo,
    grammar: &culprit_model::GrammarProfile,
    tables: &[impl RefineTable],
    query_hints: impl IntoIterator<Item = (&'a QueryStat<P, C, V, W>, &'a PortablePlan)>,
) -> Vec<EngineBuiltGroup<'a, P, C, V, W>> {
    let names = TableCatalogIndex::build(tables, grammar);
    let mut groups = Vec::new();
    let mut positions = std::collections::HashMap::new();
    for (q, plan) in query_hints {
        for node in plan.nodes() {
            let Some((target, keys)) = node.automatic_index_target() else { continue };
            let Some(position) = names.plan_relation(&server.database, target, grammar) else { continue };
            let table = tables[position].table_stat();
            let entry = positions.entry((position, lower_set(keys))).or_insert_with(|| {
                groups.push(EngineBuiltGroup {
                    schema: table.schema.clone(),
                    table: table.name.clone(),
                    plan_table: target.relation.as_str().to_owned(),
                    keys: keys.to_owned(),
                    queries: Vec::new(),
                });
                groups.len() - 1
            });
            let group = &mut groups[*entry];
            if !group.queries.iter().any(|existing| existing.id == q.id) {
                group.queries.push(q);
            }
        }
    }
    groups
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

/// Original measurements used to build the advisor's candidate list.
pub struct CandidateSources<'a, P, C, V, W, M> {
    pub optimizer: Vec<IndexCandidate>,
    pub scans: Vec<ScanGroup<'a>>,
    pub engine_built: Vec<EngineBuiltGroup<'a, P, C, V, W>>,
    pub constraints: &'a [ConstraintIssue],
    pub foreign_keys: M,
}

/// Bound finding identifiers are supplied by the registered checks.
pub trait FindingLinks {
    fn filtered_scan(&self, group: &ScanGroup<'_>) -> Option<String>;
    fn foreign_key(&self, key: &ForeignKey) -> Option<String>;
    fn cleanup(&self, position: usize, finding: IndexFinding) -> Option<String>;
}

/// A single catalog and workload observation window underpin every action in this report.
pub struct Advisor<'a, F, P, C, V, W, T: RefineTable> {
    pub catalog: &'a CatalogReview<'a>,
    pub connection: &'a str,
    pub server: culprit_model::ResolvedServer<'a>,
    pub policies: &'a culprit_check_kit::engine_policy::AnalysisPolicies,
    pub tables: tables::ObservedTables<'a, T>,
    pub findings: &'a [F],
    pub workload: Option<&'a Workload<P, C, V, W>>,
    pub sources: &'a [SourceOutcome],
    pub reading: CounterWindow,
    pub rewrite_query_ids: Vec<&'a str>,
}

impl<'a, F: RefinableFinding, P, C, V, W, T: RefineTable> Advisor<'a, F, P, C, V, W, T> {
    pub fn compose(
        self,
        sources: CandidateSources<'a, P, C, V, W, impl Measurements>,
        links: &impl FindingLinks,
    ) -> IndexAdvice {
        let statements = RecordedStatements::new(self.workload, self.sources);
        let observed = &self.tables;
        let profile = self.catalog.profile;
        let mut candidates = sources.optimizer;
        self.merge_plan_scans(&mut candidates, sources.scans, links);
        self.merge_engine_built(&mut candidates, sources.engine_built);
        let small_foreign_keys =
            self.merge_foreign_keys(&mut candidates, &statements, &sources.foreign_keys, sources.constraints, links);
        let skipped = admission::prune_and_rank(
            profile,
            &self.server.wire().database,
            observed,
            self.findings,
            &statements,
            &mut candidates,
        );
        let since = self.reading.period.say();
        let mut cleanups = cleanup::index_cleanups(
            self.catalog,
            self.server.wire(),
            &since,
            &candidates,
            |schema, table| observed.unique(schema, table).and_then(|row| row.kind.as_deref()),
            |position, kind| links.cleanup(position, kind),
        );
        cleanups.retain(|row| !observed.ambiguous(&row.schema, &row.table));
        let tables =
            tables::table_advice(self.catalog, observed.roots(), self.findings, &statements, self.reading, &since);
        IndexAdvice {
            connection: self.connection.to_owned(),
            engine: Some(self.server.engine().id()),
            taken_at: self.catalog.taken_at.to_owned(),
            counters: if self.server.wire().has(Capability::IndexUsage) { since } else { String::new() },
            candidates,
            cleanups,
            tables,
            notes: self.notes(skipped, small_foreign_keys),
        }
    }

    fn notes(&self, skipped: usize, small_foreign_keys: usize) -> Vec<String> {
        let catalog = self.catalog;
        let profile = catalog.profile;
        let mut notes: Vec<String> = profile
            .server_policy(self.server.wire())
            .ok()
            .and_then(|policy| profile.index_advice_sources(policy, self.workload.is_some()))
            .into_iter()
            .collect();
        if !self.rewrite_query_ids.is_empty() {
            notes.push(t!("view.advisor.note.rewrites", queries = self.rewrite_query_ids.join(", ")));
        }
        if !self.server.wire().has(Capability::IndexUsage) {
            notes.push(t!("view.advisor.note.no_index_usage"));
        } else if !catalog.usage.covers_week() {
            let counted = catalog.usage.watched_days.map(|d| format::duration(d * 86_400_000.0));
            notes.push(match (self.reading.may_have_reset, counted) {
                (true, Some(span)) => t!("view.advisor.note.counted_maybe_reset", span = span),
                (true, None) => t!("view.advisor.note.counted_maybe_reset_unknown"),
                (false, Some(span)) => t!("view.advisor.note.counted", span = span),
                (false, None) => t!("view.advisor.note.counted_unknown"),
            });
        }
        if !self.server.wire().has(Capability::QueryPlans) {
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
            let small = small_foreign_keys;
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
