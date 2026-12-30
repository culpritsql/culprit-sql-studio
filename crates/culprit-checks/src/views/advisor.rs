//! Portable index advisor: merges engine-built, plan-scan, and foreign-key candidates alongside
//! engine-supplied optimizer candidates, prunes dropped/stopped items, ranks candidates, assembles
//! cleanups, table advice, and advisor notes.

use crate::heavy_query::RewriteCatalog;
use crate::index_changes::{IndexChange, IndexChanges};
use crate::indexes::{catalog::CatalogReview, filter_groups::ScanGroup, foreign_keys::FK_OWN_FINDING_ROWS};
use crate::refine::{RefinableFinding, RefinePlan, RefineTable, where_to_change};
use crate::table_catalog::TableCatalogIndex;
use crate::workload_evidence::RecordedStatements;
use culprit_model::finding::{FindingRole, SubjectKind};
use culprit_model::refinement::{BeforeFix, WhereToChange};
use culprit_model::{
    Capability, LocalizedText, ServerInfo, SourceOutcome,
    i18n::{Message, ReportText},
    message,
};
use culprit_plans::insights::PlanInput;

use culprit_check_kit::counter_period::CounterWindow;
use culprit_check_kit::index_findings::{advice_query, links::CatalogLinks, lower_set};
use culprit_model::catalog::{ConstraintIssue, ForeignKey, Setting};
use culprit_model::plan::PortablePlan;
use culprit_model::{
    EngineId, format, t,
    workload::{QueryStat, Workload},
};

use culprit_model::reports::advice::{AdviceGap, AdviceList, IndexAdvice, IndexCandidate, UnjudgedAdvice};

mod admission;
mod candidates;
mod cleanup;
pub mod tables;

/// An index the engine builds for itself, with the statements whose
/// plans build it.
pub struct EngineBuiltGroup<'a, P, C, V, W> {
    pub schema: String,
    pub table: String,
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
) -> impl Fn(&str, &str) -> Option<String> + '_ {
    use culprit_model::finding::FindingCause;
    let mut by_table = std::collections::HashMap::new();
    for item in findings {
        let finding = item.finding();
        if item.facts().refine_role == Some(FindingRole::PlanInsights)
            && item.facts().cause == Some(FindingCause::AutomaticIndex)
            && let Some((schema, table)) = crate::refine::table_subject(item)
        {
            by_table
                .entry(crate::table_catalog::folded_key(schema, table))
                .and_modify(|link| *link = None)
                .or_insert(Some(&finding.id));
        }
    }
    move |schema, table| {
        by_table.get(&crate::table_catalog::folded_key(schema, table)).copied().flatten().map(ToString::to_string)
    }
}

/// Admit a statement once for both automatic indexes and alternative rewrites.
/// The pasted plan's owner determines whether its source was a monitoring query.
pub fn application_plans<'a, P: RefinePlan, C, V, W>(
    queries: &'a [QueryStat<P, C, V, W>],
    plans: culprit_model::CheckPlans<'_>,
) -> impl Iterator<Item = (&'a QueryStat<P, C, V, W>, PlanInput<'a>)> {
    queries.iter().filter_map(move |query| {
        let plan = query.plan.as_ref()?.admitted_input(Some(plans))?;
        (!plan.policy().is_monitoring_text(&query.text)).then_some((query, plan))
    })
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

pub fn catalog_incomplete(
    connection: String,
    engine: EngineId,
    taken_at: String,
    reason: LocalizedText,
) -> IndexAdvice {
    IndexAdvice {
        connection,
        engine: Some(engine),
        taken_at,
        counters: ReportText::default(),
        candidates: Vec::new(),
        cleanups: Vec::new(),
        tables: Vec::new(),
        totals: Default::default(),
        rewrites: Vec::new(),
        notes: vec![message!("view.advisor.note.catalog_incomplete", reason = reason).into()],
        unjudged: [AdviceList::Candidates, AdviceList::Cleanups, AdviceList::Tables]
            .map(|list| unjudged(list, AdviceGap::Definitions, message!("view.advisor.unjudged.definitions")))
            .into(),
    }
}

fn unjudged(list: AdviceList, gap: AdviceGap, why: Message) -> UnjudgedAdvice {
    UnjudgedAdvice { list, gap, why: why.into() }
}

/// Original measurements used to build the advisor's candidate list.
pub struct CandidateSources<'a, Covered> {
    pub scans: Vec<ScanGroup<'a>>,
    pub constraints: &'a [ConstraintIssue],
    pub catalog_for_key: Covered,
    pub plans: culprit_model::CheckPlans<'a>,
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
    pub settings: &'a [Setting],
    pub reading: CounterWindow,
}

impl<'a, F: RefinableFinding, P, C, V, W, T: RefineTable> Advisor<'a, F, P, C, V, W, T> {
    pub fn compose(
        self,
        sources: CandidateSources<'a, impl Fn(&ForeignKey) -> bool>,
        optimizer: impl FnOnce(&CatalogLinks<'_>) -> Vec<IndexCandidate>,
    ) -> IndexAdvice
    where
        P: RefinePlan,
    {
        let statements = RecordedStatements::new(self.workload, self.sources);
        let observed = &self.tables;
        let profile = self.catalog.profile;
        let links = crate::indexes::catalog::finding_links(self.findings);
        let mut candidates = optimizer(&links);
        self.merge_plan_scans(&mut candidates, sources.scans, &links);
        let hints = application_plans(statements.queries(), sources.plans).collect::<Vec<_>>();
        let plans_read = hints.len();
        let built = group_engine_built(
            self.server.wire(),
            profile.grammar(),
            observed.rows(),
            hints.iter().map(|(query, plan)| (*query, plan.wire())),
        );
        self.merge_engine_built(&mut candidates, built);
        let rewrites = hints
            .into_iter()
            .filter(|(query, _)| !statements.is_history(query))
            .filter_map(|(query, plan)| {
                let catalog = RewriteCatalog {
                    plan: plan.policy().plan,
                    database: &self.server.wire().database,
                    indexes: self.catalog.rows.iter().copied(),
                    // The advisor is available only after catalog admission.
                    qualified: true,
                };
                catalog.statement_rewrite(query, plan).map(|_| advice_query(self.workload, query))
            })
            .collect::<Vec<_>>();
        let small_foreign_keys = self.merge_foreign_keys(
            &mut candidates,
            &statements,
            sources.catalog_for_key,
            sources.plans,
            sources.constraints,
            &links,
        );
        let skipped = admission::prune_and_rank(observed, self.findings, &statements, &mut candidates);
        let since = self.reading.period.say();
        let changes = IndexChanges::observe(profile, self.server.wire(), self.catalog.taken_at);
        for candidate in &mut candidates {
            let Some(sql) = &candidate.sql else { continue };
            let change = IndexChange::by_adding(sql, profile.grammar());
            let table = observed.unique(&candidate.schema, &candidate.table);
            match changes.as_ref().and_then(|changes| changes.before(&change, table)) {
                Some((BeforeFix::EndIndexOperation, first)) => {
                    candidate.reason = [first.render(), candidate.reason.to_string()].join(" ").into();
                }
                Some((BeforeFix::LookForBuild, look)) => candidate.verify.insert(0, look.into()),
                None => {}
            }
        }
        let mut cleanups = cleanup::index_cleanups(
            self.catalog,
            self.server.wire(),
            &since,
            &candidates,
            changes.as_ref(),
            |row| observed.unique(&row.index.schema, &row.index.table),
            &links,
        );
        cleanups.retain(|row| !observed.ambiguous(&row.schema, &row.table));
        let tables = tables::table_advice(self.catalog, observed.roots(), self.findings, &statements, self.reading);
        let unjudged = self.unjudged(plans_read > 0);
        let mut advice = IndexAdvice {
            connection: self.connection.to_owned(),
            engine: Some(self.server.engine().id()),
            taken_at: self.catalog.taken_at.to_owned(),
            counters: if self.server.wire().has(Capability::IndexUsage) { since } else { String::new() }.into(),
            candidates,
            cleanups,
            tables,
            totals: Default::default(),
            rewrites,
            notes: self.notes(skipped, small_foreign_keys).into_iter().map(Into::into).collect(),
            unjudged,
        };
        advice.totals = advice.totals();
        advice
    }

    /// Which lists stay silent for lack of evidence. The definitions were read, so whatever needs only them is judged.
    fn unjudged(&self, plans_read: bool) -> Vec<UnjudgedAdvice> {
        if self.tables.is_empty() {
            return Vec::new();
        }
        let has = |capability| self.server.wire().has(capability);
        let add = match self.workload {
            None => Some((AdviceGap::NoQueryHistory, message!("view.advisor.unjudged.no_query_history"))),
            Some(_) if plans_read || has(Capability::MissingIndexes) => None,
            Some(_) => Some((AdviceGap::NoPlans, message!("view.advisor.unjudged.no_plans"))),
        };
        let clean_up = if !has(Capability::IndexUsage) {
            Some((AdviceGap::NoUsageCounters, message!("view.advisor.unjudged.no_usage")))
        } else if self.catalog.usage.scope.is_none() {
            Some((AdviceGap::OtherServers, message!("view.advisor.unjudged.other_servers")))
        } else if !self.catalog.usage.covers_week() {
            Some((AdviceGap::YoungUsageCounters, message!("view.advisor.unjudged.young_usage")))
        } else {
            None
        };
        // Full scans, moved rows and indexes that cost more than they serve all show in counters of the table or its
        // indexes. An engine that doesn't count full scans still counts the others, and its plans show the scans.
        let counted = has(Capability::IndexUsage)
            || self.tables.roots().map(|row| row.table_stat()).any(|table| {
                table.seq_scans.is_some() || culprit_check_kit::index_findings::table_row_writes(table).is_some()
            });
        let tables = if !counted {
            Some((AdviceGap::NoUsageCounters, message!("view.advisor.unjudged.no_table_usage")))
        } else if self
            .tables
            .roots()
            .all(|row| self.reading.of_table(Some(row.table_stat()), self.catalog.taken_at).days.is_none())
        {
            Some((AdviceGap::YoungUsageCounters, message!("view.advisor.unjudged.young_table_usage")))
        } else {
            None
        };
        [(AdviceList::Candidates, add), (AdviceList::Cleanups, clean_up), (AdviceList::Tables, tables)]
            .into_iter()
            .filter_map(|(list, gap)| gap.map(|(gap, why)| unjudged(list, gap, why)))
            .collect()
    }

    fn notes(&self, skipped: usize, small_foreign_keys: usize) -> Vec<String> {
        let catalog = self.catalog;
        let profile = catalog.profile;
        let elsewhere = WhereToChange::of(self.settings).map(|place| where_to_change::said(place).render());
        let mut notes: Vec<String> = elsewhere.into_iter().collect();
        let sources = profile
            .server_policy(self.server.wire())
            .ok()
            .and_then(|policy| profile.index_advice_sources(policy, self.workload.is_some()));
        notes.extend(sources);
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
                count = format::digits(partition_copies.to_string())
            ));
        }
        if let Some(aggregate) = self.findings.iter().find(|f| {
            f.facts().refine_role == Some(FindingRole::UnindexedForeignKey)
                && f.finding().subject.kind == SubjectKind::Database
        }) {
            let small = small_foreign_keys;
            notes.push(t!(
                "view.advisor.note.small_foreign_keys",
                count = format::digits(small.to_string()),
                rows = format::count(FK_OWN_FINDING_ROWS),
                finding = aggregate.finding().recorded_title().message().render()
            ));
        }
        if skipped > 0 {
            notes.push(t!("view.advisor.note.skipped", n = skipped, count = format::digits(skipped.to_string())));
        }
        notes
    }
}

#[cfg(test)]
mod tests;
