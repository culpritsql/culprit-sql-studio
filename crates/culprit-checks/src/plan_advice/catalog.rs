//! Qualify a plan's original requests against the catalog and this statement's measured work.
//! Only the host can use the admitted engine and full native definition to write a change.
use super::{lookup_output_columns, scan_filter_predicate};
use crate::indexes::filter_groups::ScanCatalog;
use crate::plan_presentation::{self, PlanInput};
use culprit_check_kit::engine_policy::{AnalysisPolicies, PlanAnalysisPolicy};
use culprit_check_kit::index_findings::plan_target_in;
use culprit_check_kit::index_findings::relation_target_in;
use culprit_check_kit::index_remedy::{IndexFix, IndexShape, MAX_INCLUDE};
use culprit_check_kit::plan_rule_labels::InsightRole;
use culprit_check_kit::predicate_columns::predicate_columns;
use culprit_model::catalog::ColumnInfo;
use culprit_model::engine_access::EngineAccess;
use culprit_model::finding::FindingCause;
use culprit_model::i18n::{Message, record};
use culprit_model::plan::{NativePlanFacts, PlanNode, PlanRegistration, PortablePlan};
use culprit_model::{EngineId, EngineOwners, Fix, PortablePlanRule, Severity, message};
use culprit_plans::insights::{InsightArea, PlanInsight, PlanInsights};

pub trait IndexChanges {
    fn definitions_unavailable(&self, access: EngineAccess) -> bool;
    fn omit_large(&self, schema: &str, table: &str, include: &mut Vec<String>) -> Option<Message>;
    fn table_gone(&self, table: &str) -> bool;
    fn fix(&self, shape: IndexShape<'_>, access: EngineAccess) -> IndexFix;
    fn widen(
        &self,
        definition: &culprit_model::catalog::IndexStat,
        include: &[String],
        access: EngineAccess,
    ) -> Option<Fix>;
}

/// All interpretations share the same admitted plan, rule owner and catalog.
pub struct CatalogAdvice<'a, C, A, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static> {
    pub catalog: C,
    pub changes: A,
    pub columns: &'a [ColumnInfo],
    pub statement: (&'a str, &'a str),
    pub material: bool,
    pub access: Option<EngineAccess>,
    pub input: PlanInput<'a, F>,
    pub registrations: &'a [PlanRegistration<F, E>],
    pub policies: &'a AnalysisPolicies,
}

impl<C: ScanCatalog, A: IndexChanges, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>
    CatalogAdvice<'_, C, A, F, E>
{
    fn rules(&self) -> &PlanAnalysisPolicy {
        self.policies.plan_for_policy(self.input.policy())
    }

    fn maintenance_note(&self) -> Option<Message> {
        crate::plan_catalog::statistics_maintenance_note(self.input.policy(), self.statement.1, self.policies)
    }

    fn original_insights(&self) -> Vec<PlanInsight> {
        plan_presentation::insights_in(self.input, self.registrations)
            .map_or_else(|_| Vec::new(), |insights| insights.items)
    }

    /// Retain the structural diagnosis for cheap and historical plans. A
    /// maintenance statement has its own explanation and cannot propose a fix.
    pub fn report(&self, history: bool, rewrite: impl FnOnce() -> Option<PlanInsight>) -> PlanInsights {
        if let Some(note) = self.maintenance_note() {
            return PlanInsights { scan_context: Some(true), items: Vec::new(), note: Some(note.into()) };
        }
        let mut items = self.original_insights();
        for insight in &mut items {
            self.qualify(insight);
        }
        items.extend(rewrite());
        super::compose_plan_insights(
            self.input.portable(),
            self.input.wire(),
            items,
            history,
            self.material,
            self.rules().advice_downgrade_rules,
        )
    }

    /// Match the key lookup on the working step before using that step's
    /// covering columns. A different plan owner cannot authorize the change.
    pub fn working_lookup(&self) -> Option<PlanInsight> {
        self.access?.require_owner(self.input.policy().id).ok()?;
        let rules = self.rules();
        if !rules.insight_rules.iter().any(|rule| rule.role == InsightRole::KeyLookup)
            || self.maintenance_note().is_some()
        {
            return None;
        }
        let working = culprit_plans::insights::working_step_in(self.input.portable())?;
        let mut lookup = self.original_insights().into_iter().find(|item| {
            rules.insight(&item.rule).is_some_and(|rule| rule.role == InsightRole::KeyLookup)
                && item.nodes.contains(&working.id)
        })?;
        self.qualify(&mut lookup);
        Some(lookup)
    }

    /// Weights must refer to the unmodified statement plan, before any
    /// catalog qualification changes which fixes may be offered.
    pub fn with_shares(&self) -> Vec<(PlanInsight, Option<f64>)> {
        if self.maintenance_note().is_some() {
            return Vec::new();
        }
        let mut found = plan_presentation::insight_set_in(self.input.admitted_view(), self.registrations)
            .map_or_else(|_| Vec::new(), |insights| insights.into_items_with_shares());
        for (insight, _) in &mut found {
            self.qualify(insight);
        }
        found
    }

    pub fn qualify(&self, insight: &mut PlanInsight) {
        let plan = self.input.wire().portable();
        if insight.area == InsightArea::Index {
            insight.scan_context = Some(true);
            if self.access.is_some_and(|access| {
                access.require_owner(self.input.policy().id).is_err() || self.changes.definitions_unavailable(access)
            }) {
                insight.severity = Severity::Low;
                insight.fix_sql = None;
                insight.fix = message!("view.plan_advice.index.definitions_unavailable").into();
                return;
            }
        }
        let Some(rule) = self.rules().insight(&insight.rule) else { return };
        let request = match rule.role {
            InsightRole::KeyLookup => {
                self.lookup_advice(plan, insight);
                return;
            }
            InsightRole::Cause(FindingCause::IndexRequest) => insight.index_hint.as_ref().and_then(|hint| {
                let (schema, table) = relation_target_in(self.catalog.database(), hint.target.as_ref()?)?;
                let columns =
                    |items: &[culprit_model::SqlIdent]| items.iter().map(|column| column.as_str().to_owned()).collect();
                Some((
                    schema.to_owned(),
                    table.to_owned(),
                    columns(&hint.equality),
                    columns(&hint.inequality),
                    columns(&hint.include),
                ))
            }),
            InsightRole::Covered if insight.rule == PortablePlanRule::ScanFilter.id() => {
                insight.nodes.first().and_then(|id| identified_node(&plan.nodes(), *id)).and_then(|n| {
                    let (s, t) = plan_target_in(self.catalog.database(), self.input.policy().plan, n)?;
                    let combined = scan_filter_predicate(n)?;
                    let cols = predicate_columns(&combined);
                    Some((s, t, cols.equality, cols.range.into_iter().take(1).collect(), Vec::new()))
                })
            }
            _ => return,
        };
        let Some((schema, table, equality, inequality, mut include)) = request else {
            insight.fix_sql = None;
            insight.fix = message!("view.plan_advice.index.predicate_unknown").into();
            return;
        };
        let note = self.changes.omit_large(&schema, &table, &mut include);
        let wide = include.len() > MAX_INCLUDE;
        if wide {
            include.clear();
        }
        let shape = IndexShape {
            schema: &schema,
            table: &table,
            equality: &equality,
            inequality: &inequality,
            include: &include,
        };
        if shape.equality.is_empty() && shape.inequality.is_empty() {
            insight.fix_sql = None;
            insight.fix = message!("view.plan_advice.index.no_keys").into();
            return;
        }
        if self.changes.table_gone(&table) {
            insight.severity = Severity::Low;
            insight.fix_sql = None;
            insight.fix = message!("view.plan_advice.index.table_gone").into();
            return;
        }
        let Some(access) = self.access else { return };
        let (fixed, summary) = with_recipe(|| self.changes.fix(shape, access), |fixed| &fixed.fix.summary);
        if fixed.fix.sql.is_none() && fixed.widens.is_some() {
            insight.severity = Severity::Low;
            let object = format!("{schema}.{table}");
            insight.title = if insight.rule == PortablePlanRule::ScanFilter.id() {
                message!("view.plan_advice.index.matched_scan", table = object).into()
            } else {
                message!("view.plan_advice.index.matched_request", table = object).into()
            };
        }
        let mut fix = vec![summary];
        insight.fix_sql = fixed.fix.sql.as_ref().and_then(culprit_model::SuggestedSql::as_advice).cloned();
        fix.extend(note);
        if wide {
            fix.push(message!("view.plan_advice.index.wide_include"));
        }
        insight.fix = Message::paragraph(fix).into();
        insight.verify = message!("view.plan_advice.index.verify").into();
    }
    fn lookup_advice(&self, plan: &PortablePlan, insight: &mut PlanInsight) {
        insight.fix_sql = None;
        let nodes = plan.nodes();
        let Some(lookup) = insight.nodes.first().and_then(|id| identified_node(&nodes, *id)) else { return };
        let Some((schema, table)) = plan_target_in(self.catalog.database(), self.input.policy().plan, lookup) else {
            return;
        };
        let catalog: Vec<_> = self
            .columns
            .iter()
            .filter(|column| column.schema.eq_ignore_ascii_case(&schema) && column.table.eq_ignore_ascii_case(&table))
            .map(|column| column.name.as_str())
            .collect();
        let (mut include, unknown) = lookup_output_columns(
            self.input.policy().grammar(),
            &catalog,
            lookup.facts().output_columns.as_deref().unwrap_or_default(),
            self.rules().synthetic_column_prefixes,
        );
        let note = self.changes.omit_large(&schema, &table, &mut include);
        let wide = include.len() > MAX_INCLUDE;
        // A lookup can be appropriate for large payloads; never recommend copying the entire row blindly.
        let mut fix = vec![message!("view.plan_advice.lookup.fix")];
        fix.extend(note);
        if wide {
            fix.push(message!("view.plan_advice.lookup.wide"));
        }
        if unknown {
            fix.push(message!("view.plan_advice.lookup.unknown_columns"));
        }
        if !unknown
            && !wide
            && !include.is_empty()
            && self.material
            && let (Some(widened), summary) = with_recipe(
                || self.cover_lookup(&nodes, lookup, &insight.nodes, &schema, &table, &include),
                |widened| widened.as_ref().map_or("", |fix| &fix.summary),
            )
        {
            fix.push(summary);
            insight.fix_sql = widened.sql.as_ref().and_then(culprit_model::SuggestedSql::as_advice).cloned();
        }
        insight.fix = Message::paragraph(fix).into();
        insight.verify = message!("view.plan_advice.lookup.verify").into();
    }

    fn cover_lookup(
        &self,
        nodes: &[&PlanNode],
        lookup: &PlanNode,
        ids: &[u32],
        schema: &str,
        table: &str,
        include: &[String],
    ) -> Option<Fix> {
        let access = self.access?;
        let [_, seek_id] = ids else { return None };
        let name = lookup.lookup_index_from(identified_node(nodes, *seek_id)?)?;
        let definition = self.catalog.named_index(schema, table, name.as_str())?;
        if !definition.fits_filter(access.grammar(), self.statement) {
            return None;
        }
        self.changes.widen(definition.index, include, access)
    }
}

/// A change and the recipe of its summary. The change writes plain text, so it is worded once more to learn the recipe.
fn with_recipe<T>(change: impl Fn() -> T, summary: impl Fn(&T) -> &str) -> (T, Message) {
    let plain = change();
    let (recorded, recording) = record(change);
    let recipe = recording.message(summary(&recorded), summary(&plain));
    let summary = recipe.unwrap_or_else(|| Message::from(summary(&plain)));
    (plain, summary)
}

fn identified_node<'a>(nodes: &[&'a PlanNode], id: u32) -> Option<&'a PlanNode> {
    let mut candidates = nodes.iter().copied().filter(|node| node.id == id);
    let node = candidates.next()?;
    candidates.next().is_none().then_some(node)
}

#[cfg(test)]
mod tests;
