//! Bind typed rule and warning evidence to the exact plan that produced it.

use std::collections::BTreeSet;

use culprit_model::plan::{
    NativePlanFacts, PlanInsight, PlanInsights, PlanPurpose, PlanRemedy, PlanRuleEvidence, PlanRuleWeight,
    PlanSpillEvidence, PlanViewContext, PlanWarning, PlanWarningSite, PlanWire, PortablePlan,
};
use culprit_model::{EngineId, EngineOwners, Result};

use super::{
    ConversionEvidence, PlanInput, StaleIndexStatistics, changes_schema, conversion_evidence_in, parallelism,
    spills_are_minor, stale_index_statistics_in, table_gone, updates_statistics, with_owner,
};
use crate::PlanScope;

pub struct PlanAssessment<'a> {
    plan: PlanInput<'a>,
    purpose: PlanPurpose,
    rules: Vec<PlanRuleEvidence>,
    warnings: Vec<PlanWarningSite>,
    spills: Vec<PlanSpillEvidence>,
    rendered: PlanInsights,
}

impl<'a> PlanAssessment<'a> {
    pub fn plan(&self) -> &'a PortablePlan {
        self.plan.wire()
    }

    pub fn input(&self) -> PlanInput<'a> {
        self.plan
    }

    pub fn purpose(&self) -> PlanPurpose {
        self.purpose
    }

    pub fn rules(&self) -> &[PlanRuleEvidence] {
        &self.rules
    }

    /// The presenter for an exact decision from this assessment.
    pub fn wording(&self, evidence: &PlanRuleEvidence) -> Option<&PlanInsight> {
        let position = self.rules.iter().position(|rule| std::ptr::eq(rule, evidence))?;
        self.rendered.items.get(position)
    }

    pub fn warnings(&self) -> &[PlanWarningSite] {
        &self.warnings
    }

    pub fn spills(&self) -> &[PlanSpillEvidence] {
        &self.spills
    }

    /// True only when the existing warning rule has sized every reported node spill and found it small.
    pub fn spills_are_minor(&self) -> bool {
        spills_are_minor(self.plan())
    }

    pub fn conversion(&self) -> Option<ConversionEvidence<'a>> {
        conversion_evidence_in(self.plan)
    }

    /// Compilation evidence. It does not show whether the index or its statistics still exist.
    pub fn missing_index_statistics(&self) -> Option<StaleIndexStatistics> {
        stale_index_statistics_in(self.plan)
    }

    pub fn into_insights(self) -> PlanInsights {
        self.rendered
    }
}

/// Fresh assessment under the same plan owner and run context as the rendered insight entry.
pub fn assess_in<'p, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    wire: &'p PlanWire<F>,
    context: &PlanViewContext<'_>,
    scope: PlanScope<'_, F, E>,
) -> Result<PlanAssessment<'p>> {
    assess(wire, context, scope, None)
}

/// Reassess a retained plan, keeping the restrictions of its recorded annotation.
pub fn assess_recorded_in<'p, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    wire: &'p PlanWire<F>,
    context: &PlanViewContext<'_>,
    scope: PlanScope<'_, F, E>,
) -> Result<PlanAssessment<'p>> {
    assess(wire, context, scope, wire.insights.as_ref())
}

fn assess<'p, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    wire: &'p PlanWire<F>,
    context: &PlanViewContext<'_>,
    scope: PlanScope<'_, F, E>,
    recorded: Option<&PlanInsights>,
) -> Result<PlanAssessment<'p>> {
    scope.admit_value(wire)?;
    let owner = scope.registration(wire.engine_id())?;
    let input = PlanInput::for_policy(wire.portable(), *owner.policy);
    let rendered = with_owner(wire, owner, context, recorded)?;
    let plan = input.wire();
    let purpose = if updates_statistics(plan) {
        PlanPurpose::StatisticsMaintenance
    } else if changes_schema(plan) {
        PlanPurpose::SchemaChange
    } else {
        PlanPurpose::Statement
    };

    let valid_nodes = plan.nodes().into_iter().map(|node| node.id).collect::<BTreeSet<_>>();
    let shares = crate::export::shares::PlanShares::new(input);
    let rules = rendered.items.iter().map(|insight| rule_evidence(input, &shares, &valid_nodes, insight)).collect();
    let (warnings, spills) = warning_evidence(plan);
    Ok(PlanAssessment { plan: input, purpose, rules, warnings, spills, rendered })
}

fn warning_evidence(plan: &PortablePlan) -> (Vec<PlanWarningSite>, Vec<PlanSpillEvidence>) {
    let mut warnings =
        plan.warnings.iter().map(|warning| PlanWarningSite { warning: *warning, node: None }).collect::<Vec<_>>();
    let mut spills = Vec::new();
    for node in plan.nodes() {
        warnings.extend(node.warnings.iter().map(|warning| PlanWarningSite { warning: *warning, node: Some(node.id) }));
        let exchange = node.facts().exchange_spill == Some(true);
        if exchange || node.warnings.contains(&PlanWarning::Spill) {
            spills.push(PlanSpillEvidence {
                node: node.id,
                exchange,
                written_bytes: parallelism::spilled_bytes(node).filter(|bytes| bytes.is_finite() && *bytes >= 0.0),
            });
        }
    }
    (warnings, spills)
}

fn remedy_for(plan: &PortablePlan, insight: &PlanInsight) -> PlanRemedy {
    if insight.scan_context != Some(false) {
        PlanRemedy::ScanContextOnly
    } else if let Some(table) = table_gone(plan, insight) {
        PlanRemedy::TableMissing { table }
    } else if let Some(sql) = &insight.fix_sql {
        PlanRemedy::CandidateSql(sql.clone())
    } else {
        PlanRemedy::Investigate
    }
}

fn rule_evidence(
    plan: PlanInput<'_>,
    shares: &crate::export::shares::PlanShares<'_>,
    plan_nodes: &BTreeSet<u32>,
    insight: &PlanInsight,
) -> PlanRuleEvidence {
    let valid_nodes = !insight.nodes.is_empty() && insight.nodes.iter().all(|id| plan_nodes.contains(id));
    PlanRuleEvidence {
        rule: insight.rule.clone(),
        area: insight.area,
        severity: insight.severity,
        weight: if insight.fixed_weight {
            PlanRuleWeight::Fixed(insight.impact)
        } else {
            PlanRuleWeight::CostFraction(insight.impact)
        },
        stated_share: valid_nodes.then(|| shares.stated_share(insight)).flatten(),
        nodes: insight.nodes.clone(),
        index_hint: insight.index_hint.clone(),
        remedy: remedy_for(plan.wire(), insight),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::insights::restrict_recorded;
    use culprit_model::plan::{NoNativePlanFacts, NodeKind, PlanKind, PlanNode, PortablePlanRule};
    use culprit_model::{Properties, Severity};

    fn plan() -> PortablePlan {
        PortablePlan {
            engine: EngineId::from_static("test-engine"),
            statement: None,
            kind: PlanKind::Actual,
            total_cost: 5.0,
            root: PlanNode {
                id: 1,
                names: Default::default(),
                op: "Sort".into(),
                kind: NodeKind::Sort,
                detail: None,
                object: None,
                index: None,
                seek_predicate: None,
                predicate: None,
                est_rows: 1.0,
                est_executions: 1.0,
                act_rows: Some(1.0),
                act_executions: Some(1.0),
                rows_read: None,
                table_rows: None,
                subtree_cost: 5.0,
                self_cost: 5.0,
                act_time_ms: None,
                runtime: None,
                warnings: vec![PlanWarning::Spill],
                props: Properties::new(),
                facts: Default::default(),
                children: Vec::new(),
            },
            warnings: vec![PlanWarning::ImplicitConversion],
            index_hints: Vec::new(),
            props: Properties::new(),
            facts: Default::default(),
            raw: None,
            insights: None,
            view: None,
        }
    }

    #[test]
    fn statement_and_operator_warnings_stay_separate_and_zero_is_measured() {
        let mut plan = plan();
        let (warnings, spills) = warning_evidence(&plan);
        assert_eq!(
            warnings,
            [
                PlanWarningSite { warning: PlanWarning::ImplicitConversion, node: None },
                PlanWarningSite { warning: PlanWarning::Spill, node: Some(1) },
            ]
        );
        assert_eq!(spills, [PlanSpillEvidence { node: 1, exchange: false, written_bytes: None }]);
        plan.root.facts.sort_on_disk = Some(true);
        plan.root.facts.sort_space_kb = Some(0.0);
        assert_eq!(warning_evidence(&plan).1[0].written_bytes, Some(0.0));
    }

    #[test]
    fn an_unknown_owner_refuses_the_structured_assessment() {
        let wire = PlanWire::<NoNativePlanFacts>::new(plan()).unwrap();
        let scope = PlanScope::<NoNativePlanFacts, EngineId> { registrations: &[], admission: None };
        let context = PlanViewContext { measurement: None, runs: None, insights: None };
        assert!(assess_in(&wire, &context, scope).is_err());
    }

    #[test]
    fn retained_restrictions_cannot_authorize_sql_and_table_absence_is_typed() {
        let mut plan = plan();
        culprit_model::declare_advice_fragments! {
            const TEST_SQL: &[AdviceFragment] = { INDEX => "CREATE INDEX example ON orders (id);" };
        }
        let insight = PlanInsight {
            rule: PortablePlanRule::Spill.id(),
            area: crate::insights::InsightArea::Index,
            severity: Severity::High,
            impact: 0.6,
            fixed_weight: false,
            nodes: vec![1],
            title: String::new(),
            detail: culprit_model::i18n::ReportText::display_only(String::new()),
            fix: culprit_model::i18n::ReportText::display_only(String::new()),
            fix_sql: Some(culprit_model::AdviceSql::from_fragment(TEST_SQL[0])),
            verify: culprit_model::i18n::ReportText::display_only(String::new()),
            index_hint: None,
            scan_context: Some(false),
        };
        assert!(matches!(remedy_for(&plan, &insight), PlanRemedy::CandidateSql(_)));
        plan.root.facts.table_missing = Some("sales.orders".into());
        assert_eq!(remedy_for(&plan, &insight), PlanRemedy::TableMissing { table: "sales.orders".into() });

        let mut regenerated = PlanInsights { items: vec![insight.clone()], ..PlanInsights::default() };
        let saved = PlanInsights {
            items: vec![PlanInsight { severity: Severity::Low, scan_context: None, ..insight }],
            ..PlanInsights::default()
        };
        restrict_recorded(&mut regenerated, &saved);
        let restricted = &regenerated.items[0];
        assert_eq!(restricted.severity, Severity::Low);
        assert_eq!(restricted.fix_sql, None);
        assert_eq!(remedy_for(&plan, restricted), PlanRemedy::ScanContextOnly);
    }
}
