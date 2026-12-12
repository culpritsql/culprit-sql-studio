//! Shared rendering and materiality for portable and owner contributions.

use crate::{PlanPolicy, PlanRuleId, Severity};

use super::{
    InsightArea, MATERIAL_MS, PlanIndexHint, PlanInsight, PlanNode, PortablePlan, SCAN_ROWS, does_real_work_for,
};

pub struct InsightDraft {
    pub rule: PlanRuleId,
    pub area: InsightArea,
    pub floor: Severity,
    pub cap: Severity,
    pub impact: f64,
    pub nodes: Vec<u32>,
    pub index_hint: Option<PlanIndexHint>,
    /// Exact original node selected as an objectless operator’s index-advice subject.
    pub index_subject_node: Option<u32>,
    /// The insight is about everything below its first operator (the whole plan, a parallel branch): the materiality
    /// gate counts the rows of the busiest operator there.
    pub subtree: bool,
    /// Time the problem itself measurably costs (compiling, JIT, waiting for memory): the gate weighs that instead of
    /// rows.
    pub cost_ms: Option<f64>,
    /// `impact` is the rule's weight, not a share (see [`PlanInsight::fixed_weight`]).
    pub fixed_weight: bool,
    pub title: String,
    pub detail: String,
    pub fix: String,
    pub fix_message: Option<crate::i18n::Message>,
    pub fix_sql: Option<crate::AdviceSql>,
    pub verify: String,
}

impl InsightDraft {
    pub fn new(rule: PlanRuleId, area: InsightArea, impact: f64, nodes: Vec<u32>) -> Self {
        Self {
            rule,
            area,
            floor: Severity::Low,
            cap: Severity::High,
            impact,
            nodes,
            index_hint: None,
            index_subject_node: None,
            subtree: false,
            cost_ms: None,
            fixed_weight: false,
            title: String::new(),
            detail: String::new(),
            fix: String::new(),
            fix_message: None,
            fix_sql: None,
            verify: String::new(),
        }
    }

    /// Severity from the share of the plan's work, within the rule's floor and cap, then the one materiality gate: at
    /// most Low unless the problem costs real work (`SCAN_ROWS` rows in a material plan, or `MATERIAL_MS` of its own),
    /// so no floor lifts a cheap plan's quirk.
    pub fn finish(self, plan: &PortablePlan, policy: &PlanPolicy) -> PlanInsight {
        let by_impact = if self.fixed_weight {
            Severity::Low
        } else if self.impact >= 0.3 {
            Severity::High
        } else if self.impact >= 0.08 {
            Severity::Medium
        } else {
            Severity::Low
        };
        let mut severity = by_impact.max(self.floor).min(self.cap);
        if !self.material(plan, policy) {
            severity = severity.min(Severity::Low);
        }
        PlanInsight {
            scan_context: Some(false),
            rule: self.rule,
            area: self.area,
            severity,
            impact: (self.impact * 1000.0).round() / 1000.0,
            fixed_weight: self.fixed_weight,
            nodes: self.nodes,
            index_hint: self.index_hint,
            title: self.title,
            detail: self.detail,
            fix: self.fix,
            fix_message: self.fix_message,
            fix_sql: self.fix_sql,
            verify: self.verify,
        }
    }

    fn material(&self, plan: &PortablePlan, policy: &PlanPolicy) -> bool {
        if let Some(ms) = self.cost_ms {
            return ms >= MATERIAL_MS;
        }
        if !does_real_work_for(plan, || policy.plan_work_threshold(plan.cost_input())) {
            return false;
        }
        let nodes = plan.nodes();
        let mut involved = Vec::new();
        for node in self.nodes.iter().filter_map(|id| nodes.iter().find(|node| node.id == *id).copied()) {
            if self.subtree {
                node.walk(&mut involved);
            } else {
                involved.push(node);
            }
        }
        involved.into_iter().map(handled).fold(0.0, f64::max) >= SCAN_ROWS
    }
}

fn handled(n: &PlanNode) -> f64 {
    n.children.iter().map(rows_out).fold(rows_read(n).max(rows_out(n)), f64::max)
}

/// Rows an operator hands to its parent across all its executions.
fn rows_out(n: &PlanNode) -> f64 {
    n.act_rows.unwrap_or_else(|| n.est_rows_total())
}

/// Rows an operator read (see `PlanNode::rows_read_total`), else what it returned.
fn rows_read(n: &PlanNode) -> f64 {
    n.rows_read_total().unwrap_or_else(|| rows_out(n))
}

/// The cost of this subtree relative to the plan's cost, allowing for limits on child work.
pub fn subtree_share(plan: &PortablePlan, node: &PlanNode) -> f64 {
    let own: f64 = plan.nodes().into_iter().map(|node| node.self_cost).sum();
    let total = plan.total_cost.max(plan.root.subtree_cost).max(own);
    (node.subtree_cost / if total > 0.0 { total } else { 1.0 }).clamp(0.0, 1.0)
}
