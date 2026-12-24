use culprit_model::i18n::recipe;
use culprit_model::plan::{NodeKind, PlanNode, PortablePlan};
use culprit_model::plan_facts::{PlanConversion, PlanConversionIssue};
use culprit_model::{Dialect, PlanPolicy, t};
use culprit_model::{i18n::Message, message};

use super::conditions;
use super::predicates::{column_reference, current_conversions, native_conversion_owner, native_conversion_references};
use crate::plan::implicit_conversions;

#[derive(Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum ConversionEffect {
    BlocksSeek,
    SeekObserved,
    Estimates,
    OtherWarning,
    PerRow,
}

impl ConversionEffect {
    pub fn warning_title(self, column: &str) -> Option<Message> {
        match self {
            Self::SeekObserved => {
                Some(recipe(|| t!("insight.implicit_conversion.title.seek_observed", column = column)))
            }
            Self::OtherWarning => {
                Some(recipe(|| t!("insight.implicit_conversion.title.other_warning", column = column)))
            }
            _ => None,
        }
    }
    pub fn consequence(self) -> Option<String> {
        self.consequence_message().map(|message| message.render())
    }
    pub(super) fn consequence_message(self) -> Option<Message> {
        match self {
            Self::SeekObserved => Some(message!("insight.implicit_conversion.consequence.seek_observed")),
            Self::OtherWarning => Some(message!("insight.implicit_conversion.consequence.other_warning")),
            _ => None,
        }
    }
}

pub struct ConversionEvidence<'a> {
    plan: &'a PortablePlan,
    dialect: &'static dyn Dialect,
    node: Option<&'a PlanNode>,
    issue: Option<PlanConversionIssue>,
    expression: String,
    column: String,
    target: String,
}

impl<'a> ConversionEvidence<'a> {
    pub(super) fn plan(&self) -> &'a PortablePlan {
        self.plan
    }
    pub(super) fn dialect(&self) -> &'static dyn Dialect {
        self.dialect
    }
    pub fn node(&self) -> Option<&'a PlanNode> {
        self.node
    }
    pub fn expression(&self) -> &str {
        &self.expression
    }
    pub fn column(&self) -> &str {
        &self.column
    }
    pub fn target(&self) -> &str {
        &self.target
    }
    pub fn has_native_warning(&self) -> bool {
        self.issue.is_some()
    }
    pub(super) fn has_declared_owner(&self) -> bool {
        self.node.is_some_and(|node| {
            node.facts()
                .conversions
                .iter()
                .any(|warning| self.issue.as_ref() == Some(&warning.issue) && self.expression == warning.expression)
        })
    }
    pub fn blocks_seek(&self) -> bool {
        self.effect() == ConversionEffect::BlocksSeek
    }
    pub fn effect(&self) -> ConversionEffect {
        match &self.issue {
            Some(PlanConversionIssue::SeekPlan) if self.node.is_some_and(|node| node.kind == NodeKind::Seek) => {
                ConversionEffect::SeekObserved
            }
            Some(PlanConversionIssue::SeekPlan) => ConversionEffect::BlocksSeek,
            Some(PlanConversionIssue::CardinalityEstimate) => ConversionEffect::Estimates,
            Some(PlanConversionIssue::Other(_)) => ConversionEffect::OtherWarning,
            None => ConversionEffect::PerRow,
        }
    }

    pub(super) fn owned_expressions(&self) -> Vec<&str> {
        let Some(node) = self.node else { return Vec::new() };
        let references = selected_references(self.plan, self.dialect, &self.expression, &self.column, &self.target);
        [node.predicate.as_deref(), node.seek_predicate.as_deref()]
            .into_iter()
            .flatten()
            .filter(|expression| {
                matches_conversion(self.plan, self.dialect, expression, &self.target, &references, Some(node))
            })
            .collect()
    }
}

pub fn conversion_evidence<'a>(plan: &'a PortablePlan, policy: &PlanPolicy) -> Option<ConversionEvidence<'a>> {
    if plan.engine != crate::ID || *policy.id != crate::ID {
        return None;
    }
    let dialect = policy.dialect();
    let nodes = plan.nodes();
    let mut identities = std::collections::BTreeSet::new();
    let unique_ids = nodes.iter().all(|node| identities.insert(node.id));
    let warnings: Vec<_> = plan
        .facts()
        .conversions
        .iter()
        .chain(nodes.iter().flat_map(|node| &node.facts().conversions))
        .filter(|warning| !current_conversions(plan, &warning.expression).is_empty())
        .collect();
    if let Some(warning) =
        warnings.iter().find(|warning| warning.issue == PlanConversionIssue::SeekPlan).or(warnings.first())
    {
        let (column, target) = current_conversions(plan, &warning.expression).into_iter().next()?;
        return Some(ConversionEvidence {
            plan,
            dialect,
            node: unique_ids.then(|| warning_owner(plan, dialect, &nodes, warning, &column, &target)).flatten(),
            issue: Some(warning.issue.clone()),
            expression: warning.expression.clone(),
            column,
            target,
        });
    }
    let node = nodes
        .into_iter()
        .filter(|node| !current_conversions(plan, &conditions(node)).is_empty())
        .max_by(|left, right| left.self_cost.total_cmp(&right.self_cost))?;
    let expression = conditions(node);
    let (column, target) = current_conversions(plan, &expression).into_iter().next()?;
    Some(ConversionEvidence {
        plan,
        dialect,
        node: unique_ids.then_some(node),
        issue: None,
        expression,
        column,
        target,
    })
}

fn warning_owner<'a>(
    plan: &PortablePlan,
    dialect: &dyn Dialect,
    nodes: &[&'a PlanNode],
    warning: &PlanConversion,
    column: &str,
    target: &str,
) -> Option<&'a PlanNode> {
    let declared: Vec<_> = nodes.iter().copied().filter(|node| node.facts().conversions.contains(warning)).collect();
    if !declared.is_empty() {
        return sole(declared.into_iter());
    }
    let references = selected_references(plan, dialect, &warning.expression, column, target);
    sole(
        nodes
            .iter()
            .copied()
            .filter(|node| matches_conversion(plan, dialect, &conditions(node), target, &references, Some(node))),
    )
}

fn selected_references(
    plan: &PortablePlan,
    dialect: &dyn Dialect,
    expression: &str,
    column: &str,
    target: &str,
) -> Vec<Vec<String>> {
    implicit_conversions(expression)
        .into_iter()
        .filter(|call| {
            call.target == target
                && column_reference(plan, call.operand).is_some_and(|reference| reference.label == column)
        })
        .filter_map(|call| scoped_references(plan, dialect, call.operand, None))
        .flatten()
        .collect()
}

fn matches_conversion(
    plan: &PortablePlan,
    dialect: &dyn Dialect,
    expression: &str,
    target: &str,
    selected: &[Vec<String>],
    node: Option<&PlanNode>,
) -> bool {
    implicit_conversions(expression).into_iter().any(|call| {
        call.target == target
            && scoped_references(plan, dialect, call.operand, node)
                .is_some_and(|references| references.iter().any(|reference| selected.contains(reference)))
    })
}

fn scoped_references(
    plan: &PortablePlan,
    dialect: &dyn Dialect,
    operand: &str,
    node: Option<&PlanNode>,
) -> Option<Vec<Vec<String>>> {
    let references = native_conversion_references(dialect, operand)?;
    if references.len() > 1 {
        let owner = native_conversion_owner(plan, dialect, operand)?;
        if node.is_some_and(|node| owner.id != node.id) {
            return None;
        }
    }
    Some(references)
}

fn sole<T>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let value = values.next()?;
    values.next().is_none().then_some(value)
}
