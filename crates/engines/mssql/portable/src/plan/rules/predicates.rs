use super::conversions::ConversionEvidence;
use super::*;
use crate::plan::{implicit_conversions, is_column_operand};
use culprit_model::dialect::lexical::identifier_parts;
use culprit_model::plan::{ConversionCall, ConversionUse};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

pub(super) use culprit_model::plan::predicates::{identifiers, ordered_filter_columns as filter_columns};

/// The columns `text` implicitly converts, as ("table.column", the type SQL Server converts it to), leaving out those
/// the plan captured before a type change no longer describe the current mismatch.
/// `CONVERT_IMPLICIT(nvarchar(64),[db].[s].[jobs].[name],0)=[@p1]` → [("jobs.name", "nvarchar(64)")].
pub fn current_conversions(plan: &PortablePlan, text: &str) -> Vec<(String, String)> {
    let facts = &plan.facts;
    implicit_conversions(text)
        .into_iter()
        .filter(|call| is_column_operand(call.operand))
        .filter_map(|ConversionCall { target, operand, .. }| {
            let reference = column_reference(plan, operand)?;
            let changed = facts.changed_columns.iter().any(|column| column.resolves(&reference, target));
            (!changed).then(|| (reference.label, target.to_string()))
        })
        .collect()
}

pub(super) fn column_reference(plan: &PortablePlan, operand: &str) -> Option<culprit_model::PlanColumnReference> {
    let parts = column_reference_parts(operand)?;
    culprit_model::PlanColumnReference::resolve(plan, operand, &parts)
}

fn column_reference_parts(operand: &str) -> Option<Vec<String>> {
    identifier_parts(column_reference_expression(operand))
}

fn column_reference_expression(operand: &str) -> &str {
    // Showplan can append `as [alias].[column]` to its physical column. An AS inside a delimited name is a name.
    let mut quote = None;
    let mut end = operand.len();
    let mut chars = operand.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if let Some(close) = quote {
            if c == close {
                if chars.peek().is_some_and(|(_, next)| *next == close) {
                    chars.next();
                } else {
                    quote = None;
                }
            }
        } else if operand.get(at..at + 4).is_some_and(|part| part.eq_ignore_ascii_case(" as ")) {
            end = at;
            break;
        } else {
            quote = match c {
                '[' => Some(']'),
                '"' => Some('"'),
                '`' => Some('`'),
                _ => None,
            };
        }
    }
    &operand[..end]
}

/// Advice is selected from the original conversion operand and same-plan input proof, before rendering prose.
#[derive(Clone, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MismatchAdvice {
    ColumnTypes,
    TableValuedParameter {
        input: String,
        column: String,
        target: String,
    },
    TableValuedParameterCounterpart {
        input: String,
        input_column: String,
        column: String,
        target: String,
        input_reference: Vec<String>,
        column_reference: Vec<String>,
    },
}

impl MismatchAdvice {
    pub fn from_evidence(evidence: &ConversionEvidence<'_>) -> Self {
        let plan = evidence.plan();
        let target = evidence.target();
        if target.is_empty() {
            return Self::ColumnTypes;
        }
        let operands: Vec<_> = implicit_conversions(evidence.expression())
            .into_iter()
            .filter(|call| {
                let operand = call.operand;
                call.target == target
                    && is_column_operand(operand)
                    && column_reference(plan, operand).is_some_and(|reference| reference.label == evidence.column())
            })
            .collect();
        let [call] = operands.as_slice() else { return Self::ColumnTypes };
        let operand = call.operand;
        if let Some(input) = tvp_column_input(plan, evidence.dialect(), operand) {
            return Self::TableValuedParameter {
                input,
                column: evidence.column().to_string(),
                target: target.to_string(),
            };
        }
        Self::counterpart(evidence, *call).unwrap_or(Self::ColumnTypes)
    }

    fn counterpart(evidence: &ConversionEvidence<'_>, call: ConversionCall<'_>) -> Option<Self> {
        let operand = call.operand;
        evidence.node()?;
        let selected = NativeComparisonColumn::read(evidence.plan(), evidence.dialect(), operand)?;
        if !matches!(selected.node.kind, NodeKind::Scan | NodeKind::Seek)
            || super::relational_input_kind(selected.node).is_some()
        {
            return None;
        }
        let owned = evidence.owned_expressions();
        if owned.len() > 1 {
            return None;
        }
        if let Some(direct) = Self::comparison(evidence, evidence.expression(), &selected) {
            if let Some(expression) = owned.first() {
                let confirmed = Self::comparison(evidence, expression, &selected)?;
                if !direct.same_counterpart(&confirmed) {
                    return None;
                }
            } else if !evidence.has_declared_owner() {
                return None;
            }
            return Some(direct);
        }
        if call.usage != ConversionUse::Standalone {
            return None;
        }
        Self::comparison(evidence, owned.first()?, &selected)
    }

    fn comparison(
        evidence: &ConversionEvidence<'_>,
        expression: &str,
        selected: &NativeComparisonColumn<'_>,
    ) -> Option<Self> {
        let calls = implicit_conversions(expression);
        let [call] = calls.as_slice() else { return None };
        let ConversionUse::Equality { counterpart } = call.usage else { return None };
        if call.target != evidence.target() {
            return None;
        }
        let plan = evidence.plan();
        let column = NativeComparisonColumn::read(plan, evidence.dialect(), call.operand)?;
        if column.node.id != selected.node.id || column.identity != selected.identity {
            return None;
        }
        let input = NativeComparisonColumn::read(plan, evidence.dialect(), counterpart)?;
        if input.node.id == column.node.id {
            return None;
        }
        Some(Self::TableValuedParameterCounterpart {
            input: tvp_column_input(plan, evidence.dialect(), counterpart)?,
            input_column: input.label,
            column: evidence.column().to_string(),
            target: evidence.target().to_string(),
            input_reference: input.identity,
            column_reference: column.identity,
        })
    }

    fn same_counterpart(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::TableValuedParameterCounterpart { input_reference, column_reference, target, .. },
                Self::TableValuedParameterCounterpart {
                    input_reference: other_input,
                    column_reference: other_column,
                    target: other_target,
                    ..
                },
            ) => input_reference == other_input && column_reference == other_column && target == other_target,
            _ => false,
        }
    }

    pub fn fix(&self, column: Option<&str>, target: Option<&str>) -> String {
        self.fix_message(column, target).render()
    }
    pub(super) fn fix_message(&self, column: Option<&str>, target: Option<&str>) -> Message {
        match self {
            Self::ColumnTypes => mismatch_message(column, target),
            Self::TableValuedParameter { input, column, .. }
            | Self::TableValuedParameterCounterpart { input, input_column: column, .. } => {
                message!("insight.implicit_conversion.fix_tvp", input = input, column = column)
            }
        }
    }

    pub fn summary(&self) -> Option<String> {
        self.summary_message().map(|message| message.render())
    }
    pub(super) fn summary_message(&self) -> Option<Message> {
        match self {
            Self::ColumnTypes => None,
            Self::TableValuedParameter { input, column, target } => Some(message!(
                "insight.implicit_conversion.summary_tvp",
                input = input,
                column = column,
                target = target
            )),
            Self::TableValuedParameterCounterpart { input, input_column, column, target, .. } => Some(message!(
                "insight.implicit_conversion.summary_tvp_counterpart",
                input = input,
                input_column = input_column,
                column = column,
                target = target
            )),
        }
    }

    pub fn verification(&self) -> Option<String> {
        self.verification_message().map(|message| message.render())
    }
    pub(super) fn verification_message(&self) -> Option<Message> {
        match self {
            Self::ColumnTypes => None,
            Self::TableValuedParameter { .. } | Self::TableValuedParameterCounterpart { .. } => {
                Some(message!("insight.implicit_conversion.verify_tvp"))
            }
        }
    }
}

struct NativeComparisonColumn<'a> {
    node: &'a PlanNode,
    label: String,
    identity: Vec<String>,
}

impl<'a> NativeComparisonColumn<'a> {
    fn read(plan: &'a PortablePlan, dialect: &dyn culprit_model::dialect::Dialect, operand: &str) -> Option<Self> {
        let node = native_conversion_owner(plan, dialect, operand)?;
        let references = native_conversion_references(dialect, operand)?;
        let column = references.first()?.last()?.clone();
        Some(Self { node, label: column_reference(plan, operand)?.label, identity: vec![node.object.clone()?, column] })
    }
}

fn tvp_column_input(
    plan: &PortablePlan,
    dialect: &dyn culprit_model::dialect::Dialect,
    operand: &str,
) -> Option<String> {
    let mut ids = std::collections::BTreeSet::new();
    let nodes = plan.nodes();
    if !nodes.iter().all(|node| ids.insert(node.id)) {
        return None;
    }
    let input = native_conversion_owner(plan, dialect, operand)?;
    if !matches!(input.kind, NodeKind::Scan | NodeKind::Seek)
        || input.facts().relational_input?.qualified_kind()
            != culprit_model::plan_facts::RelationalInputKind::TableValuedParameter
    {
        return None;
    }
    input.object.clone()
}

pub(super) fn native_conversion_owner<'a>(
    plan: &'a PortablePlan,
    dialect: &dyn culprit_model::dialect::Dialect,
    operand: &str,
) -> Option<&'a PlanNode> {
    let references = native_conversion_references(dialect, operand)?;
    let nodes = plan.nodes();
    let owner = unique_conversion_relation(&nodes, references.first()?)?;
    for reference in references.iter().skip(1) {
        if unique_conversion_relation(&nodes, reference)?.id != owner.id {
            return None;
        }
    }
    Some(owner)
}

pub(super) fn native_conversion_references(
    dialect: &dyn culprit_model::dialect::Dialect,
    operand: &str,
) -> Option<Vec<Vec<String>>> {
    let expression = column_reference_expression(operand);
    let mut references = vec![native_column_parts(dialect, expression)?];
    if expression.len() != operand.len() {
        references.push(native_column_parts(dialect, operand.get(expression.len() + " as ".len()..)?)?);
    }
    Some(references)
}

fn native_column_parts(dialect: &dyn culprit_model::dialect::Dialect, expression: &str) -> Option<Vec<String>> {
    let parts = identifier_parts(expression)?;
    let names: Vec<_> = parts.iter().map(String::as_str).collect();
    // Native SQL Server column references are delimited. Validate the complete physical or AS reference;
    // COLLATE, arithmetic and other opaque suffixes cannot be treated as part of a column name.
    (parts.len() >= 2 && dialect.qualified(&names).ok().as_deref() == Some(expression.trim())).then_some(parts)
}

fn unique_conversion_relation<'a>(nodes: &[&'a PlanNode], parts: &[String]) -> Option<&'a PlanNode> {
    let (_, relation) = parts.split_last()?;
    let mut matches = nodes.iter().copied().filter(|node| {
        node.names.relation.as_ref().is_some_and(|name| {
            name.catalog.iter().chain(&name.schema).chain(std::iter::once(&name.relation))
                .map(culprit_model::SqlIdent::as_str).eq(relation.iter().map(String::as_str))
        })
            || matches!(relation, [alias] if node.names.alias.as_ref().map(culprit_model::SqlIdent::as_str) == Some(alias.as_str()))
    });
    let matched = matches.next()?;
    matches.next().is_none().then_some(matched)
}

/// How to fix a column SQL Server converts to `target` to compare it with a value of that type: make the types match,
/// from either side. Which side is right depends on the schema (a team that keeps text as Unicode changes the column),
/// so both are offered. The one wording for every type mismatch, in plan insights and in findings.
pub fn mismatch_fix(column: Option<&str>, target: Option<&str>) -> String {
    mismatch_message(column, target).render()
}
fn mismatch_message(column: Option<&str>, target: Option<&str>) -> Message {
    let (named, col) = (super::known(column.is_some()), column.unwrap_or_default());
    let (typed, to) = (super::known(target.is_some()), target.unwrap_or_default());
    let unicode = target.is_some_and(|t| {
        let t = t.to_ascii_lowercase();
        t.starts_with("nvarchar") || t.starts_with("nchar")
    });
    if unicode {
        message!(
            "insight.implicit_conversion.fix_unicode",
            named = MessageValue::keyword(named),
            column = col,
            target = to
        )
    } else {
        message!(
            "insight.implicit_conversion.fix",
            named = MessageValue::keyword(named),
            column = col,
            typed = MessageValue::keyword(typed),
            target = to
        )
    }
}
