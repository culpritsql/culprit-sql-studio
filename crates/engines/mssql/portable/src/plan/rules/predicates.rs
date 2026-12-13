use super::conversions::ConversionEvidence;
use super::*;
use crate::plan::{convert_calls, is_column_operand};
use culprit_model::dialect::lexical::identifier_parts;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

const NOT_COLUMNS: &[&str] = &[
    "and",
    "or",
    "not",
    "is",
    "null",
    "true",
    "false",
    "like",
    "in",
    "any",
    "all",
    "between",
    "as",
    "text",
    "date",
    "integer",
    "bigint",
    "numeric",
    "timestamp",
    "timestamptz",
    "varchar",
    "nvarchar",
    "char",
    "bpchar",
    "interval",
    "subplan",
    "hashed",
    "exists",
    "case",
    "when",
    "then",
    "else",
    "end",
    "col1",
    "double",
    "decimal",
    "int",
    "cast",
    "convert_implicit",
    "convert",
    "scalar_operator",
    "getdate",
    "now",
    "current_date",
    "current_timestamp",
    "day",
    "month",
    "year",
    "hour",
    "minute",
    "second",
    "week",
    "quarter",
    "escape",
    "collate",
    // Type names a CONVERT or CAST writes beside its operand.
    "datetime",
    "datetime2",
    "datetimeoffset",
    "smalldatetime",
    "time",
    "money",
    "smallmoney",
    "float",
    "real",
    "bit",
    "smallint",
    "tinyint",
    "uniqueidentifier",
    "binary",
    "varbinary",
    "nchar",
    "ntext",
    "xml",
    "signed",
    "unsigned",
    "json",
    "jsonb",
    "boolean",
    "bool",
    "uuid",
    "bytea",
    "character",
    "varying",
    "precision",
    "const",
];

pub(super) fn identifiers(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            i += 1;
            while i < chars.len() {
                if chars[i] == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        if c == '[' || c == '`' || c == '"' || c.is_ascii_alphabetic() || c == '_' {
            // A dotted name: [a].[b].[c], `a`.`b`, a.b.c, "a"."b"
            let start = i;
            loop {
                match chars.get(i) {
                    Some('[' | '`' | '"') => {
                        let end = if chars[i] == '[' { ']' } else { chars[i] };
                        i += 1;
                        while i < chars.len() {
                            if chars[i] == end {
                                i += 1;
                                if chars.get(i) != Some(&end) {
                                    break;
                                }
                            }
                            i += 1;
                        }
                    }
                    Some(ch) if ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '$' || *ch == '#' => {
                        while i < chars.len()
                            && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '$' | '#'))
                        {
                            i += 1;
                        }
                    }
                    _ => break,
                }
                if chars.get(i) == Some(&'.') && chars.get(i + 1).is_some_and(|n| *n != ' ') {
                    i += 1;
                    continue;
                }
                break;
            }
            let token: String = chars[start..i.min(chars.len())].iter().collect();
            let Some(leaf) = identifier_parts(&token).and_then(|mut parts| parts.pop()) else { continue };
            let previous = chars[..start].iter().rev().find(|c| !c.is_whitespace()).copied();
            let next = chars[i.min(chars.len())..].iter().find(|c| !c.is_whitespace()).copied();
            let is_type = previous == Some(':');
            let is_function = next == Some('(') && !token.starts_with('[') && !token.starts_with('`');
            let is_literal_prefix = chars.get(i) == Some(&'\'');
            let lower = leaf.to_ascii_lowercase();
            if !leaf.is_empty()
                && !leaf.starts_with('@')
                && !leaf.starts_with('$')
                && !is_type
                && !is_function
                && !is_literal_prefix
                && !NOT_COLUMNS.contains(&lower.as_str())
                && !leaf.chars().all(|c| c.is_ascii_digit())
                && !out.iter().any(|o| o.eq_ignore_ascii_case(&leaf))
            {
                out.push(leaf);
            }
            continue;
        }
        i += 1;
    }
    out
}

pub(super) fn filter_columns(text: &str) -> Vec<String> {
    let mut equality = Vec::new();
    let mut other = Vec::new();
    for part in top_level_and(text) {
        let lower = part.to_ascii_lowercase();
        let ids = identifiers(part);
        let Some(first) = ids.first() else { continue };
        let is_eq = lower.contains('=') && !lower.contains(">=") && !lower.contains("<=") && !lower.contains("<>")
            || lower.contains(" in (");
        let list = if is_eq { &mut equality } else { &mut other };
        if !list.iter().any(|c: &String| c.eq_ignore_ascii_case(first)) {
            list.push(first.clone());
        }
    }
    let mut cols = equality;
    for c in other {
        if !cols.iter().any(|x| x.eq_ignore_ascii_case(&c)) {
            cols.push(c);
        }
    }
    cols.truncate(4);
    cols
}

/// The columns `text` implicitly converts, as ("table.column", the type SQL Server converts it to), leaving out those
/// the plan captured before a type change no longer describe the current mismatch.
/// `CONVERT_IMPLICIT(nvarchar(64),[db].[s].[jobs].[name],0)=[@p1]` → [("jobs.name", "nvarchar(64)")].
pub fn current_conversions(plan: &PortablePlan, text: &str) -> Vec<(String, String)> {
    let facts = &plan.facts;
    convert_calls(text)
        .into_iter()
        .filter(|(_, operand)| is_column_operand(operand))
        .filter_map(|(target, operand)| {
            let reference = column_reference(plan, operand)?;
            let changed = facts.changed_columns.iter().any(|c| {
                reference.table.as_deref().is_some_and(|table| c.table.as_str().eq_ignore_ascii_case(table))
                    && c.column.as_str().eq_ignore_ascii_case(&reference.column)
                    && same_type(&c.data_type, target)
                    && c.schema.as_ref().is_none_or(|s| {
                        reference.schema.as_deref().is_some_and(|other| s.as_str().eq_ignore_ascii_case(other))
                    })
            });
            (!changed).then(|| (reference.label, target.to_string()))
        })
        .collect()
}

pub(super) struct ColumnReference {
    pub(super) label: String,
    pub(super) schema: Option<String>,
    pub(super) table: Option<String>,
    pub(super) column: String,
}

pub(super) fn column_reference(plan: &PortablePlan, operand: &str) -> Option<ColumnReference> {
    let parts = column_reference_parts(operand)?;
    let column = parts.last()?.clone();
    let label = match parts.as_slice() {
        [.., table, column] => format!("{table}.{column}"),
        [column] => column.clone(),
        _ => return None,
    };
    let (mut schema, mut table) = match parts.as_slice() {
        [.., schema, table, _] => (Some(schema.clone()), Some(table.clone())),
        [table, _] => (None, Some(table.clone())),
        _ => (None, None),
    };
    if let [alias, _] = parts.as_slice() {
        let aliases: Vec<_> = plan
            .nodes()
            .into_iter()
            .filter(|n| n.names.alias.as_ref().is_some_and(|a| a.as_str().eq_ignore_ascii_case(alias)))
            .collect();
        if let Some(first) = aliases.first() {
            let name = first
                .names
                .relation
                .as_ref()
                .filter(|name| aliases.iter().all(|node| node.names.relation.as_ref() == Some(*name)));
            schema = name.and_then(|name| name.schema.as_ref()).map(|part| part.as_str().to_owned());
            table = name.map(|name| name.relation.as_str().to_owned());
        }
    }
    Some(ColumnReference { label, schema, table, column })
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
        let operands: Vec<_> = convert_calls(evidence.expression())
            .into_iter()
            .filter(|(to, operand)| {
                *to == target
                    && is_column_operand(operand)
                    && column_reference(plan, operand).is_some_and(|reference| reference.label == evidence.column())
            })
            .collect();
        let [(_, operand)] = operands.as_slice() else { return Self::ColumnTypes };
        if let Some(input) = tvp_column_input(plan, evidence.dialect(), operand) {
            return Self::TableValuedParameter {
                input,
                column: evidence.column().to_string(),
                target: target.to_string(),
            };
        }
        Self::counterpart(evidence, operand).unwrap_or(Self::ColumnTypes)
    }

    fn counterpart(evidence: &ConversionEvidence<'_>, operand: &str) -> Option<Self> {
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
        let call = format!("CONVERT_IMPLICIT({},{operand},0)", evidence.target());
        if evidence.expression().trim_matches(|ch: char| ch.is_ascii_whitespace()) != call {
            return None;
        }
        Self::comparison(evidence, owned.first()?, &selected)
    }

    fn comparison(
        evidence: &ConversionEvidence<'_>,
        expression: &str,
        selected: &NativeComparisonColumn<'_>,
    ) -> Option<Self> {
        let comparison = NativeConversionEquality::read(expression)?;
        if comparison.target != evidence.target() {
            return None;
        }
        let plan = evidence.plan();
        let column = NativeComparisonColumn::read(plan, evidence.dialect(), comparison.converted)?;
        if column.node.id != selected.node.id || column.identity != selected.identity {
            return None;
        }
        let input = NativeComparisonColumn::read(plan, evidence.dialect(), comparison.counterpart)?;
        if input.node.id == column.node.id {
            return None;
        }
        Some(Self::TableValuedParameterCounterpart {
            input: tvp_column_input(plan, evidence.dialect(), comparison.counterpart)?,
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

struct NativeConversionEquality<'a> {
    target: &'a str,
    converted: &'a str,
    counterpart: &'a str,
}

impl<'a> NativeConversionEquality<'a> {
    fn read(expression: &'a str) -> Option<Self> {
        let calls = convert_calls(expression);
        let [(target, converted)] = calls.as_slice() else { return None };
        let (target, converted) = (*target, *converted);
        let call = format!("CONVERT_IMPLICIT({target},{converted},0)");
        let trim = |value: &'a str| value.trim_matches(|ch: char| ch.is_ascii_whitespace());
        let expression = trim(expression);
        let counterpart = if let Some(rest) = expression.strip_prefix(call.as_str()) {
            trim(trim(rest).strip_prefix('=')?)
        } else {
            trim(trim(expression.strip_suffix(call.as_str())?).strip_suffix('=')?)
        };
        Some(Self { target, converted, counterpart })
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

/// Whether a column of type `now` needs no conversion to `converted_to`: the same type, or text of the same kind.
pub(super) fn same_type(now: &str, converted_to: &str) -> bool {
    let norm = |t: &str| t.to_ascii_lowercase().replace(' ', "");
    let (now, to) = (norm(now), norm(converted_to));
    let base = |t: &str| t.split('(').next().unwrap_or("").to_string();
    now == to || (matches!(base(&now).as_str(), "varchar" | "nvarchar" | "char" | "nchar") && base(&now) == base(&to))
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
