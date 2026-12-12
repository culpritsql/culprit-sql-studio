//! Static predicate and filter inspection shared by plan insight rules: sargability blockers, seekable columns,
//! implicit conversion extraction, and MySQL selectivity-guess detection.

use std::collections::HashMap;

use culprit_model::DateCastIndexUse;
use culprit_model::plan::{INDEX_KEEPS_AT_MOST, NodeKind, PlanNode, PortablePlan as Plan};
use culprit_model::sql::{balanced_parens as balanced, identifier_parts, split_top_level_and as top_level_and};
use culprit_model::t;

use super::{ConversionEvidence, Cx, MANY_ROWS, conditions, rows_read};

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

/// Identifiers in a condition, in order: bracketed (SQL Server), backticked (MySQL) or bare/qualified (Postgres, MySQL
/// trees). Quoted literals, parameters, numbers, function names and type names are skipped.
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

/// The columns of a scan's filter an index could seek on, equality columns first, then ranges: only conditions that
/// compare one plain column with a value. A condition no B-tree index can serve gives no key, which `filter_columns`
/// would take its first name from: an OR across columns (`status = 'x' OR region = 'eu'`), an inequality (`<>`,
/// `NOT LIKE`, `NOT IN`), two columns of the row compared (`shipped_at > created_at`), arithmetic or a cast on the
/// column (`(price * 1.1) > 100`, `(created_at)::date = $1`), and SQL Server's bitmap probe of a hash join
/// (`PROBE([Opt_Bitmap1005], …)`), which names no column at all.
pub(super) fn seekable_columns(text: &str) -> Vec<String> {
    let (mut equality, range) = seekable_keys(text);
    for c in range {
        push_unique(&mut equality, &c);
    }
    equality.truncate(4);
    equality
}

/// [`seekable_columns`] apart: the columns compared with a value by equality, and those compared by range.
pub(super) fn seekable_keys(text: &str) -> (Vec<String>, Vec<String>) {
    let mut equality: Vec<String> = Vec::new();
    let mut range: Vec<String> = Vec::new();
    for part in top_level_and(text) {
        let lower = part.to_ascii_lowercase();
        if lower.contains("probe(") {
            continue;
        }
        if lower.trim().starts_with("range on ") {
            let offset = part.len() - part.trim_start().len() + "range on ".len();
            for col in identifiers(&part[offset..]) {
                push_unique(&mut range, &col);
            }
            continue;
        }
        let ids = identifiers(part);
        let [column] = ids.as_slice() else { continue };
        if lower.contains(" or ") {
            // `status = 'a' OR status = 'b'` is an IN list on one column.
            if !lower.contains("<>") && !lower.contains("!=") {
                push_unique(&mut equality, column);
            }
            continue;
        }
        if ["<>", "!=", " not like ", " not in ", " not between ", "is not null", "<> all"]
            .iter()
            .any(|n| lower.contains(n))
        {
            continue;
        }
        // The column's side of the comparison holds nothing but the column (a harmless cast to text aside).
        let Some((at, op)) = ["<=", ">=", "=", "<", ">", " like ", " in (", " between ", " is null", " = any"]
            .iter()
            .filter_map(|op| lower.find(op).map(|at| (at, *op)))
            .min_by_key(|(at, _)| *at)
        else {
            continue;
        };
        let (left, right) = (&lower[..at], &lower[at + op.len()..]);
        let side = if identifiers(left).is_empty() { right } else { left };
        let arithmetic = side.split([' ', '(', ')']).any(|t| matches!(t, "%" | "+" | "-" | "*" | "/" | "||"));
        let cast = side.split("::").skip(1).any(|ty| {
            let ty: String = ty.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ' ').collect();
            !matches!(ty.trim(), "text" | "varchar" | "character varying" | "name" | "unknown")
        });
        if arithmetic || cast {
            continue;
        }
        let is_eq = (op == "=" || op == " in (" || op == " is null" || op == " = any")
            && !lower.contains(">=")
            && !lower.contains("<=");
        push_unique(if is_eq { &mut equality } else { &mut range }, column);
    }
    (equality, range)
}

pub(super) fn push_unique(list: &mut Vec<String>, column: &str) {
    if !list.iter().any(|c| c.eq_ignore_ascii_case(column)) {
        list.push(column.to_string());
    }
}

/// Columns compared in a condition, suitable as index keys: equality columns first, then ranges.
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

/// The share of the rows a scan reads that its filter keeps, from the plan's own numbers: measured counts when the
/// plan has them (MySQL's EXPLAIN ANALYZE keeps the filter in a Filter node above the scan), else the optimizer's
/// estimate ([`PlanNode::kept_share`]). None when the plan can't say: no rows-read figure (a PostgreSQL estimate without
/// the table's size), or one of MySQL's fixed guesses ([`culprit_model::plan::fixed_filtered_guess`]).
pub(super) fn filter_keeps(cx: &Cx, n: &PlanNode) -> Option<f64> {
    if let (Some(read), Some(filter)) = (n.act_rows, cx.parent(n).filter(|p| p.op == "Filter"))
        && n.rows_read.is_none()
    {
        let kept = filter.act_rows?;
        return (read > 0.0).then(|| (kept / read).min(1.0));
    }
    n.kept_share()
}

/// Whether an index could pay off for a scan, judged from the plan's own numbers. Every rule that advises an index, or
/// a rewrite that lets one be used, from a scan passes this: a scan (a seek already uses an index) of rowstore data (a
/// columnstore index is read by segments and batches, not seeks), reading at least `MANY_ROWS` rows, whose filter keeps
/// at most `INDEX_KEEPS_AT_MOST` of them. When the plan can't tell how much the filter keeps, none of them speaks.
///
/// A SQL Server scan whose filter probes a hash join's bitmap (`PROBE([Opt_Bitmap1005], …)`) keeps what the join lets
/// through: the share it keeps is the join's doing, not a filter an index could serve. So is a MySQL table joined
/// through a join buffer: its condition holds the join's, and the share MySQL expects it to keep (`filtered`) counts
/// the join in. The join-buffer rule speaks for it.
pub(super) fn index_could_pay(cx: &Cx, n: &PlanNode) -> bool {
    n.kind == NodeKind::Scan
        && !n.facts().storage.as_ref().is_some_and(|s| s.eq_ignore_ascii_case("ColumnStore"))
        && !n.facts().join_buffer.is_some()
        && rows_read(n) >= MANY_ROWS
        && !conditions(n).to_ascii_lowercase().contains("probe(")
        && filter_keeps(cx, n).is_some_and(|k| k <= INDEX_KEEPS_AT_MOST)
}

/// Whether a broader composite index could pay off for a seek that still discards >= 90% of the rows it reads via a
/// residual filter (`PlanWarning::ResidualPredicate`). Requires a seek with a known `seek_predicate` that reads at
/// least `MANY_ROWS` rows and keeps at most `INDEX_KEEPS_AT_MOST` of them.
pub(super) fn seek_filter_could_pay(cx: &Cx, n: &PlanNode) -> bool {
    n.kind == NodeKind::Seek
        && n.seek_predicate.is_some()
        && !n.facts().storage.as_ref().is_some_and(|s| s.eq_ignore_ascii_case("ColumnStore"))
        && !n.facts().join_buffer.is_some()
        && rows_read(n) >= MANY_ROWS
        && !conditions(n).to_ascii_lowercase().contains("probe(")
        && filter_keeps(cx, n).is_some_and(|k| k <= INDEX_KEEPS_AT_MOST)
}

/// What keeps a scan's filter from an index, when the filter itself does: one insight per scan, from the first that
/// applies (a converted column, a leading wildcard, then a function or cast around a column).
#[derive(PartialEq)]
pub(super) enum Blocker {
    Conversion,
    Wildcard(usize),
    Function(String, String),
    UnclassifiedDateCast,
}

pub(super) fn blocker(cx: &Cx, n: &PlanNode, filter: &str) -> Option<Blocker> {
    if !current_conversions_in(cx.plan, cx.input.dialect(), cx.input.policy().grammar(), &conditions(n)).is_empty() {
        return Some(Blocker::Conversion);
    }
    if let Some(at) = wildcard_at(filter) {
        return Some(Blocker::Wildcard(at));
    }
    match column_wrapping(filter, cx.date_cast_index_use) {
        Ok(wrapped) => wrapped.map(|(function, column)| Blocker::Function(function, column)),
        Err(UnclassifiedDateCast) => Some(Blocker::UnclassifiedDateCast),
    }
}

/// MySQL's possible keys for a scan that could serve its filter. MySQL lists keys for the WHERE clause and for joins
/// alike, and names them without their columns: with one table in the query every key comes from the filter. In a
/// join, a key counts when it leads with a filtered column, by the catalog from the caller, so an index
/// on the join column isn't taken for one on the filter; on a plan the catalog didn't mark, when its name carries a
/// filtered column (`ix_orders_promo_code` for `promo_code`).
pub(super) fn possible_keys_for_filter(cx: &Cx, n: &PlanNode) -> Vec<String> {
    let facts = n.facts();
    let keys = facts.possible_index_names.clone();
    if !cx.ancestors(n).any(|p| p.kind == NodeKind::Join) {
        return keys;
    }
    let columns: Vec<String> =
        n.predicate.as_deref().map(filter_columns).unwrap_or_default().iter().map(|c| c.to_ascii_lowercase()).collect();
    if let Some(described) = &facts.possible_index_columns {
        let leading: HashMap<&str, String> = described
            .iter()
            .map(|i| (i.name.as_str(), i.columns.first().map_or(String::new(), |c| c.to_ascii_lowercase())))
            .collect();
        return keys
            .into_iter()
            .filter(|k| leading.get(k.as_str()).is_some_and(|lead| columns.iter().any(|c| c == lead)))
            .collect();
    }
    keys.into_iter()
        .filter(|k| {
            let name = k.to_ascii_lowercase();
            columns.iter().any(|c| {
                name.match_indices(c.as_str()).any(|(at, _)| {
                    let before = name[..at].chars().last();
                    let after = name[at + c.len()..].chars().next();
                    before.is_none_or(|b| !b.is_ascii_alphanumeric())
                        && after.is_none_or(|a| !a.is_ascii_alphanumeric())
                })
            })
        })
        .collect()
}

/// Each CONVERT_IMPLICIT operand in a predicate as written: `[db].[s].[t].[c]`, `[@1]`, `N'x'`, `[Expr1004]`.
pub(super) fn convert_operands(text: &str) -> Vec<&str> {
    convert_calls(text).into_iter().map(|(_, operand)| operand).collect()
}

/// Each CONVERT_IMPLICIT as (the type it converts to, its operand): `nvarchar(64)`, `[db].[s].[t].[c]`.
pub fn convert_calls(text: &str) -> Vec<(&str, &str)> {
    const CALL: &str = "CONVERT_IMPLICIT(";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(CALL) {
        let after = &rest[i + CALL.len()..];
        // The target type comes first and may have its own parentheses: nvarchar(200).
        let mut depth = 0i32;
        let start = after.char_indices().find_map(|(j, ch)| {
            match ch {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => return Some(j + 1),
                _ => {}
            }
            None
        });
        if let Some(start) = start {
            let operand = &after[start..];
            let (mut depth, mut bracket, mut quote) = (0i32, false, false);
            let mut end = None;
            for (j, ch) in operand.char_indices() {
                match ch {
                    '[' if !quote => bracket = true,
                    ']' if !quote => bracket = false,
                    '\'' if !bracket => quote = !quote,
                    '(' if !bracket && !quote => depth += 1,
                    ')' if !bracket && !quote => {
                        if depth == 0 {
                            end = Some(j);
                            break;
                        }
                        depth -= 1;
                    }
                    ',' if depth == 0 && !bracket && !quote => {
                        end = Some(j);
                        break;
                    }
                    _ => {}
                }
            }
            // An incomplete saved expression is not a column name. Older parsers shortened predicates in the
            // middle of operands; retain no advice from those fragments when the raw plan is unavailable.
            if let Some(end) = end {
                out.push((after[..start - 1].trim(), operand[..end].trim()));
            }
        }
        rest = after;
    }
    out
}

/// The columns `text` implicitly converts, as ("table.column", the type converted to), leaving out those `plan` was
/// captured before they changed (see [`super::CHANGED_SINCE_CAPTURE`]): the mismatches the database still has.
pub fn current_conversions_in(
    plan: &Plan,
    dialect: &dyn culprit_model::dialect::Dialect,
    grammar: &'static culprit_model::dialect::GrammarProfile,
    text: &str,
) -> Vec<(String, String)> {
    current_conversions_with(plan, ColumnReferenceSyntax::from_owner(dialect, grammar), text)
}

/// Legacy unscoped entry retained for callers that do not yet pass the plan owner's `Dialect` and `GrammarProfile`.
pub fn current_conversions(plan: &Plan, text: &str) -> Vec<(String, String)> {
    current_conversions_with(plan, ColumnReferenceSyntax::Unscoped, text)
}

fn current_conversions_with(plan: &Plan, syntax: ColumnReferenceSyntax, text: &str) -> Vec<(String, String)> {
    let facts = plan.facts();
    convert_calls(text)
        .into_iter()
        .filter(|(_, operand)| is_column_operand_with(operand, syntax))
        .filter_map(|(target, operand)| {
            let reference = column_reference_with(plan, syntax, operand)?;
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

pub struct ColumnReference {
    pub label: String,
    pub schema: Option<String>,
    pub table: Option<String>,
    pub column: String,
}

pub fn column_reference_in(
    plan: &Plan,
    dialect: &dyn culprit_model::dialect::Dialect,
    grammar: &'static culprit_model::dialect::GrammarProfile,
    operand: &str,
) -> Option<ColumnReference> {
    column_reference_with(plan, ColumnReferenceSyntax::from_owner(dialect, grammar), operand)
}

pub fn column_reference(plan: &Plan, operand: &str) -> Option<ColumnReference> {
    column_reference_with(plan, ColumnReferenceSyntax::Unscoped, operand)
}

fn column_reference_with(plan: &Plan, syntax: ColumnReferenceSyntax, operand: &str) -> Option<ColumnReference> {
    let parts = column_reference_parts_for(operand, syntax)?;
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

#[derive(Clone, Copy)]
enum ColumnReferenceSyntax {
    Owner {
        grammar: &'static culprit_model::dialect::GrammarProfile,
        allow_alias_suffix: bool,
    },
    /// Compatibility fallback for legacy unscoped entry points (`column_reference`, `is_column_operand`,
    /// `current_conversions`, `converts_column`) until all callers pass the plan owner's `Dialect` and `GrammarProfile`.
    Unscoped,
}

impl ColumnReferenceSyntax {
    fn from_owner(
        dialect: &dyn culprit_model::dialect::Dialect,
        grammar: &'static culprit_model::dialect::GrammarProfile,
    ) -> Self {
        Self::Owner { grammar, allow_alias_suffix: dialect.plan_column_reference_alias_suffix() }
    }

    fn closing_delimiter(self, open: u8) -> Option<u8> {
        match self {
            Self::Owner { grammar, .. } => grammar.plan_identifier_delimiter_close(open),
            Self::Unscoped => match open {
                b'[' => Some(b']'),
                b'"' => Some(b'"'),
                b'`' => Some(b'`'),
                _ => None,
            },
        }
    }

    fn is_unquoted_char(self, ch: char) -> bool {
        ch.is_alphanumeric()
            || ch == '_'
            || match self {
                Self::Owner { grammar, .. } => ch.is_ascii() && grammar.unquoted_identifier_extra_byte(ch as u8),
                Self::Unscoped => matches!(ch, '$' | '#' | '@'),
            }
    }

    fn allow_alias_suffix(self) -> bool {
        match self {
            Self::Owner { allow_alias_suffix, .. } => allow_alias_suffix,
            Self::Unscoped => true,
        }
    }
}

fn column_reference_parts_for(operand: &str, syntax: ColumnReferenceSyntax) -> Option<Vec<String>> {
    let (expression, alias) = split_column_reference_alias_for(operand, syntax);
    if let Some(alias) = alias {
        parse_column_reference_parts_for(alias, syntax)?;
    }
    parse_column_reference_parts_for(expression, syntax)
}

fn split_column_reference_alias_for(operand: &str, syntax: ColumnReferenceSyntax) -> (&str, Option<&str>) {
    let mut steps = 0;
    split_column_reference_alias_steps(operand, syntax, &mut steps)
}

fn split_column_reference_alias_steps<'a>(
    operand: &'a str,
    syntax: ColumnReferenceSyntax,
    steps: &mut usize,
) -> (&'a str, Option<&'a str>) {
    if !syntax.allow_alias_suffix() {
        return (operand, None);
    }
    let bytes = operand.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        *steps += 1;
        if let Some(close) = quote {
            if b == close {
                if bytes.get(i + 1) == Some(&close) {
                    *steps += 1;
                    i += 2;
                } else {
                    quote = None;
                    i += 1;
                }
            } else {
                i += 1;
            }
            continue;
        }
        if b.is_ascii_whitespace() {
            let ws_start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                *steps += 1;
                i += 1;
            }
            if bytes.get(i..i + 2).is_some_and(|kw| kw.eq_ignore_ascii_case(b"as"))
                && bytes.get(i + 2).is_some_and(u8::is_ascii_whitespace)
            {
                *steps += 3;
                let mut alias_start = i + 3;
                while alias_start < bytes.len() && bytes[alias_start].is_ascii_whitespace() {
                    *steps += 1;
                    alias_start += 1;
                }
                return (&operand[..ws_start], Some(&operand[alias_start..]));
            }
            continue;
        }
        quote = syntax.closing_delimiter(b);
        i += 1;
    }
    (operand, None)
}

fn parse_column_reference_parts_for(expression: &str, syntax: ColumnReferenceSyntax) -> Option<Vec<String>> {
    let expr = expression.trim();
    // Redacted expression identifiers replace stripped database qualifiers with a single leading `….`.
    let expr = expr.strip_prefix("….").unwrap_or(expr);
    if expr.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    let mut chars = expr.chars().peekable();
    loop {
        let first = *chars.peek()?;
        if let Some(close_byte) = first.is_ascii().then(|| syntax.closing_delimiter(first as u8)).flatten() {
            let close = close_byte as char;
            chars.next();
            let mut part = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == close {
                    if chars.peek() == Some(&close) {
                        chars.next();
                        part.push(close);
                    } else {
                        closed = true;
                        break;
                    }
                } else {
                    part.push(c);
                }
            }
            if !closed || part.is_empty() {
                return None;
            }
            parts.push(part);
        } else {
            let mut part = String::new();
            while let Some(&c) = chars.peek() {
                if c == '.' {
                    break;
                }
                // Unquoted tokens cannot hold function calls `(`, whitespace, operators or mixed quotes.
                if !syntax.is_unquoted_char(c) {
                    return None;
                }
                part.push(c);
                chars.next();
            }
            if part.is_empty() {
                return None;
            }
            parts.push(part);
        }
        match chars.peek() {
            None => return Some(parts),
            Some('.') => {
                chars.next();
                if chars.peek().is_none() {
                    return None;
                }
            }
            Some(_) => return None,
        }
    }
}

/// Advice is selected from the original conversion operand and same-plan input proof, before rendering prose.
#[derive(Clone)]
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
        let policy = evidence.policy();
        let dialect = policy.dialect();
        let grammar = policy.grammar();
        let target = evidence.target();
        if target.is_empty() {
            return Self::ColumnTypes;
        }
        let operands: Vec<_> = convert_calls(evidence.expression())
            .into_iter()
            .filter(|(to, operand)| {
                *to == target
                    && is_column_operand_in(dialect, grammar, operand)
                    && column_reference_in(plan, dialect, grammar, operand)
                        .is_some_and(|reference| reference.label == evidence.column())
            })
            .collect();
        let [(_, operand)] = operands.as_slice() else { return Self::ColumnTypes };
        if let Some(input) = tvp_column_input(plan, dialect, grammar, operand) {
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
        let policy = evidence.policy();
        let selected = NativeComparisonColumn::read(evidence.plan(), policy.dialect(), policy.grammar(), operand)?;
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
        let policy = evidence.policy();
        let dialect = policy.dialect();
        let grammar = policy.grammar();
        let column = NativeComparisonColumn::read(plan, dialect, grammar, comparison.converted)?;
        if column.node.id != selected.node.id || column.identity != selected.identity {
            return None;
        }
        let input = NativeComparisonColumn::read(plan, dialect, grammar, comparison.counterpart)?;
        if input.node.id == column.node.id {
            return None;
        }
        Some(Self::TableValuedParameterCounterpart {
            input: tvp_column_input(plan, dialect, grammar, comparison.counterpart)?,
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
        match self {
            Self::ColumnTypes => mismatch_fix(column, target),
            Self::TableValuedParameter { input, column, .. }
            | Self::TableValuedParameterCounterpart { input, input_column: column, .. } => {
                t!("insight.implicit_conversion.fix_tvp", input = input, column = column)
            }
        }
    }

    pub fn summary(&self) -> Option<String> {
        match self {
            Self::ColumnTypes => None,
            Self::TableValuedParameter { input, column, target } => {
                Some(t!("insight.implicit_conversion.summary_tvp", input = input, column = column, target = target))
            }
            Self::TableValuedParameterCounterpart { input, input_column, column, target, .. } => Some(t!(
                "insight.implicit_conversion.summary_tvp_counterpart",
                input = input,
                input_column = input_column,
                column = column,
                target = target
            )),
        }
    }

    pub fn verification(&self) -> Option<String> {
        match self {
            Self::ColumnTypes => None,
            Self::TableValuedParameter { .. } | Self::TableValuedParameterCounterpart { .. } => {
                Some(t!("insight.implicit_conversion.verify_tvp"))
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
    fn read(
        plan: &'a Plan,
        dialect: &dyn culprit_model::dialect::Dialect,
        grammar: &'static culprit_model::dialect::GrammarProfile,
        operand: &str,
    ) -> Option<Self> {
        let node = native_conversion_owner(plan, dialect, grammar, operand)?;
        let references = native_conversion_references(dialect, grammar, operand)?;
        let column = references.first()?.last()?.clone();
        Some(Self {
            node,
            label: column_reference_in(plan, dialect, grammar, operand)?.label,
            identity: vec![node.object.clone()?, column],
        })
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
    plan: &Plan,
    dialect: &dyn culprit_model::dialect::Dialect,
    grammar: &'static culprit_model::dialect::GrammarProfile,
    operand: &str,
) -> Option<String> {
    let mut ids = std::collections::BTreeSet::new();
    let nodes = plan.nodes();
    if !nodes.iter().all(|node| ids.insert(node.id)) {
        return None;
    }
    let input = native_conversion_owner(plan, dialect, grammar, operand)?;
    if !matches!(input.kind, NodeKind::Scan | NodeKind::Seek)
        || input.facts().relational_input?.qualified_kind()
            != culprit_model::plan::RelationalInputKind::TableValuedParameter
    {
        return None;
    }
    input.object.clone()
}

pub(super) fn native_conversion_owner<'a>(
    plan: &'a Plan,
    dialect: &dyn culprit_model::dialect::Dialect,
    grammar: &'static culprit_model::dialect::GrammarProfile,
    operand: &str,
) -> Option<&'a PlanNode> {
    let references = native_conversion_references(dialect, grammar, operand)?;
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
    grammar: &'static culprit_model::dialect::GrammarProfile,
    operand: &str,
) -> Option<Vec<Vec<String>>> {
    let syntax = ColumnReferenceSyntax::from_owner(dialect, grammar);
    let (expression, alias) = split_column_reference_alias_for(operand, syntax);
    let mut references = vec![native_column_parts(dialect, syntax, expression)?];
    if let Some(alias) = alias {
        references.push(native_column_parts(dialect, syntax, alias)?);
    }
    Some(references)
}

fn native_column_parts(
    dialect: &dyn culprit_model::dialect::Dialect,
    syntax: ColumnReferenceSyntax,
    expression: &str,
) -> Option<Vec<String>> {
    let parts = parse_column_reference_parts_for(expression, syntax)?;
    let names: Vec<_> = parts.iter().map(String::as_str).collect();
    // Native column references are delimited by the plan owner's dialect. Validate the complete physical or alias
    // reference; COLLATE, arithmetic and other opaque suffixes cannot be treated as part of a column name.
    (parts.len() >= 2 && dialect.qualified(&names).ok().as_deref() == Some(expression.trim())).then_some(parts)
}

fn unique_conversion_relation<'a>(nodes: &[&'a PlanNode], parts: &[String]) -> Option<&'a PlanNode> {
    let (_, relation) = parts.split_last()?;
    let mut matches = nodes.iter().copied().filter(|node| {
        node.names.relation.as_ref().is_some_and(|name| {
            name.catalog.iter().chain(&name.schema).chain(std::iter::once(&name.relation))
                .map(culprit_model::plan::SqlIdent::as_str).eq(relation.iter().map(String::as_str))
        })
            || matches!(relation, [alias] if node.names.alias.as_ref().map(culprit_model::plan::SqlIdent::as_str) == Some(alias.as_str()))
    });
    let matched = matches.next()?;
    matches.next().is_none().then_some(matched)
}

/// Whether a column of type `now` needs no conversion to `converted_to`: the same type, or text of the same kind.
pub fn same_type(now: &str, converted_to: &str) -> bool {
    let norm = |t: &str| t.to_ascii_lowercase().replace(' ', "");
    let (now, to) = (norm(now), norm(converted_to));
    let base = |t: &str| t.split('(').next().unwrap_or("").to_string();
    now == to || (matches!(base(&now).as_str(), "varchar" | "nvarchar" | "char" | "nchar") && base(&now) == base(&to))
}

/// How to fix a column SQL Server converts to `target` to compare it with a value of that type: make the types match,
/// from either side. Which side is right depends on the schema (a team that keeps text as Unicode changes the column),
/// so both are offered. The one wording for every type mismatch, in plan insights and in findings.
pub fn mismatch_fix(column: Option<&str>, target: Option<&str>) -> String {
    let (named, col) = (super::known(column.is_some()), column.unwrap_or_default());
    let (typed, to) = (super::known(target.is_some()), target.unwrap_or_default());
    let unicode = target.is_some_and(|t| {
        let t = t.to_ascii_lowercase();
        t.starts_with("nvarchar") || t.starts_with("nchar")
    });
    if unicode {
        t!("insight.implicit_conversion.fix_unicode", named = named, column = col, target = to)
    } else {
        t!("insight.implicit_conversion.fix", named = named, column = col, typed = typed, target = to)
    }
}

/// A CONVERT_IMPLICIT operand that is a column, not a parameter (`@1`), variable, literal or a value the optimizer made
/// up (`[Expr1002]`, `[Union1006]`, `[Bmk1000]`: letters then a number, never qualified by a table), parsed using the
/// plan owner's `Dialect` and `GrammarProfile`.
pub fn is_column_operand_in(
    dialect: &dyn culprit_model::dialect::Dialect,
    grammar: &'static culprit_model::dialect::GrammarProfile,
    op: &str,
) -> bool {
    is_column_operand_with(op, ColumnReferenceSyntax::from_owner(dialect, grammar))
}

/// Legacy unscoped entry retained for callers that do not yet pass the plan owner's `Dialect` and `GrammarProfile`.
pub fn is_column_operand(op: &str) -> bool {
    is_column_operand_with(op, ColumnReferenceSyntax::Unscoped)
}

fn is_column_operand_with(op: &str, syntax: ColumnReferenceSyntax) -> bool {
    let trimmed = op.trim();
    let Some(parts) = column_reference_parts_for(trimmed, syntax) else { return false };
    let Some(last) = parts.last() else { return false };
    let digits = last.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let computed = parts.len() == 1
        && digits.len() >= 3
        && digits.len() < last.len()
        && digits.chars().all(|c| c.is_ascii_digit());
    !last.is_empty()
        && !last.starts_with('@')
        && !last.starts_with(|c: char| c.is_ascii_digit() || c == '-')
        && !computed
}

/// Whether SQL Server text (a predicate, or a conversion warning's expression) implicitly converts a table's column to
/// compare it with a value of another type: the mismatch that costs an index seek or a good estimate. A conversion the
/// query writes itself (`CONVERT(varchar(36), id)` in a select list) is asked for, and converting a parameter, literal
/// or the optimizer's own value costs nothing: neither is a mismatch. The one rule the plan parser, insights and checks
/// share.
pub fn converts_column(text: &str) -> bool {
    convert_operands(text).into_iter().any(is_column_operand)
}

/// Functions that hide a column from its index when wrapped around it.
const WRAPPERS: &[&str] = &[
    "year",
    "month",
    "day",
    "datepart",
    "datediff",
    "dateadd",
    "date",
    "date_trunc",
    "date_format",
    "date_part",
    "extract",
    "to_char",
    "convert",
    "cast",
    "isnull",
    "ifnull",
    "coalesce",
    "nvl",
    "upper",
    "lower",
    "ltrim",
    "rtrim",
    "trim",
    "substring",
    "substr",
    "left",
    "right",
    "len",
    "length",
    "char_length",
    "abs",
    "replace",
    "format",
    "round",
];

#[derive(Debug)]
pub(super) struct UnclassifiedDateCast;

/// The first known wrapper around a column, or uncertainty when only an unclassified date cast was seen.
pub(super) fn column_wrapping(
    text: &str,
    date_cast: DateCastIndexUse,
) -> Result<Option<(String, String)>, UnclassifiedDateCast> {
    let lower = text.to_ascii_lowercase();
    let mut unclassified = false;
    for f in WRAPPERS {
        let mut from = 0;
        while let Some(at) = lower[from..].find(&format!("{f}(")) {
            let start = from + at;
            from = start + f.len() + 1;
            let before = lower[..start].chars().last();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
                continue;
            }
            let args_start = start + f.len() + 1;
            let args = balanced(&text[args_start..]);
            let args_lower = args.to_ascii_lowercase();
            if args_lower.contains("convert_implicit") {
                continue;
            }
            let to_date = matches!(*f, "convert" | "cast")
                && (args_lower.trim_start().starts_with("date,") || args_lower.trim_end().ends_with(" as date"));
            if to_date && date_cast == DateCastIndexUse::MaySeek {
                continue;
            }
            // The value converted, not the type it is converted to: CONVERT(datetime, @from, 0) converts a parameter,
            // CAST(? AS datetime) a value; neither hides a column.
            let operand = match *f {
                "convert" => args.split_once(',').map_or(args, |(_, rest)| rest),
                "cast" => args_lower.rfind(" as ").map_or(args, |at| &args[..at]),
                _ => args,
            };
            if let Some(col) = identifiers(operand).into_iter().next() {
                if to_date && date_cast == DateCastIndexUse::Unknown {
                    unclassified = true;
                } else {
                    return Ok(Some((f.to_ascii_uppercase(), col)));
                }
            }
        }
    }
    // Postgres casts on a column: `(created_at)::date`, `(o.total)::integer`. Casts to text are harmless (varchar).
    let mut from = 0;
    while let Some(at) = lower[from..].find(")::") {
        let end = from + at;
        from = end + 3;
        let ty: String = lower[end + 3..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if matches!(ty.as_str(), "text" | "varchar" | "bpchar" | "name" | "character" | "unknown" | "regclass") {
            continue;
        }
        let Some(open) = lower[..end].rfind('(') else { break };
        let inner = &text[open + 1..end];
        if let Some(col) = identifiers(inner).into_iter().next() {
            if ty == "date" && date_cast == DateCastIndexUse::Unknown {
                unclassified = true;
            } else {
                return Ok(Some((format!("::{ty}"), col)));
            }
        }
    }
    if unclassified { Err(UnclassifiedDateCast) } else { Ok(None) }
}

/// Where a LIKE with a leading wildcard starts in a condition.
pub(super) fn wildcard_at(filter: &str) -> Option<usize> {
    let lower = filter.to_ascii_lowercase();
    ["like n'%", "like '%", "~~ '%", "~~* '%", "ilike '%", "like _utf8mb4'%"].iter().find_map(|p| lower.find(p))
}

#[cfg(test)]
mod relocated_predicate_tests {
    use super::*;
    use culprit_model::plan::condition_count;

    fn wrapped_column(sql: &str, cast: DateCastIndexUse) -> Option<(String, String)> {
        column_wrapping(sql, cast).unwrap()
    }
    #[test]
    fn identifiers_skip_literals_types_and_parameters() {
        assert_eq!(identifiers("[db].[shop].[orders].[status]=[@P1]"), vec!["status"]);
        assert_eq!(
            identifiers("(date_trunc('day'::text, orders.created_at) = '2026-03-01'::timestamp)"),
            vec!["created_at"]
        );
        assert_eq!(identifiers("(`shop`.`o`.`promo_code` = 'SPRING3')"), vec!["promo_code"]);
        assert_eq!(filter_columns("(status = 'paid') AND (created_at > now())"), vec!["status", "created_at"]);
    }

    #[test]
    fn only_conditions_an_index_can_seek_on_give_keys() {
        for filter in [
            "((status = 'x'::text) OR (region = 'eu'::text))",
            "(status <> 'done'::text)",
            "(shipped_at > created_at)",
            "((price * 1.1) > '100'::numeric)",
            "((created_at + '30 days'::interval) > now())",
            "((created_at)::date = $1)",
            "PROBE([Opt_Bitmap1005],[db].[shop].[orders].[customer_id],N'[IN ROW]')",
        ] {
            assert!(seekable_columns(filter).is_empty(), "{filter}: {:?}", seekable_columns(filter));
        }
        assert_eq!(
            seekable_columns("((status)::text = 'paid'::text) AND (created_at > (now() - '1 day'::interval))"),
            vec!["status", "created_at"]
        );
        assert_eq!(seekable_columns("((kind = 'a'::text) OR (kind = 'b'::text))"), vec!["kind"]);
        assert_eq!(seekable_columns("(amount BETWEEN 10 AND 20) AND (status = 'x')"), vec!["status", "amount"]);
        assert_eq!(seekable_columns("[db].[shop].[orders].[status]=[@P1]"), vec!["status"]);
    }

    #[test]
    fn a_conversion_of_a_value_hides_no_column() {
        assert_eq!(
            wrapped_column("[orders].[created_at]>=CONVERT(datetime,[@from],0)", DateCastIndexUse::MaySeek),
            None
        );
        assert_eq!(
            wrapped_column("(`orders`.`created_at` >= <cache>(cast(? as datetime)))", DateCastIndexUse::TreatAsWrapped),
            None
        );
        assert!(
            wrapped_column("CONVERT(varchar(10),[orders].[created_at],120)=[@d]", DateCastIndexUse::MaySeek).is_some()
        );
    }

    #[test]
    fn wrapped_columns_are_found_on_every_engine() {
        assert_eq!(
            wrapped_column("datepart(year,[db].[shop].[orders].[created_at])=(2026)", DateCastIndexUse::MaySeek),
            Some(("DATEPART".into(), "created_at".into()))
        );
        assert_eq!(
            wrapped_column(
                "(date_trunc('day'::text, orders.created_at) = '2026-03-01')",
                DateCastIndexUse::TreatAsWrapped
            ),
            Some(("DATE_TRUNC".into(), "created_at".into()))
        );
        assert_eq!(
            wrapped_column(
                "(cast(`shop`.`orders`.`created_at` as date) = '2026-03-01')",
                DateCastIndexUse::TreatAsWrapped
            ),
            Some(("CAST".into(), "created_at".into()))
        );
        assert_eq!(
            wrapped_column("((o.total)::integer = 5)", DateCastIndexUse::TreatAsWrapped),
            Some(("::integer".into(), "total".into()))
        );
        // varchar → text casts are how Postgres prints varchar comparisons; the index still works.
        assert_eq!(wrapped_column("((c.email)::text = 'x'::text)", DateCastIndexUse::TreatAsWrapped), None);
        // A conversion of the parameter, not the column.
        assert_eq!(
            wrapped_column("[db].[shop].[orders].[status]=CONVERT(varchar(20),[@P1],0)", DateCastIndexUse::MaySeek),
            None
        );
        // SQL Server seeks through a cast of a datetime column to date (a dynamic seek): nothing blocks the index.
        let to_date = "CONVERT(date,[db].[shop].[orders].[created_at],0)=CONVERT_IMPLICIT(date,[@1],0)";
        assert_eq!(wrapped_column(to_date, DateCastIndexUse::MaySeek), None);
        assert!(
            wrapped_column("CONVERT(varchar(10),[db].[shop].[orders].[created_at],120)='x'", DateCastIndexUse::MaySeek)
                .is_some()
        );
    }

    #[test]
    fn prefixed_string_literals_and_quoted_conjunctions_do_not_confuse_predicate_columns() {
        assert_eq!(
            seekable_columns("[dbo].[orders].[status]=N'open' AND [dbo].[orders].[note]=N'red and blue'"),
            vec!["status", "note"]
        );
        assert_eq!(
            filter_columns("[dbo].[orders].[status]=N'open' AND [dbo].[orders].[created_at]>='2026-01-01'"),
            vec!["status", "created_at"]
        );
        assert_eq!(condition_count("(orders.note = 'a and b' and orders.status = 'open')"), 2);
    }

    #[test]
    fn column_operand_uses_parsed_identifier_parts_without_splitting_delimited_dots() {
        let unscoped_parts = |op: &str| column_reference_parts_for(op, ColumnReferenceSyntax::Unscoped);
        assert!(is_column_operand("[db].[dbo].[orders].[status]"));
        assert!(is_column_operand("[dbo].[orders].[a.b]"));
        assert!(is_column_operand("[dbo].[orders].[qty(usd)]"));
        assert!(is_column_operand("[dbo].[orders].[Expr1002]"));
        assert!(is_column_operand("[a.b]"));
        assert!(is_column_operand("[a]]b].[c.d]"));
        assert_eq!(unscoped_parts("[a]]b].[c.d]"), Some(vec!["a]b".into(), "c.d".into()]));
        assert!(is_column_operand("\"a.b\".\"c.d\""));
        assert_eq!(unscoped_parts("\"a.b\".\"c.d\""), Some(vec!["a.b".into(), "c.d".into()]));
        assert_eq!(unscoped_parts("\"a\"\"b\".\"c.d\""), Some(vec!["a\"b".into(), "c.d".into()]));
        assert!(is_column_operand("`a``b`.`c.d`"));
        assert_eq!(unscoped_parts("`a``b`.`c.d`"), Some(vec!["a`b".into(), "c.d".into()]));
        assert_eq!(unscoped_parts("`a```"), Some(vec!["a`".into()]));
        assert!(is_column_operand("[dbo].[orders].[status] as [o].[status]"));
        assert!(is_column_operand("[dbo].[orders].[qty(usd)]\tAS\n  [o].[qty(usd)]"));
        assert_eq!(
            unscoped_parts("[dbo].[orders].[qty(usd)]\tAS\n  [o].[qty(usd)]"),
            Some(vec!["dbo".into(), "orders".into(), "qty(usd)".into()])
        );
        assert_eq!(
            unscoped_parts("[dbo].[orders].[a as b]"),
            Some(vec!["dbo".into(), "orders".into(), "a as b".into()])
        );
        assert!(is_column_operand("[a]]]"));
        assert_eq!(unscoped_parts("[a]]]"), Some(vec!["a]".into()]));
        for rejected in [
            "",
            "   ",
            ".",
            ".a",
            "a.",
            "a..b",
            "[a].",
            "[Expr1002]",
            "[Union1006]",
            "[Bmk1000]",
            "@1",
            "[@p1]",
            "'abc'",
            "N'abc'",
            "n'abc'",
            "123",
            "-42",
            "12.34",
            "getdate()",
            "dbo.fn_total(1)",
            "foo([dbo].[orders].[id])",
            "[dbo].[fn]()",
            "[dbo].[orders].[id] + 1",
            "[unterminated",
            "[a]]",
            "\"unterminated",
            "`unterminated",
            "`a``",
            "[]",
            "\"\"",
            "``",
            "[a]extra",
            "[dbo].[orders].[status] as",
            "[dbo].[orders].[status] as ",
            "[dbo].[orders].[status] as getdate()",
            "   as [o].[status]",
            "😀.[a]",
        ] {
            assert!(!is_column_operand(rejected), "expected rejection for {rejected:?}");
        }
    }

    #[test]
    fn split_column_reference_alias_is_single_pass_on_long_whitespace_runs() {
        let syntax = ColumnReferenceSyntax::Unscoped;
        let long_spaces = format!("[dbo].[orders].[status]{}tail", " ".repeat(100_000));
        let mut steps = 0;
        let (expr, alias) = split_column_reference_alias_steps(&long_spaces, syntax, &mut steps);
        assert_eq!(expr, long_spaces);
        assert_eq!(alias, None);
        assert!(steps <= long_spaces.len(), "visited {steps} bytes for {} byte input", long_spaces.len());

        let long_alias = format!("[dbo].[orders].[status]{}as{}[o].[status]", " ".repeat(50_000), " ".repeat(50_000));
        let mut steps = 0;
        let (expr, alias) = split_column_reference_alias_steps(&long_alias, syntax, &mut steps);
        assert_eq!(expr, "[dbo].[orders].[status]");
        assert_eq!(alias, Some("[o].[status]"));
        assert!(steps <= long_alias.len(), "visited {steps} bytes for {} byte input", long_alias.len());

        let repeated_false_as = format!("[dbo].[orders].[status]{}", "  asx".repeat(20_000));
        let mut steps = 0;
        let (expr, alias) = split_column_reference_alias_steps(&repeated_false_as, syntax, &mut steps);
        assert_eq!(expr, repeated_false_as);
        assert_eq!(alias, None);
        assert!(steps <= repeated_false_as.len(), "visited {steps} bytes for {} byte input", repeated_false_as.len());
    }

    #[test]
    fn column_operand_accepts_single_leading_redacted_qualifier_ellipsis() {
        use culprit_model::dialect::{
            Backslash, DashCommentRule, Dialect, DollarQuote, DoubleQuote, GrammarProfile, HashLineComment,
            IdentifierQuote, LineCommentEnd, PredicateCase, PreviewLimit, SettingTextLiteral, SqlMode,
        };
        use culprit_model::plan::{NodeKind, PlanKind, PlanNode};
        use culprit_model::{EngineId, Properties};

        struct ScopedTestDialect;
        impl Dialect for ScopedTestDialect {
            fn quote(&self, ident: &str) -> Result<String, culprit_model::dialect::EmptyIdentifier> {
                Ok(format!("[{}]", ident.replace(']', "]]")))
            }
            fn drop_index(&self, _: &str, _: &str, _: &str) -> String {
                unreachable!()
            }
            fn refresh_statistics(&self, _: &str) -> Option<String> {
                None
            }
            fn end_session(&self, _: &str) -> Option<String> {
                None
            }
            fn plan_column_reference_alias_suffix(&self) -> bool {
                true
            }
        }

        static SCOPED_GRAMMAR: GrammarProfile = GrammarProfile {
            regular_identifier: culprit_model::dialect::RegularIdentifier::ASCII_WORD,
            editor_batch_word: None,
            editor_configuration_section: None,
            strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
            modes: &[SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier }],
            default_double_quote: DoubleQuote::Identifier,
            default_string_backslash_escapes: false,
            ansi_quotes_sql_mode: false,
            accept_bracket_identifiers: true,
            accept_backtick_identifiers: true,
            unambiguous_double_quoted_identifiers: true,
            backtick_identifier_backslash_escapes: false,
            double_quoted_identifier_backslash_escapes: false,
            reject_identifier_backslashes_for_catalog_lookup: false,
            lowercase_bare_catalog_identifiers: false,
            catalog_identifier_case_may_be_ambiguous: false,
            statement_word_extra_continue: b"",
            predicate_case: PredicateCase::FoldAll,
            bare_predicate_keywords: &[],
            reserved_identifiers: &[],
            dollar_quote: DollarQuote::Disabled,
            as_dollar_routine_bodies: false,
            unicode_quotes: None,
            parenthesized_parameter_prefixes: b"",
            e_prefixed_string_escapes: false,
            escape_string_continuation_space: b"",
            hash_line_comment: HashLineComment::Disabled,
            slash_line_comments: false,
            line_comment_end: LineCommentEnd::Lf,
            read_dash_comment: DashCommentRule::Always,
            span_dash_comment: DashCommentRule::Always,
            nested_block_comments: false,
            executable_comments: false,
            unclosed_quote_after_separator_is_error: false,
            fingerprint_named_parameters: b"",
            fingerprint_dollar_number_parameters: false,
            fingerprint_fold_unary_sign: true,
            fingerprint_interval_unit_prefix: None,
            insert_format_has_raw_payload: false,
            setting_text_literal: SettingTextLiteral::DoubledQuote,
            preview_limit: PreviewLimit::TrailingLimit,
            limit_offset_comma: false,
            counter_update_last_insert_id: false,
            implicit_statement_boundary: None,
            maintenance: None,
            redact_template_leads: &["SELECT"],
            redact_ddl_modifiers: &[],
            redact_parameter_header: false,
            redact_explain_forms: &[&[]],
            redact_explain_paren_options: &[],
            redact_known_non_template_leads: &[],
            redact_batch_terminator: None,
            redact_implicit_boundary_words: &[],
            redact_implicit_boundary_exceptions: &[],
            redact_cut_clauses: &[],
            redact_external_relation_functions: &[],
            redact_parameter_markers: &["?"],
            redact_pattern_operators: &["LIKE"],
            two_part_relation_leads_with_database: false,
            redact_two_part_builtin_qualifiers: &[],
            compilation_recheck_directive: None,
        };

        let empty_plan = Plan {
            engine: EngineId::from_static("test-engine"),
            statement: None,
            kind: PlanKind::Estimated,
            total_cost: 1.0,
            root: PlanNode {
                id: 1,
                names: Default::default(),
                op: "Scan".into(),
                kind: NodeKind::Scan,
                detail: None,
                object: None,
                index: None,
                seek_predicate: None,
                predicate: None,
                est_rows: 1.0,
                est_executions: 1.0,
                act_rows: None,
                act_executions: None,
                rows_read: None,
                table_rows: None,
                subtree_cost: 1.0,
                self_cost: 1.0,
                act_time_ms: None,
                runtime: None,
                warnings: Vec::new(),
                props: Properties::new(),
                facts: Default::default(),
                children: Vec::new(),
            },
            warnings: Vec::new(),
            index_hints: Vec::new(),
            props: Properties::new(),
            facts: Default::default(),
            raw: None,
            insights: None,
            view: None,
        };

        for (accepted, expected_schema, expected_table, expected_column, expected_label) in [
            ("….[orders].[status]", None, Some("orders"), "status", "orders.status"),
            ("….`status`", None, None, "status", "status"),
            ("….[status]", None, None, "status", "status"),
            ("….orders.status", None, Some("orders"), "status", "orders.status"),
            ("….[dbo].[orders].[status]", Some("dbo"), Some("orders"), "status", "orders.status"),
            ("….[orders].[status] AS [o].[status]", None, Some("orders"), "status", "orders.status"),
        ] {
            assert!(is_column_operand(accepted), "expected unscoped acceptance for {accepted:?}");
            assert!(
                is_column_operand_in(&ScopedTestDialect, &SCOPED_GRAMMAR, accepted),
                "expected scoped acceptance for {accepted:?}"
            );
            let col_ref = column_reference_in(&empty_plan, &ScopedTestDialect, &SCOPED_GRAMMAR, accepted)
                .expect("scoped column reference");
            assert_eq!(col_ref.schema.as_deref(), expected_schema, "{accepted:?} schema");
            assert_eq!(col_ref.table.as_deref(), expected_table, "{accepted:?} table");
            assert_eq!(col_ref.column, expected_column, "{accepted:?} column");
            assert_eq!(col_ref.label, expected_label, "{accepted:?} label");
            assert_ne!(col_ref.schema.as_deref(), Some("…"), "`…` must never be returned as schema");
            assert_ne!(col_ref.table.as_deref(), Some("…"), "`…` must never be returned as table/alias");
            assert!(!col_ref.label.contains('…'), "`…` must never appear in column label");
        }
        for rejected in ["…", "….", "….….[status]", "….a..b", "….getdate()", "[orders].…"] {
            assert!(!is_column_operand(rejected), "expected unscoped rejection for {rejected:?}");
            assert!(
                !is_column_operand_in(&ScopedTestDialect, &SCOPED_GRAMMAR, rejected),
                "expected scoped rejection for {rejected:?}"
            );
            assert!(
                column_reference_in(&empty_plan, &ScopedTestDialect, &SCOPED_GRAMMAR, rejected).is_none(),
                "expected no column reference for {rejected:?}"
            );
        }
    }
}
