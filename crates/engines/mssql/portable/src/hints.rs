//! The hints at the end of a statement, as in `OPTION (MAXDOP 1, LOOP JOIN)`. They tell SQL Server how to run it, so they
//! are shown. The values of `OPTIMIZE FOR` and the plan of `USE PLAN` come from the data, and stay hidden.
//! https://learn.microsoft.com/sql/t-sql/queries/hints-transact-sql-query

use culprit_model::dialect::{ReadSyntax, SyntaxPart, SyntaxToken};
use std::iter::repeat_n;

/// What follows the words of a hint.
#[derive(Clone, Copy)]
enum Operand {
    Nothing,
    Number,
    EqualNumber,
    /// The plan of the statement, or a time.
    Text,
    /// `('DISABLE_OPTIMIZER_ROWGOAL')`
    HintNames,
    /// `(@city = 'Rome', @day UNKNOWN)`
    Parameters,
    /// `(dbo.orders, INDEX (orders_by_day))`
    Table,
}

const HINTS: &[(&str, Operand)] = &[
    ("HASH GROUP", Operand::Nothing),
    ("ORDER GROUP", Operand::Nothing),
    ("CONCAT UNION", Operand::Nothing),
    ("HASH UNION", Operand::Nothing),
    ("MERGE UNION", Operand::Nothing),
    ("LOOP JOIN", Operand::Nothing),
    ("MERGE JOIN", Operand::Nothing),
    ("HASH JOIN", Operand::Nothing),
    ("DISABLE_OPTIMIZED_PLAN_FORCING", Operand::Nothing),
    ("EXPAND VIEWS", Operand::Nothing),
    ("FAST", Operand::Number),
    ("FORCE ORDER", Operand::Nothing),
    ("FORCE EXTERNALPUSHDOWN", Operand::Nothing),
    ("DISABLE EXTERNALPUSHDOWN", Operand::Nothing),
    ("FORCE SCALEOUTEXECUTION", Operand::Nothing),
    ("DISABLE SCALEOUTEXECUTION", Operand::Nothing),
    ("IGNORE_NONCLUSTERED_COLUMNSTORE_INDEX", Operand::Nothing),
    ("KEEP PLAN", Operand::Nothing),
    ("KEEPFIXED PLAN", Operand::Nothing),
    ("MAX_GRANT_PERCENT", Operand::EqualNumber),
    ("MIN_GRANT_PERCENT", Operand::EqualNumber),
    ("MAXDOP", Operand::Number),
    ("MAXRECURSION", Operand::Number),
    ("NO_PERFORMANCE_SPOOL", Operand::Nothing),
    ("OPTIMIZE FOR", Operand::Parameters),
    ("OPTIMIZE FOR UNKNOWN", Operand::Nothing),
    ("PARAMETERIZATION SIMPLE", Operand::Nothing),
    ("PARAMETERIZATION FORCED", Operand::Nothing),
    ("QUERYTRACEON", Operand::Number),
    ("RECOMPILE", Operand::Nothing),
    ("ROBUST PLAN", Operand::Nothing),
    ("USE HINT", Operand::HintNames),
    ("USE PLAN", Operand::Text),
    ("TABLE HINT", Operand::Table),
    ("FOR TIMESTAMP AS OF", Operand::Text),
];

/// The names in `USE HINT`. Another text there can be anything.
const HINT_NAMES: &[&str] = &[
    "ABORT_QUERY_EXECUTION",
    "ASSUME_FIXED_MAX_SELECTIVITY_FOR_REGEXP",
    "ASSUME_FIXED_MIN_SELECTIVITY_FOR_REGEXP",
    "ASSUME_FULL_INDEPENDENCE_FOR_FILTER_ESTIMATES",
    "ASSUME_JOIN_PREDICATE_DEPENDS_ON_FILTERS",
    "ASSUME_MIN_SELECTIVITY_FOR_FILTER_ESTIMATES",
    "ASSUME_PARTIAL_CORRELATION_FOR_FILTER_ESTIMATES",
    "DISABLE_BATCH_MODE_ADAPTIVE_JOINS",
    "DISABLE_BATCH_MODE_MEMORY_GRANT_FEEDBACK",
    "DISABLE_DEFERRED_COMPILATION_TV",
    "DISABLE_INTERLEAVED_EXECUTION_TVF",
    "DISABLE_OPTIMIZED_NESTED_LOOP",
    "DISABLE_OPTIMIZER_ROWGOAL",
    "DISABLE_PARAMETER_SNIFFING",
    "DISABLE_RESULT_SET_CACHE",
    "DISABLE_ROW_MODE_MEMORY_GRANT_FEEDBACK",
    "DISABLE_TSQL_SCALAR_UDF_INLINING",
    "DISALLOW_BATCH_MODE",
    "ENABLE_HIST_AMENDMENT_FOR_ASC_KEYS",
    "ENABLE_QUERY_OPTIMIZER_HOTFIXES",
    "FORCE_DEFAULT_CARDINALITY_ESTIMATION",
    "FORCE_LEGACY_CARDINALITY_ESTIMATION",
    "QUERY_PLAN_PROFILE",
];
const COMPATIBILITY_LEVEL: &str = "QUERY_OPTIMIZER_COMPATIBILITY_LEVEL_";

/// `MAXDOP` and `MAXRECURSION` take no higher number. A longer one isn't written by somebody who tunes a statement.
const HIGHEST_NUMBER: f64 = 32_767.0;
const LONGEST_NUMBER: usize = "100.00".len();

/// Reads `OPTION (...)` up to its closing bracket, or up to the first hint that SQL Server doesn't have.
pub(crate) fn read<'a>(tokens: &mut dyn Iterator<Item = SyntaxToken<'a>>) -> Option<ReadSyntax> {
    let begins = matches!(tokens.next(), Some(SyntaxToken::Word(word)) if word.eq_ignore_ascii_case("OPTION"));
    if !begins || tokens.next() != Some(SyntaxToken::Mark("(")) {
        return None;
    }
    let mut parts = vec![SyntaxPart::Shown; 2];
    let before_the_hints = parts.len();
    let mut hint = Vec::new();
    let mut depth = 0usize;
    for token in tokens {
        match token {
            SyntaxToken::Mark(mark @ ("," | ")")) if depth == 0 => {
                let Some(read) = parts_of(&hint) else { break };
                parts.extend(read);
                parts.push(SyntaxPart::Shown);
                if mark == ")" {
                    return Some(ReadSyntax { parts, complete: true });
                }
                hint.clear();
                continue;
            }
            SyntaxToken::Mark("(") => depth += 1,
            SyntaxToken::Mark(")") => depth -= 1,
            _ => {}
        }
        hint.push(token);
    }
    (parts.len() > before_the_hints).then_some(ReadSyntax { parts, complete: false })
}

fn parts_of(hint: &[SyntaxToken<'_>]) -> Option<Vec<SyntaxPart>> {
    HINTS.iter().find_map(|(name, operand)| {
        let words = name.split(' ').count();
        let (own, rest) = hint.split_at_checked(words)?;
        let named = name.split(' ').zip(own).all(|(word, token)| is_word(*token, word));
        let operand = named.then(|| operand.parts(rest))??;
        Some(repeat_n(SyntaxPart::Shown, words).chain(operand).collect())
    })
}

fn is_word(token: SyntaxToken<'_>, expected: &str) -> bool {
    matches!(token, SyntaxToken::Word(word) if word.eq_ignore_ascii_case(expected))
}

impl Operand {
    /// `None` if something else stands there.
    fn parts(self, tokens: &[SyntaxToken<'_>]) -> Option<Vec<SyntaxPart>> {
        match (self, tokens) {
            (Self::Nothing, []) => Some(vec![]),
            (Self::Number, [SyntaxToken::Value(raw)]) => Some(vec![number(raw)?]),
            (Self::EqualNumber, [SyntaxToken::Mark("="), SyntaxToken::Value(raw)]) => {
                Some(vec![SyntaxPart::Shown, number(raw)?])
            }
            (Self::Text, [SyntaxToken::Literal(_)]) => Some(vec![SyntaxPart::Value]),
            (
                Self::HintNames | Self::Parameters | Self::Table,
                [SyntaxToken::Mark("("), inside @ .., SyntaxToken::Mark(")")],
            ) => {
                let bracket = || [Some(SyntaxPart::Shown)];
                let inside = inside.iter().map(|token| self.part_in_brackets(*token));
                bracket().into_iter().chain(inside).chain(bracket()).collect()
            }
            _ => None,
        }
    }

    fn part_in_brackets(self, token: SyntaxToken<'_>) -> Option<SyntaxPart> {
        match (self, token) {
            (Self::HintNames, SyntaxToken::Literal(raw)) if is_hint_name(raw) => Some(SyntaxPart::Known),
            (_, SyntaxToken::Mark(_) | SyntaxToken::Parameter(_)) => Some(SyntaxPart::Shown),
            (_, SyntaxToken::Literal(_) | SyntaxToken::Value(_)) => Some(SyntaxPart::Value),
            // An index or a table. In `OPTIMIZE FOR`, double quotes can hold a text.
            (Self::Table, SyntaxToken::Word(_) | SyntaxToken::Quoted(_)) => Some(SyntaxPart::Shown),
            (_, SyntaxToken::Quoted(_)) => Some(SyntaxPart::Value),
            (Self::Parameters, _) if is_word(token, "UNKNOWN") => Some(SyntaxPart::Shown),
            (Self::Parameters, _) if is_word(token, "NULL") => Some(SyntaxPart::Value),
            _ => None,
        }
    }
}

/// `None` for a number that no hint takes. The rest is hidden then, not only the number: whoever reads the hints of the
/// masked statement would otherwise take the list for a complete one.
fn number(raw: &str) -> Option<SyntaxPart> {
    let plain = raw.len() <= LONGEST_NUMBER && raw.bytes().all(|byte| byte.is_ascii_digit() || byte == b'.');
    (plain && raw.parse::<f64>().is_ok_and(|number| number <= HIGHEST_NUMBER)).then_some(SyntaxPart::Known)
}

fn is_hint_name(raw: &str) -> bool {
    let name = raw.trim_start_matches(['N', 'n']).trim_matches('\'').to_ascii_uppercase();
    HINT_NAMES.contains(&name.as_str())
        || name
            .strip_prefix(COMPATIBILITY_LEVEL)
            .is_some_and(|level| level.len() == "160".len() && level.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests;
