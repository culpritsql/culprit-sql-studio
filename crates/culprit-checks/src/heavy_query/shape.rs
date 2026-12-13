use culprit_model::{
    GrammarProfile, PlanQueryWork, Profile,
    sql::{lexer::lex_with_spans, main_statement, statement_body},
    t,
};
use culprit_plans::insights::PlanInput;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementKind {
    /// Returns the rows it finds.
    Read,
    /// Returns one row per group, or one row in all: COUNT, SUM, GROUP BY, DISTINCT.
    Aggregate,
    /// INSERT, UPDATE, DELETE, MERGE: changes rows and returns none.
    Write,
    /// A read that locks the rows it finds until its transaction ends (`SELECT … FOR UPDATE`, `FOR SHARE`, SQL Server's
    /// UPDLOCK): it waits for a transaction holding them, as a write does.
    Locking,
    Other,
}

/// A detached plan has its own admitted grammar and native operator semantics.
pub fn statement_kind(text: &str, profile: &Profile, plan: Option<PlanInput<'_>>) -> StatementKind {
    match plan {
        Some(plan) => StatementKind::for_plan(text, plan),
        None => classify(text, profile.grammar(), profile.plan.query_work, false),
    }
}

impl StatementKind {
    pub fn for_plan(text: &str, plan: PlanInput<'_>) -> Self {
        let policy = plan.policy();
        let work = policy.query_work();
        if &plan.wire().engine != policy.id {
            return Self::Other;
        }
        classify(text, policy.grammar(), work, work.locks_rows(plan.wire()))
    }
}

fn classify(text: &str, grammar: &GrammarProfile, work: &PlanQueryWork, locks_rows: bool) -> StatementKind {
    let verb = main_statement(text).split(|c: char| !c.is_ascii_alphanumeric() && c != '_').next().unwrap_or("");
    if ["insert", "update", "delete", "merge", "replace"].iter().any(|keyword| verb.eq_ignore_ascii_case(keyword)) {
        return StatementKind::Write;
    }
    if !verb.eq_ignore_ascii_case("select") && !verb.eq_ignore_ascii_case("with") {
        return StatementKind::Other;
    }
    if locks_rows || locking_syntax(text, grammar, work) == Some(true) {
        return StatementKind::Locking;
    }
    let lower = squeeze(culprit_model::sql::without_parameter_list(text));
    let aggregate = ["count(", "sum(", "avg(", "min(", "max(", "string_agg(", "array_agg(", "group_concat("]
        .iter()
        .any(|f| calls(&lower, f))
        || lower.contains(" group by ")
        || lower.contains("select distinct ");
    if aggregate { StatementKind::Aggregate } else { StatementKind::Read }
}

/// Versioning advice needs a positive reading of a statement without a locking hint.
pub(crate) fn locking_syntax(text: &str, grammar: &GrammarProfile, work: &PlanQueryWork) -> Option<bool> {
    let text = statement_body(text);
    if let Some(hint) = work.locking_table_hint {
        return hint(text);
    }
    let clauses = work.locking_read_clauses;
    if clauses.is_empty() {
        return Some(false);
    }
    let mut agreed = None;
    for &mode in grammar.modes {
        // Keep literal and quoted tokens as complete spans so they cannot join separate keywords.
        let mut words = Vec::new();
        lex_with_spans(text, grammar, mode, &mut Vec::new(), &mut |_| {}, &mut |_| {}, &mut |range| {
            words.push(&text[range]);
        })
        .ok()?;
        if words.last() == Some(&";") {
            words.pop();
        }
        if words.contains(&";") {
            return None;
        }
        let locking = clauses.iter().any(|clause| {
            !clause.is_empty()
                && words
                    .windows(clause.len())
                    .any(|window| window.iter().zip(*clause).all(|(word, keyword)| word.eq_ignore_ascii_case(keyword)))
        });
        if agreed.is_some_and(|earlier| earlier != locking) {
            return None;
        }
        agreed = Some(locking);
    }
    agreed
}

/// Whether squeezed text calls `function` (written with its opening parenthesis), as a whole name.
pub(super) fn calls(squeezed: &str, function: &str) -> bool {
    squeezed.match_indices(function).any(|(at, _)| {
        squeezed[..at].chars().next_back().is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
    })
}

pub fn squeeze(text: &str) -> String {
    let lower = text.to_ascii_lowercase().replace(['`', '[', ']', '"'], "");
    let collapsed = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.replace(" (", "(").replace("( ", "(").replace(" )", ")").replace(" . ", ".")
}

/// What a statement's rows are called, a run and in all: "Rows returned per run" and "Rows returned", or what the
/// engine's row count means for a write. MySQL counts no rows sent for a write.
pub fn rows_labels(profile: &Profile, kind: StatementKind) -> Option<(String, String)> {
    if kind == StatementKind::Write {
        // What the engine's row count means for a write: a run's ("Rows changed per run") and all runs' ("Rows changed").
        let rows = profile.statement_metrics().write_rows?;
        Some((culprit_model::i18n::t(rows.per_run_key(), &[]), culprit_model::i18n::t(rows.total_key(), &[])))
    } else {
        Some((t!("common.metric.rows_returned_per_run"), t!("common.metric.rows_returned")))
    }
}
