use culprit_model::{Profile, t};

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

pub fn statement_kind(lower: &str, body: &str) -> StatementKind {
    // The statement a WITH list leads to: `WITH b AS (SELECT …) DELETE …` is a delete.
    let body = body.trim_start_matches(|c: char| c.is_whitespace() || c == '(');
    if ["insert", "update", "delete", "merge", "replace"].iter().any(|v| body.starts_with(v)) {
        return StatementKind::Write;
    }
    if !(body.starts_with("select") || body.starts_with("with")) {
        return StatementKind::Other;
    }
    if locking_clause(lower).is_some() {
        return StatementKind::Locking;
    }
    let aggregate = ["count(", "sum(", "avg(", "min(", "max(", "string_agg(", "array_agg(", "group_concat("]
        .iter()
        .any(|f| calls(lower, f))
        || lower.contains(" group by ")
        || lower.contains("select distinct ");
    if aggregate { StatementKind::Aggregate } else { StatementKind::Read }
}

/// The clause by which a read locks the rows it finds, as written: `FOR UPDATE`, `FOR NO KEY UPDATE`, `FOR SHARE`,
/// `FOR KEY SHARE`, MySQL's `LOCK IN SHARE MODE`, SQL Server's UPDLOCK, XLOCK and HOLDLOCK hints. From squeezed text.
fn locking_clause(squeezed: &str) -> Option<&'static str> {
    const CLAUSES: [(&str, &str); 8] = [
        ("for update", "FOR UPDATE"),
        ("for no key update", "FOR NO KEY UPDATE"),
        ("for share", "FOR SHARE"),
        ("for key share", "FOR KEY SHARE"),
        ("lock in share mode", "LOCK IN SHARE MODE"),
        ("updlock", "UPDLOCK"),
        ("xlock", "XLOCK"),
        ("holdlock", "HOLDLOCK"),
    ];
    let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    CLAUSES.iter().find_map(|(clause, name)| {
        squeezed
            .match_indices(clause)
            .any(|(at, _)| {
                !word(squeezed[..at].chars().next_back()) && !word(squeezed[at + clause.len()..].chars().next())
            })
            .then_some(*name)
    })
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
