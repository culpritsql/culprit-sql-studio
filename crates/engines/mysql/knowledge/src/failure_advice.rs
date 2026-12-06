//! Interpret native statement errors and present the digest's retained error read.

use culprit_check_kit::lock_advice::LockHolder;
use culprit_check_kit::query_health::{NativeFailure, StatementError};
use culprit_model::{Fix, t};

pub fn classify(error: Option<&str>) -> NativeFailure {
    if error.is_some_and(|error| error.starts_with("3572 ")) {
        return NativeFailure::Expected;
    }
    let code = match error.unwrap_or("").split_whitespace().next() {
        Some("1205") => StatementError::LockWaitTimeout,
        Some("1213") => StatementError::Deadlock,
        Some("3024" | "1969") => StatementError::StatementTimeout,
        Some("1062") => StatementError::Duplicate,
        _ => StatementError::Other,
    };
    NativeFailure::Error(code)
}

pub fn has_lock_timeout(error: Option<&str>, unfinished: Option<f64>, executions: f64) -> bool {
    error.is_some_and(|error| error.starts_with("1205"))
        && unfinished.is_some_and(|count| {
            count >= 5.0 && culprit_check_kit::query_health::per_execution(count, executions) >= 0.01
        })
}

pub fn word(digest: Option<&str>, code: StatementError, holder: Option<LockHolder>) -> Fix {
    let advice = match (code, &holder) {
        (StatementError::LockWaitTimeout, Some(h)) => {
            t!("check.failing_query.fix.lock_wait_timeout", lead = &h.lead)
        }
        (StatementError::LockWaitTimeout, None) => String::new(),
        (StatementError::Deadlock, _) => t!("check.failing_query.fix.deadlock"),
        (StatementError::StatementTimeout, _) => t!("check.failing_query.fix.statement_timeout"),
        (StatementError::Duplicate, _) => t!("check.failing_query.fix.duplicate"),
        (StatementError::Other, _) => t!("check.failing_query.fix.read_errors"),
    };
    let errors = digest
        .and_then(|digest| culprit_mysql_portable::quote_string_literal(digest).ok())
        .map(|quoted| {
            format!(
                "SELECT MYSQL_ERRNO, RETURNED_SQLSTATE, MESSAGE_TEXT\n  FROM performance_schema.events_statements_history\n WHERE DIGEST = {quoted} AND MYSQL_ERRNO <> 0;"
            )
        });
    // The settings that log the next lock waits, where they are too rare to catch, after the read.
    let logging = holder.and_then(|h| h.sql);
    Fix {
        summary: format!("{advice} {}", t!("check.failing_query.fix.errors_kept")),
        sql: match (errors, logging) {
            (Some(errors), Some(logging)) => Some(format!("{errors}\n\n{logging}")),
            (errors, logging) => errors.or(logging),
        },
        cost: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_quotes_digest_with_mysql_literal_quoter_and_rejects_control_bytes() {
        let fix = word(Some(r"abc'def\"), StatementError::Other, None);
        let sql = fix.sql.expect("valid digest should keep error-history query");
        assert!(sql.contains(r"WHERE DIGEST = 'abc''def\\' AND MYSQL_ERRNO <> 0;"), "unexpected fix SQL: {sql}");
        for bad in ["abc\0def", "abc\x1adef"] {
            let fix = word(Some(bad), StatementError::Other, None);
            assert!(fix.sql.is_none(), "digest containing {bad:?} must not emit raw control bytes");
        }
    }
}
