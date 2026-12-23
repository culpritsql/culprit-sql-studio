//! Interpret native statement errors and present the digest's retained error read.

use culprit_check_kit::lock_advice::LockHolder;
use culprit_check_kit::query_health::{FailureSource, NativeFailure, StatementError, StatementPolicy};
use culprit_model::{AdviceIdentifierQuote, AdviceSql, Fix, Profile, SensitiveKind, SuggestedSql, t};
use culprit_mysql_portable::advice_fragments as sql;

pub const STATEMENT_POLICY: StatementPolicy = StatementPolicy {
    failures: Some(FailureSource::NativeCodes { classify, advise: word }),
    log_lock_waits: Some(crate::lock_capture::log_next_waits),
    slow_log_threshold_ms: crate::settings::slow_log_threshold_ms,
    inflated_lock_time: crate::lock_capture::inflated_lock_time,
    ..StatementPolicy::EMPTY
};

/// The collector records a numeric native code, one space and a localized name. Only
/// the complete code has diagnostic meaning. A name from another locale is never evidence.
fn recorded_failure(profile: &Profile, error: &str) -> Option<(u32, NativeFailure)> {
    if *profile.id != crate::ID {
        return None;
    }
    let (code, name) = error.split_once(' ')?;
    if name.trim().is_empty() {
        return None;
    }
    let failure = match code {
        "3572" => NativeFailure::Expected,
        "1205" => NativeFailure::Error(StatementError::LockWaitTimeout),
        "1213" => NativeFailure::Error(StatementError::Deadlock),
        "3024" | "1969" => NativeFailure::Error(StatementError::StatementTimeout),
        "1062" => NativeFailure::Error(StatementError::Duplicate),
        _ => return None,
    };
    Some((code.parse().ok()?, failure))
}

fn classify(profile: &Profile, error: Option<&str>) -> NativeFailure {
    error
        .and_then(|value| recorded_failure(profile, value))
        .map_or(NativeFailure::Error(StatementError::Other), |(_, failure)| failure)
}

/// Rebuild the public label from the owning catalog without forwarding any input text. A code without a name in the
/// catalog is known by its own label, which holds nothing else.
pub fn shared_error_label(profile: &Profile, error: &str) -> Option<String> {
    let known = recorded_failure(profile, error).map(|(code, _)| code);
    let label = crate::scan::error_label(known.or_else(|| {
        error.split(|letter: char| !letter.is_ascii_digit()).find(|digits| !digits.is_empty())?.parse().ok()
    })?);
    (known.is_some() || *profile.id == crate::ID && label == error).then_some(label)
}

fn word(digest: Option<&str>, code: StatementError, holder: Option<LockHolder>) -> Fix {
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
    let errors = digest.and_then(|digest| {
        culprit_mysql_portable::quote_string_literal(digest).ok()?;
        let mut statement = AdviceSql::builder();
        statement
            .fragment(sql::ERROR_HISTORY)
            .sensitive(SensitiveKind::QueryId, digest, AdviceIdentifierQuote::StringLiteral)
            .fragment(sql::ERRORS_ONLY);
        Some(statement.build())
    });
    // The settings that log the next lock waits, where they are too rare to catch, after the read.
    let logging = holder.and_then(|h| h.sql);
    Fix {
        summary: format!("{advice} {}", t!("check.failing_query.fix.errors_kept")),
        sql: AdviceSql::join(errors.into_iter().chain(logging), sql::BLANK_LINE).map(SuggestedSql::advice),
        cost: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_known_native_code_can_recreate_a_digest_error_label() {
        let owner = &culprit_mysql_portable::PROFILE;
        for code in [1205, 1213, 3024, 1969, 1062, 3572] {
            let raw = format!("{code} private-canary");
            let rendered = crate::scan::error_label(code);
            assert_eq!(shared_error_label(owner, &raw), Some(rendered.clone()));
            assert!(classify(owner, Some(&raw)) == classify(owner, Some(&rendered)));
        }
        for invalid in
            ["", "1205", "1205 ", " 1205 error", "1205extra label", "03572 label", "3572\nlabel", "8723 private-canary"]
        {
            assert!(shared_error_label(owner, invalid).is_none());
            assert!(classify(owner, Some(invalid)) == NativeFailure::Error(StatementError::Other));
        }
        let unnamed = crate::scan::error_label(8723);
        assert_eq!(shared_error_label(owner, &unnamed), Some(unnamed.clone()));
        assert!(shared_error_label(owner, &format!("{unnamed} private-canary")).is_none());
    }

    #[test]
    fn word_quotes_digest_with_mysql_literal_quoter_and_rejects_control_bytes() {
        let fix = word(Some(r"abc'def\"), StatementError::Other, None);
        let sql = fix.sql.expect("valid digest should keep error-history query");
        let profile = &culprit_mysql_portable::PROFILE;
        let sql = sql.render(culprit_model::AdviceDisclosure::Granted, profile.dialect(), profile.grammar()).unwrap();
        assert!(sql.contains(r"WHERE DIGEST = 'abc''def\\' AND MYSQL_ERRNO <> 0;"), "unexpected fix SQL: {sql}");
        for bad in ["abc\0def", "abc\x1adef"] {
            let fix = word(Some(bad), StatementError::Other, None);
            assert!(fix.sql.is_none(), "digest containing {bad:?} must not emit raw control bytes");
        }
    }
}
