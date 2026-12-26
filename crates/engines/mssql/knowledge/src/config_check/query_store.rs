//! Query Store reads produce bound, typed cases for SQL Server configuration diagnosis.

use culprit_check_kit::{
    Decision, Verdict, Words,
    settings::{setting_decision, setting_words},
    workload_finding::number as numeric,
};
use culprit_model::{
    Fix, Severity, Unit,
    catalog::Setting,
    catalog_key,
    finding::{Category, Confidence, FindingCause},
    format, t,
    workload::Workload,
};

use crate::query_store::settings::{self as native, QueryStoreCase, ReadOnlyFix};

#[derive(Clone)]
pub struct CaptureCase<'a> {
    kind: QueryStoreCase,
    workload: Option<&'a Workload>,
    configure_on_primary: bool,
}

impl CaptureCase<'_> {
    pub fn is_operation_mode(&self) -> bool {
        matches!(self.kind, QueryStoreCase::Off | QueryStoreCase::ReadOnly { .. })
    }
}

/// What is worth a finding in the settings of the Query Store. A server that didn't tell its state has none.
pub fn cases<'a>(settings: &[Setting], workload: Option<&'a Workload>) -> Vec<CaptureCase<'a>> {
    use crate::query_store::{QueryStoreReadMode, RecordedMode};
    let setting = |name: &str| Setting::named(settings, name).map(|setting| setting.value.as_str());
    let size = |name| setting(name)?.trim().parse::<f64>().ok().filter(|size| size.is_finite() && *size >= 0.0);
    let state = setting(native::ACTUAL_STATE);
    let configure_on_primary = state.and_then(RecordedMode::from_setting)
        == Some(RecordedMode::Readable(QueryStoreReadMode::ReadCaptureSecondary));
    let found = native::evaluate(native::QueryStoreInput {
        actual_state: state,
        read_only_reason: setting(native::READ_ONLY_REASON).and_then(|value| value.trim().parse().ok()),
        used_mb: size(native::SIZE_MB),
        max_mb: size(native::MAX_SIZE_MB),
        cleanup_mode: setting(native::CLEANUP_MODE),
        capture_mode: setting(native::CAPTURE_MODE),
        wait_mode: setting(native::WAIT_MODE),
        window_statements: workload.map(|workload| workload.query_count),
    });
    found.into_iter().map(|kind| CaptureCase { kind, workload, configure_on_primary }).collect()
}

pub fn verdict(case: &CaptureCase<'_>) -> Verdict {
    let (severity, confidence) = match case.kind {
        QueryStoreCase::Size { .. } => (Severity::Medium, Confidence::High),
        QueryStoreCase::Off
        | QueryStoreCase::ReadOnly { fix: ReadOnlyFix::Room | ReadOnlyFix::Capture | ReadOnlyFix::Disk, .. } => {
            (Severity::Medium, Confidence::Medium)
        }
        QueryStoreCase::CaptureAll { busy: true, .. } => (Severity::Medium, Confidence::Medium),
        _ => (Severity::Low, Confidence::Medium),
    };
    Verdict { category: Category::Configuration, severity, confidence, actionability: Default::default() }
}

pub fn evidence(case: CaptureCase<'_>) -> Decision<CaptureCase<'_>> {
    let key = match case.kind {
        QueryStoreCase::Off | QueryStoreCase::ReadOnly { .. } => super::subjects::QUERY_STORE,
        QueryStoreCase::Size { .. } => super::subjects::QUERY_STORE_SIZE,
        QueryStoreCase::CaptureAll { .. } => super::subjects::QUERY_STORE_CAPTURE,
        QueryStoreCase::WaitsOff => super::subjects::QUERY_STORE_WAITS,
    };
    let severity = verdict(&case).severity;
    let metric = match case.kind {
        QueryStoreCase::Size { used_mb, max_mb } => {
            Some(numeric(catalog_key!("check.config.query_store_size.metric.used"), used_mb / max_mb, Unit::Ratio))
        }
        _ => None,
    };
    let mut decision = setting_decision(case, key, severity);
    decision.evidence.metrics.extend(metric);
    decision.facts.cause = Some(FindingCause::StatisticsCapture);
    decision
}

use super::{database_limit, database_option, frag};

pub fn words(case: &CaptureCase<'_>, db: &str) -> Words {
    let mut words = match case.kind {
        QueryStoreCase::Off => setting_words(
            t!("check.config.query_store.title"),
            t!("check.config.query_store.summary"),
            Fix {
                summary: t!("check.config.query_store.fix"),
                sql: Some(database_option(db, frag::ENABLE_QUERY_STORE)),
                cost: Some(t!("check.config.query_store.fix_cost")),
            },
        ),
        QueryStoreCase::ReadOnly { reason, fix, max_mb } => read_only_words(db, reason, fix, max_mb),
        QueryStoreCase::Size { used_mb: used, max_mb: max } => {
            let mut words = setting_words(
                t!("check.config.query_store_size.title", share = format::percent(used / max)),
                t!(
                    "check.config.query_store_size.summary",
                    used = format::digits(used.round().to_string()),
                    max = format::digits(max.round().to_string())
                ),
                Fix {
                    summary: t!("check.config.query_store_size.fix"),
                    sql: Some(database_limit(
                        db,
                        frag::SET_QUERY_STORE_SIZE,
                        (((max * 2.0) / 1024.0).ceil() * 1024.0) as i64,
                        frag::SET_QUERY_STORE_CLEANUP,
                    )),
                    cost: Some(t!("check.config.query_store_size.fix_cost")),
                },
            );
            words.metric_labels.push(t!("check.config.query_store_size.metric.used"));
            words
        }
        QueryStoreCase::CaptureAll { statements, busy } => {
            let window = case.workload.map(Workload::window_phrase).unwrap_or_default();
            let summary = match statements {
                Some(n) if busy => {
                    t!("check.config.query_store_capture.summary.busy", count = format::count(n), window = &window)
                }
                Some(n) => t!(
                    "check.config.query_store_capture.summary.quiet",
                    n = n,
                    count = format::count(n),
                    window = &window
                ),
                None => t!("check.config.query_store_capture.summary.unknown"),
            };
            setting_words(
                t!("check.config.query_store_capture.title"),
                summary,
                Fix {
                    summary: t!("check.config.query_store_capture.fix"),
                    sql: Some(database_option(db, frag::AUTO_CAPTURE)),
                    cost: None,
                },
            )
        }
        QueryStoreCase::WaitsOff => setting_words(
            t!("check.config.query_store_waits.title"),
            t!("check.config.query_store_waits.summary"),
            Fix {
                summary: t!("check.config.query_store_waits.fix"),
                sql: Some(database_option(db, frag::CAPTURE_WAITS)),
                cost: None,
            },
        ),
    };
    let requires_primary = case.configure_on_primary && !case.is_operation_mode();
    if requires_primary {
        if let Some(fix) = words.fix.as_mut() {
            fix.sql = None;
        }
        words.caveats.push(t!("common.query_store.primary_configuration"));
    }
    words
}

fn read_only_words(db: &str, reason: u64, fix: ReadOnlyFix, max: Option<f64>) -> Words {
    let reasons: Vec<String> = native::REASONS
        .iter()
        .filter(|(code, _)| reason & code != 0)
        .map(|(_, why)| culprit_model::i18n::t(why, &[]))
        .collect();
    let why = if reasons.is_empty() {
        t!("check.config.query_store_read_only.reason.code", code = format::digits(reason.to_string()))
    } else {
        format::list(&reasons)
    };
    let (summary, sql) = match fix {
        ReadOnlyFix::Room => {
            // Never less room than it has now.
            let room = max.map_or(2048.0, |m| (m * 2.0).max(2048.0));
            (
                t!("check.config.query_store_read_only.fix.room"),
                database_limit(
                    db,
                    frag::SET_QUERY_STORE_SIZE,
                    room.round_ties_even() as i64,
                    frag::RESUME_QUERY_STORE_CLEANUP,
                ),
            )
        }
        ReadOnlyFix::Capture => {
            (t!("check.config.query_store_read_only.fix.capture"), database_option(db, frag::RESUME_AUTO_CAPTURE))
        }
        ReadOnlyFix::Disk => {
            (t!("check.config.query_store_read_only.fix.disk"), database_option(db, frag::RESUME_QUERY_STORE))
        }
        ReadOnlyFix::Wait => {
            (t!("check.config.query_store_read_only.fix.wait"), database_option(db, frag::RESUME_QUERY_STORE))
        }
        ReadOnlyFix::Resume => {
            (t!("check.config.query_store_read_only.fix.set"), database_option(db, frag::RESUME_QUERY_STORE))
        }
    };
    setting_words(
        t!("check.config.query_store_read_only.title"),
        if fix == ReadOnlyFix::Resume {
            t!("check.config.query_store_read_only.summary_set")
        } else {
            t!("check.config.query_store_read_only.summary", why = why)
        },
        Fix { summary, sql: Some(sql), cost: None },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(values: &[(&str, &str)]) -> Vec<Setting> {
        let setting = |(name, value): &(&str, &str)| Setting {
            name: (*name).into(),
            value: (*value).into(),
            default_value: None,
            scope: "database".into(),
        };
        values.iter().map(setting).collect()
    }

    #[test]
    fn a_server_that_did_not_tell_its_state_has_no_finding() {
        let kinds = |values: &[(&str, &str)]| -> Vec<QueryStoreCase> {
            cases(&settings(values), None).into_iter().map(|case| case.kind).collect()
        };
        assert_eq!(kinds(&[(native::CAPTURE_MODE, "ALL")]), []);
        assert_eq!(kinds(&[(native::ACTUAL_STATE, "READ_WRITE")]), []);
        assert_eq!(kinds(&[(native::ACTUAL_STATE, "OFF")]), [QueryStoreCase::Off]);
    }

    #[test]
    fn only_a_size_that_can_be_one_fills_the_store() {
        let is_full = |used: &str| {
            let values = [(native::ACTUAL_STATE, "READ_WRITE"), (native::SIZE_MB, used), (native::MAX_SIZE_MB, "100")];
            !cases(&settings(&values), None).is_empty()
        };
        assert!(is_full("95"));
        for used in ["5", "inf", "NaN", "-95", "unknown"] {
            assert!(!is_full(used), "{used}");
        }
    }

    #[test]
    fn retained_secondary_keeps_the_caveat_and_cannot_authorize_query_store_sql() {
        let secondary = [
            (native::ACTUAL_STATE, "READ_CAPTURE_SECONDARY"),
            (native::CAPTURE_MODE, "ALL"),
            (native::WAIT_MODE, "OFF"),
        ];
        let found = cases(&settings(&secondary), None);
        assert_eq!(found.len(), 2);
        for case in found {
            let words = words(&case, "[orders]");
            assert_eq!(words.caveats, vec![t!("common.query_store.primary_configuration")]);
            assert!(words.fix.unwrap().sql.is_none());
        }
    }
}
