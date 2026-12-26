//! Query Store reads produce bound, typed cases for SQL Server configuration diagnosis.

use culprit_check_kit::{
    CaptureModeRemedy, ConfigCase, Decision, Verdict, Words,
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

use crate::query_store::settings as native;

#[derive(Clone)]
pub struct CaptureCase<'a> {
    kind: ConfigCase,
    workload: Option<&'a Workload>,
    configure_on_primary: bool,
    state_observed: bool,
}

impl CaptureCase<'_> {
    pub fn is_operation_mode(&self) -> bool {
        matches!(self.kind, ConfigCase::WorkloadCaptureOff | ConfigCase::WorkloadCaptureReadOnly { .. })
    }
}

pub fn evaluated(settings: &[Setting], window_statements: Option<f64>) -> Option<Vec<ConfigCase>> {
    let setting = |name: &str| Setting::named(settings, name).map(|s| s.value.as_str());
    let num = |name: &str| setting(name).and_then(|v| v.trim().parse::<f64>().ok());
    let state = setting(native::ACTUAL_STATE)?;
    Some(
        native::evaluate(native::QueryStoreInput {
            actual_state: Some(state),
            read_only_reason: setting(native::READ_ONLY_REASON).and_then(|value| value.trim().parse().ok()),
            used_mb: num(native::SIZE_MB),
            max_mb: num(native::MAX_SIZE_MB),
            cleanup_mode: setting(native::CLEANUP_MODE),
            capture_mode: setting(native::CAPTURE_MODE),
            wait_mode: setting(native::WAIT_MODE),
            window_statements,
        })
        .into_iter()
        .map(shared_case)
        .collect(),
    )
}

fn shared_case(case: native::QueryStoreCase) -> ConfigCase {
    match case {
        native::QueryStoreCase::Off => ConfigCase::WorkloadCaptureOff,
        native::QueryStoreCase::ReadOnly { reason, fix, max_mb } => ConfigCase::WorkloadCaptureReadOnly {
            reason,
            remedy: match fix {
                native::ReadOnlyFix::Room => CaptureModeRemedy::Room,
                native::ReadOnlyFix::Capture => CaptureModeRemedy::AutomaticCapture,
                native::ReadOnlyFix::Disk => CaptureModeRemedy::Disk,
                native::ReadOnlyFix::Wait => CaptureModeRemedy::Wait,
                native::ReadOnlyFix::Resume => CaptureModeRemedy::Resume,
            },
            maximum_mib: max_mb,
        },
        native::QueryStoreCase::Size { used_mb, max_mb } => {
            ConfigCase::WorkloadCaptureNearlyFull { used_mib: used_mb, maximum_mib: max_mb }
        }
        native::QueryStoreCase::CaptureAll { statements, busy } => ConfigCase::WorkloadCaptureAll { statements, busy },
        native::QueryStoreCase::WaitsOff => ConfigCase::WorkloadWaitCaptureOff,
    }
}

pub fn selected<'a>(
    cases: impl Iterator<Item = ConfigCase> + 'a,
    workload: Option<&'a Workload>,
    state: Option<&str>,
) -> impl Iterator<Item = CaptureCase<'a>> + 'a {
    use crate::query_store::{QueryStoreReadMode, RecordedMode};
    let configure_on_primary = state.and_then(RecordedMode::from_setting)
        == Some(RecordedMode::Readable(QueryStoreReadMode::ReadCaptureSecondary));
    let state_observed = state.is_some();
    cases.map(move |kind| CaptureCase { kind, workload, configure_on_primary, state_observed })
}

pub fn verdict(case: &CaptureCase<'_>) -> Verdict {
    let (severity, confidence) = match case.kind {
        ConfigCase::WorkloadCaptureNearlyFull { .. } => (Severity::Medium, Confidence::High),
        ConfigCase::WorkloadCaptureOff
        | ConfigCase::WorkloadCaptureReadOnly {
            remedy: CaptureModeRemedy::Room | CaptureModeRemedy::AutomaticCapture | CaptureModeRemedy::Disk,
            ..
        } => (Severity::Medium, Confidence::Medium),
        ConfigCase::WorkloadCaptureAll { busy: true, .. } => (Severity::Medium, Confidence::Medium),
        _ => (Severity::Low, Confidence::Medium),
    };
    Verdict { category: Category::Configuration, severity, confidence, actionability: Default::default() }
}

pub fn evidence(case: CaptureCase<'_>) -> Decision<CaptureCase<'_>> {
    let key = match case.kind {
        ConfigCase::WorkloadCaptureOff | ConfigCase::WorkloadCaptureReadOnly { .. } => super::subjects::QUERY_STORE,
        ConfigCase::WorkloadCaptureNearlyFull { .. } => super::subjects::QUERY_STORE_SIZE,
        ConfigCase::WorkloadCaptureAll { .. } => super::subjects::QUERY_STORE_CAPTURE,
        ConfigCase::WorkloadWaitCaptureOff => super::subjects::QUERY_STORE_WAITS,
    };
    let severity = verdict(&case).severity;
    let metric = match case.kind {
        ConfigCase::WorkloadCaptureNearlyFull { used_mib, maximum_mib } => Some(numeric(
            catalog_key!("check.config.query_store_size.metric.used"),
            used_mib / maximum_mib,
            Unit::Ratio,
        )),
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
        ConfigCase::WorkloadCaptureOff => setting_words(
            t!("check.config.query_store.title"),
            t!("check.config.query_store.summary"),
            Fix {
                summary: t!("check.config.query_store.fix"),
                sql: Some(database_option(db, frag::ENABLE_QUERY_STORE)),
                cost: Some(t!("check.config.query_store.fix_cost")),
            },
        ),
        ConfigCase::WorkloadCaptureReadOnly { reason, remedy, maximum_mib } => {
            read_only_words(db, reason, remedy, maximum_mib)
        }
        ConfigCase::WorkloadCaptureNearlyFull { used_mib: used, maximum_mib: max } => {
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
        ConfigCase::WorkloadCaptureAll { statements, busy } => {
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
        ConfigCase::WorkloadWaitCaptureOff => setting_words(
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
    // A contributed case without the observed state can describe the problem but cannot establish a DDL target.
    if (!case.state_observed || requires_primary)
        && let Some(fix) = words.fix.as_mut()
    {
        fix.sql = None;
    }
    if requires_primary {
        words.caveats.push(t!("common.query_store.primary_configuration"));
    }
    words
}

fn read_only_words(db: &str, reason: u64, fix: CaptureModeRemedy, max: Option<f64>) -> Words {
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
        CaptureModeRemedy::Room => {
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
        CaptureModeRemedy::AutomaticCapture => {
            (t!("check.config.query_store_read_only.fix.capture"), database_option(db, frag::RESUME_AUTO_CAPTURE))
        }
        CaptureModeRemedy::Disk => {
            (t!("check.config.query_store_read_only.fix.disk"), database_option(db, frag::RESUME_QUERY_STORE))
        }
        CaptureModeRemedy::Wait => {
            (t!("check.config.query_store_read_only.fix.wait"), database_option(db, frag::RESUME_QUERY_STORE))
        }
        CaptureModeRemedy::Resume => {
            (t!("check.config.query_store_read_only.fix.set"), database_option(db, frag::RESUME_QUERY_STORE))
        }
    };
    setting_words(
        t!("check.config.query_store_read_only.title"),
        if fix == CaptureModeRemedy::Resume {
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

    #[test]
    fn absent_setting_is_distinct_from_an_observed_mode_without_a_finding() {
        assert!(evaluated(&[], None).is_none());
        let mut settings = vec![Setting {
            name: native::ACTUAL_STATE.into(),
            value: "READ_WRITE".into(),
            default_value: None,
            scope: "database".into(),
        }];
        assert!(evaluated(&settings, None).unwrap().is_empty());
        settings[0].value = "OFF".into();
        assert_eq!(evaluated(&settings, None), Some(vec![ConfigCase::WorkloadCaptureOff]));
    }

    #[test]
    fn retained_secondary_keeps_the_caveat_and_cannot_authorize_query_store_sql() {
        let cases =
            [ConfigCase::WorkloadCaptureAll { statements: Some(0.0), busy: false }, ConfigCase::WorkloadWaitCaptureOff];
        for case in selected(cases.into_iter(), None, Some("READ_CAPTURE_SECONDARY")) {
            let words = words(&case, "[orders]");
            assert_eq!(words.caveats, vec![t!("common.query_store.primary_configuration")]);
            assert!(words.fix.unwrap().sql.is_none());
        }
    }
}
