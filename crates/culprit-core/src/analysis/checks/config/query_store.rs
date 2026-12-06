//! Query Store reads produce bound, typed cases for configuration diagnosis.

use crate::{Workload, engine_ids};
use culprit_check_kit::{CaptureModeRemedy, ConfigCase, Contributed, Decision, Verdict, Words};
use culprit_mssql::agent_jobs::query_store as native;

use crate::analysis::checks::config::*;

#[derive(Clone)]
pub struct CaptureCase<'a> {
    kind: ConfigCase,
    workload: Option<&'a Workload>,
    configure_on_primary: bool,
    state_observed: bool,
}

impl CaptureCase<'_> {
    pub(in crate::analysis::checks) fn is_operation_mode(&self) -> bool {
        matches!(self.kind, ConfigCase::WorkloadCaptureOff | ConfigCase::WorkloadCaptureReadOnly { .. })
    }
}

fn evaluated(snapshot: &Snapshot) -> Option<Vec<ConfigCase>> {
    let state = value(snapshot, &[native::ACTUAL_STATE])?;
    Some(
        native::evaluate(native::QueryStoreInput {
            actual_state: Some(state),
            read_only_reason: value(snapshot, &[native::READ_ONLY_REASON]).and_then(|value| value.trim().parse().ok()),
            used_mb: number(snapshot, native::SIZE_MB),
            max_mb: number(snapshot, native::MAX_SIZE_MB),
            cleanup_mode: value(snapshot, &[native::CLEANUP_MODE]),
            capture_mode: value(snapshot, &[native::CAPTURE_MODE]),
            wait_mode: value(snapshot, &[native::WAIT_MODE]),
            window_statements: snapshot.workload.as_ref().map(|workload| workload.query_count),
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

pub fn query_store_contribution(
    snapshot: &Snapshot,
    access: EngineAccess,
) -> culprit_model::Result<Option<Contributed<Vec<ConfigCase>>>> {
    access.require_owner(&snapshot.server.engine)?;
    access.require_owner(engine_ids::MSSQL)?;
    evaluated(snapshot)
        .map(|cases| kit::Bound::from_snapshot(snapshot, cases).map(kit::Bound::into_contribution))
        .transpose()
}

pub(in crate::analysis::checks) fn selected<'a>(
    cases: impl Iterator<Item = ConfigCase> + 'a,
    workload: Option<&'a Workload>,
    state: Option<&str>,
) -> impl Iterator<Item = CaptureCase<'a>> + 'a {
    let configure_on_primary = state == Some("READ_CAPTURE_SECONDARY");
    let state_observed = state.is_some();
    cases.map(move |kind| CaptureCase { kind, workload, configure_on_primary, state_observed })
}

pub(in crate::analysis::checks) fn verdict(case: &CaptureCase<'_>) -> Verdict {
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

pub(in crate::analysis::checks) fn evidence(case: CaptureCase<'_>) -> Decision<CaptureCase<'_>> {
    let key = match case.kind {
        ConfigCase::WorkloadCaptureOff | ConfigCase::WorkloadCaptureReadOnly { .. } => "query-store",
        ConfigCase::WorkloadCaptureNearlyFull { .. } => "query-store-size",
        ConfigCase::WorkloadCaptureAll { .. } => "query-store-capture",
        ConfigCase::WorkloadWaitCaptureOff => "query-store-waits",
    };
    let severity = verdict(&case).severity;
    let metric = match case.kind {
        ConfigCase::WorkloadCaptureNearlyFull { used_mib, maximum_mib } => Some(kit::numeric(
            crate::key!("check.config.query_store_size.metric.used"),
            used_mib / maximum_mib,
            Unit::Ratio,
        )),
        _ => None,
    };
    let mut decision = kit::setting_decision(case, key, severity);
    decision.evidence.metrics.extend(metric);
    decision.facts.cause = Some(culprit_model::finding::FindingCause::StatisticsCapture);
    decision
}

pub(in crate::analysis::checks) fn words(case: &CaptureCase<'_>, db: &str) -> Words {
    let mut words = match case.kind {
        ConfigCase::WorkloadCaptureOff => kit::setting_words(
            t!("check.config.query_store.title"),
            t!("check.config.query_store.summary"),
            Fix {
                summary: t!("check.config.query_store.fix"),
                sql: Some(format!(
                    "ALTER DATABASE {db} SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE, QUERY_CAPTURE_MODE = AUTO);"
                )),
                cost: Some(t!("check.config.query_store.fix_cost")),
            },
        ),
        ConfigCase::WorkloadCaptureReadOnly { reason, remedy, maximum_mib } => {
            read_only_words(db, reason, remedy, maximum_mib)
        }
        ConfigCase::WorkloadCaptureNearlyFull { used_mib: used, maximum_mib: max } => {
            let mut words = kit::setting_words(
                t!("check.config.query_store_size.title", share = format::percent(used / max)),
                t!(
                    "check.config.query_store_size.summary",
                    used = used.round().to_string(),
                    max = max.round().to_string()
                ),
                Fix {
                    summary: t!("check.config.query_store_size.fix"),
                    sql: Some(format!(
                        "ALTER DATABASE {db} SET QUERY_STORE (MAX_STORAGE_SIZE_MB = {}, SIZE_BASED_CLEANUP_MODE = AUTO);",
                        ((max * 2.0) / 1024.0).ceil() * 1024.0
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
            kit::setting_words(
                t!("check.config.query_store_capture.title"),
                summary,
                Fix {
                    summary: t!("check.config.query_store_capture.fix"),
                    sql: Some(format!("ALTER DATABASE {db} SET QUERY_STORE (QUERY_CAPTURE_MODE = AUTO);")),
                    cost: None,
                },
            )
        }
        ConfigCase::WorkloadWaitCaptureOff => kit::setting_words(
            t!("check.config.query_store_waits.title"),
            t!("check.config.query_store_waits.summary"),
            Fix {
                summary: t!("check.config.query_store_waits.fix"),
                sql: Some(format!("ALTER DATABASE {db} SET QUERY_STORE (WAIT_STATS_CAPTURE_MODE = ON);")),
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
        t!("check.config.query_store_read_only.reason.code", code = reason.to_string())
    } else {
        format::list(&reasons)
    };
    let (summary, sql) = match fix {
        CaptureModeRemedy::Room => {
            // Never less room than it has now.
            let room = max.map_or(2048.0, |m| (m * 2.0).max(2048.0));
            (
                t!("check.config.query_store_read_only.fix.room"),
                format!(
                    "ALTER DATABASE {db} SET QUERY_STORE (MAX_STORAGE_SIZE_MB = {room:.0}, SIZE_BASED_CLEANUP_MODE = AUTO, OPERATION_MODE = READ_WRITE);"
                ),
            )
        }
        CaptureModeRemedy::AutomaticCapture => (
            t!("check.config.query_store_read_only.fix.capture"),
            format!("ALTER DATABASE {db} SET QUERY_STORE (QUERY_CAPTURE_MODE = AUTO, OPERATION_MODE = READ_WRITE);"),
        ),
        CaptureModeRemedy::Disk => (
            t!("check.config.query_store_read_only.fix.disk"),
            format!("ALTER DATABASE {db} SET QUERY_STORE (OPERATION_MODE = READ_WRITE);"),
        ),
        CaptureModeRemedy::Wait => (
            t!("check.config.query_store_read_only.fix.wait"),
            format!("ALTER DATABASE {db} SET QUERY_STORE (OPERATION_MODE = READ_WRITE);"),
        ),
    };
    kit::setting_words(
        t!("check.config.query_store_read_only.title"),
        t!("check.config.query_store_read_only.summary", why = why),
        Fix { summary, sql: Some(sql), cost: None },
    )
}

#[cfg(test)]
mod tests {
    use super::{
        CaptureCase, CaptureModeRemedy, Category, Confidence, ConfigCase, Contributed, Decision, EngineAccess, Fix,
        Severity, Unit, Verdict, Words, Workload, evaluated, format, kit, native, number, read_only_words, selected,
        shared_case, t, value, verdict, words,
    };
    use crate::engine_ids;

    #[test]
    fn absent_setting_is_distinct_from_an_observed_mode_without_a_finding() {
        let mut snapshot = crate::analysis::waits::snapshot_with(engine_ids::MSSQL);
        snapshot.settings.clear();
        snapshot.workload = None;
        assert!(evaluated(&snapshot).is_none());
        snapshot.settings.push(crate::Setting {
            name: native::ACTUAL_STATE.into(),
            value: "READ_WRITE".into(),
            default_value: None,
            scope: "database".into(),
        });
        assert!(evaluated(&snapshot).unwrap().is_empty());
        snapshot.settings[0].value = "OFF".into();
        assert_eq!(evaluated(&snapshot), Some(vec![ConfigCase::WorkloadCaptureOff]));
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
