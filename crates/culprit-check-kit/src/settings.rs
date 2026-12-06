use crate::{Decision, Evidence, ScoreBasis, Tense, Words, severity_score};
use culprit_model::{
    Fix, Profile, ServerInfo, SettingChange, Severity, WorkloadKind,
    finding::{Subject, SubjectKind},
    format, t,
    workload::Workload,
};

pub fn setting_change(server: &ServerInfo, name: &str, value: &str, profile: &Profile) -> SettingChange {
    // A managed service changes server settings in its own control, not with SQL (`Platform::settings_control`).
    let policy = profile.server_policy(server);
    if let Some(control) = server.platform().and_then(|p| p.settings_control()) {
        if let Some(mut database) = profile.database_setting(policy, name, value) {
            database.how.push(' ');
            database.how.push_str(&t!("support.setting.every_database", control = control));
            return database;
        }
        return SettingChange {
            how: t!("support.setting.in_control", name = name, value = value, control = control),
            sql: None,
        };
    }
    profile.change_setting(policy, name, value)
}

/// Several settings changed together, worded the way [`setting_change`] words one: one sentence naming them all, and
/// the statements, on a server where they run.
pub fn settings_change(server: &ServerInfo, changes: &[(&str, &str)], profile: &Profile) -> SettingChange {
    let Some(((last, last_value), lead)) = changes.split_last() else {
        return SettingChange { how: String::new(), sql: None };
    };
    let each: Vec<SettingChange> = changes.iter().map(|(n, v)| setting_change(server, n, v, profile)).collect();
    let sql: Vec<String> = each.iter().filter_map(|c| c.sql.clone()).collect();
    // On a managed service a setting kept per database is set with SQL, the others in the platform's control: one
    // sentence can't say both, so each says its own.
    let per_database = server.platform().is_some_and(|p| p.settings_control().is_some())
        && changes.iter().any(|(n, v)| profile.database_setting(profile.server_policy(server), n, v).is_some());
    if per_database {
        let how: Vec<String> = each.into_iter().map(|c| c.how).collect();
        return SettingChange { how: how.join(" "), sql: (!sql.is_empty()).then(|| sql.join("\n")) };
    }
    // "a to 1, b to 2 and c": every setting but the last with its value, the last one's said by `setting_change`.
    let mut names: Vec<String> =
        lead.iter().map(|(n, v)| t!("check.config.setting_to", setting = *n, value = *v)).collect();
    names.push(last.to_string());
    let mut change = setting_change(server, &format::list(&names), last_value, profile);
    change.sql = (!sql.is_empty()).then(|| sql.join("\n"));
    change
}

/// Days established by the source's counter clock.
pub fn counter_days(uptime_hours: Option<f64>) -> Option<f64> {
    uptime_hours.filter(|hours| hours.is_finite() && *hours >= 0.0).map(|hours| hours / 24.0)
}

/// Statement digests and table counters may have restarted together after server startup.
pub fn statement_counters_may_have_reset<Plan, Cost, Variant, Wait, TemporaryWork>(
    server: &ServerInfo,
    workload: Option<&Workload<Plan, Cost, Variant, Wait, TemporaryWork>>,
    profile: &Profile,
) -> bool {
    const DIGEST_START_TOLERANCE_SECONDS: f64 = 10.0 * 60.0;
    let Some(workload) = workload.filter(|workload| workload.kind() == Some(WorkloadKind::PerformanceSchema)) else {
        return false;
    };
    let started = server.started_at.as_deref().and_then(format::epoch_seconds);
    let digests = workload.window_start.as_deref().and_then(format::epoch_seconds);
    profile.statement_digests_reset_with_table_counters()
        && started.zip(digests).is_some_and(|(started, digests)| digests - started > DIGEST_START_TOLERANCE_SECONDS)
}

/// The counter clock used in configuration advice. Catalog keys retain the owner's choice until wording.
#[derive(Clone, Copy)]
pub enum CounterClock {
    Owner(culprit_model::i18n::CatalogKey<'static>),
    PerformanceSchema,
    Known { days: f64, reset: bool },
    Unknown,
}

impl CounterClock {
    pub fn observed<Plan, Cost, Variant, Wait, TemporaryWork>(
        server: &ServerInfo,
        workload: Option<&Workload<Plan, Cost, Variant, Wait, TemporaryWork>>,
        uptime_hours: Option<f64>,
        taken_at: &str,
        profile: &Profile,
    ) -> Self {
        use culprit_model::CounterResetBasis;
        let days = counter_days(uptime_hours);
        if let Some(key) = profile.unknown_counter_start_key(profile.server_policy(server))
            && (days.is_none() || key == culprit_model::key!("support.since.userstat"))
        {
            return Self::Owner(key);
        }
        if statement_counters_may_have_reset(server, workload, profile) {
            return Self::PerformanceSchema;
        }
        let Some(days) = days else { return Self::Unknown };
        let reset = match profile.counter_reset_basis() {
            CounterResetBasis::AlwaysResetTimestamp => true,
            CounterResetBasis::CompareWithServerStart => {
                let elapsed = server
                    .started_at
                    .as_deref()
                    .and_then(format::epoch_seconds)
                    .zip(format::epoch_seconds(taken_at))
                    .map(|(started, taken)| (taken - started) / 86_400.0);
                uptime_hours.zip(elapsed).is_some_and(|(hours, elapsed)| (elapsed * 24.0 - hours).abs() > 0.1)
            }
            CounterResetBasis::ServerRestart => false,
        };
        Self::Known { days, reset }
    }

    pub fn words(self) -> String {
        match self {
            Self::Owner(key) => culprit_model::i18n::t(key, &[]),
            Self::PerformanceSchema => t!("support.since.performance_schema"),
            Self::Unknown => t!("support.since.unknown"),
            Self::Known { days, reset } => {
                let since = if reset { t!("support.since.reset") } else { t!("support.since.restart") };
                if days >= 2.0 {
                    t!("support.since.days", days = format::days_counted(days), since = since)
                } else if days * 24.0 < 1.0 {
                    t!("support.since.minutes", n = (days * 24.0 * 60.0).round().max(1.0), since = since)
                } else {
                    t!("support.since.hours", n = (days * 24.0).round(), since = since)
                }
            }
        }
    }
}

pub fn setting_decision<T>(case: T, key: &str, severity: Severity) -> Decision<T> {
    let mut evidence = Evidence::default();
    evidence.impact.score = ScoreBasis::Explicit(severity_score(severity) * 0.8);
    Decision {
        case,
        subject_key: key.to_owned(),
        subject: Subject { kind: SubjectKind::Setting, name: key.to_owned() },
        evidence,
        facts: Default::default(),
        rate_basis: Default::default(),
        tense: Tense::Current,
    }
}

pub fn setting_words(title: String, summary: String, fix: Fix) -> Words {
    Words {
        title,
        summary,
        fix: Some(fix),
        verify: vec![t!("check.config.verify.in_effect")],
        impact_label: t!("common.impact.setting"),
        ..Words::default()
    }
}
