use crate::evidence::requirements::Requirement;
use std::sync::LazyLock;

use crate::{Applicability, CheckDecl, Decision, Evidence, ScoreBasis, SharedCheck, Tense, Words, severity_score};
use culprit_model::{
    AdviceSql, Fix, Profile, ResetMarker, ServerInfo, SettingChange, SettingValue, Severity, SourceOutcome,
    SourceState, WorkloadKind,
    catalog::TableStat,
    counter_rates::{AdmittedCounterRate, counter_span_seconds},
    coverage::source_outcome,
    finding::{Category, Subject, SubjectKind},
    format, i18n, t,
    time::RATE_MIN_HOURS,
    workload::{PER_DAY_MIN_HOURS, Workload},
};

/// All configuration checks share a catalog slot. Each native evaluator
/// further restricts it to the owner and the settings source it actually reads.
pub static CONFIGURATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::Config,
        Category::Configuration,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Settings, Requirement::ConfigurationApplicability],
        || crate::CheckText {
            title: culprit_model::t!("check.config.info.title"),
            description: culprit_model::t!("check.config.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration
});

pub fn setting_change(server: &ServerInfo, name: &str, value: &SettingValue<'_>, profile: &Profile) -> SettingChange {
    // A managed service changes server settings in its own control, not with SQL (`Platform::settings_control`).
    let Ok(policy) = profile.server_policy(server) else {
        return SettingChange { how: String::new(), sql: None };
    };
    if let Some(control) = server.platform().and_then(culprit_model::Platform::settings_control) {
        let control = control.render();
        if let Some(mut database) = profile.database_setting_value(policy, name, value) {
            database.how.push(' ');
            database.how.push_str(&t!("support.setting.every_database", control = control));
            return database;
        }
        return SettingChange {
            how: t!("support.setting.in_control", name = name, value = value.display_text(), control = control),
            sql: None,
        };
    }
    profile.change_setting_value(policy, name, value)
}

/// Several settings changed together, worded the way [`setting_change`] words one: one sentence naming them all, and
/// the statements, on a server where they run.
pub fn settings_change(server: &ServerInfo, changes: &[(&str, SettingValue<'_>)], profile: &Profile) -> SettingChange {
    let Some(((last, last_value), lead)) = changes.split_last() else {
        return SettingChange { how: String::new(), sql: None };
    };
    let mut each: Vec<SettingChange> = changes.iter().map(|(n, v)| setting_change(server, n, v, profile)).collect();
    let sql = profile
        .dialect()
        .advice_syntax()
        .and_then(|syntax| AdviceSql::join(each.iter_mut().filter_map(|change| change.sql.take()), syntax.newline));
    // On a managed service a setting kept per database is set with SQL, the others in the platform's control: one
    // sentence can't say both, so each says its own.
    let per_database = server.platform().and_then(culprit_model::Platform::settings_control).is_some()
        && changes.iter().any(|(n, v)| {
            profile.server_policy(server).ok().and_then(|policy| profile.database_setting_value(policy, n, v)).is_some()
        });
    if per_database {
        let how: Vec<String> = each.into_iter().map(|c| c.how).collect();
        return SettingChange { how: how.join(" "), sql };
    }
    // "a to 1, b to 2 and c": every setting but the last with its value, the last one's said by `setting_change`.
    let mut names: Vec<String> =
        lead.iter().map(|(n, v)| t!("check.config.setting_to", setting = *n, value = v.display_text())).collect();
    names.push(last.to_string());
    let mut change = setting_change(server, &format::list(&names), last_value, profile);
    change.sql = sql;
    change
}

/// Days established by the source's counter clock.
pub fn counter_days(uptime_hours: Option<f64>) -> Option<f64> {
    uptime_hours.filter(|hours| hours.is_finite() && *hours >= 0.0).map(|hours| hours / 24.0)
}

/// Statement digests and table counters may have restarted together after server startup.
pub fn statement_counters_may_have_reset<Plan, Cost, Variant, Wait>(
    server: &ServerInfo,
    workload: Option<&Workload<Plan, Cost, Variant, Wait>>,
    profile: &Profile,
) -> bool {
    profile.statement_digests_reset_with_table_counters()
        && digests_begin_with_the_server(server, workload).is_some_and(|begin| !begin)
}

/// `None` if nobody knows since when the digests count.
pub fn digests_begin_with_the_server<Plan, Cost, Variant, Wait>(
    server: &ServerInfo,
    workload: Option<&Workload<Plan, Cost, Variant, Wait>>,
) -> Option<bool> {
    const DIGEST_START_TOLERANCE_SECONDS: f64 = 10.0 * 60.0;
    let workload = workload.filter(|workload| workload.kind() == Some(WorkloadKind::PerformanceSchema))?;
    let started = server.started_at.as_deref().and_then(format::epoch_seconds)?;
    let digests = workload.window_start.as_deref().and_then(format::epoch_seconds)?;
    Some(digests - started <= DIGEST_START_TOLERANCE_SECONDS)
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
    pub fn observed<Plan, Cost, Variant, Wait>(
        server: &ServerInfo,
        workload: Option<&Workload<Plan, Cost, Variant, Wait>>,
        uptime_hours: Option<f64>,
        taken_at: &str,
        profile: &Profile,
    ) -> Self {
        use culprit_model::{CounterResetBasis, CounterStartOverride};
        let days = counter_days(uptime_hours);
        match profile.server_policy(server).ok().and_then(|policy| profile.counter_start_override(policy)) {
            Some(CounterStartOverride::ObservedOnly(key)) => return Self::Owner(key),
            Some(CounterStartOverride::WhenDurationUnknown(key)) if days.is_none() => return Self::Owner(key),
            Some(CounterStartOverride::WhenDurationUnknown(_)) | None => {}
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

    pub fn period(self) -> crate::counter_period::CounterPeriod {
        use culprit_model::key;
        let (start, days) = match self {
            Self::Owner(key) => (key, None),
            Self::PerformanceSchema => (key!("support.since.performance_schema"), None),
            Self::Unknown => (key!("support.since.unknown"), None),
            Self::Known { days, reset } => {
                let key = if reset { key!("support.since.reset") } else { key!("support.since.restart") };
                (key, Some(days))
            }
        };
        crate::counter_period::CounterPeriod { start, days }
    }

    pub fn words(self) -> String {
        self.period().say()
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

/// Whether the counters cover enough time (20 hours) for a per-day rate that isn't an extrapolation.
pub fn per_day_is_measured(days: f64) -> bool {
    days * 24.0 >= PER_DAY_MIN_HOURS
}

/// A counted noun for `n` of it, in the current language: `noun` is the key of a plural message.
pub fn counted(noun: &str, n: f64) -> String {
    i18n::t(noun, &[("n", i18n::Arg::Number(n))])
}

/// [`per_day_is_measured`] for counters of a snapshot: also never on counters that may have been reset since the
/// server started ([`statement_counters_may_have_reset`]), whose length is unknown.
pub fn counters_measure_a_day<P, C, V, W>(
    server: &ServerInfo,
    workload: Option<&Workload<P, C, V, W>>,
    days: f64,
    profile: &Profile,
) -> bool {
    per_day_is_measured(days) && !statement_counters_may_have_reset(server, workload, profile)
}

/// "since SQL Server started 3 days ago". `opening` starts a sentence with it.
pub fn uptime_words(hours: Option<f64>, engine: &str, opening: bool) -> String {
    match (hours, opening) {
        (Some(h), opening) if h >= 47.0 => {
            let n = (h / 24.0).round();
            if opening {
                t!("common.since_started.days_opening", engine = engine, n = n, days = format::digits(format!("{n}")))
            } else {
                t!("common.since_started.days", engine = engine, n = n, days = format::digits(format!("{n}")))
            }
        }
        (Some(h), opening) if h >= 1.5 => {
            let n = h.round();
            if opening {
                t!("common.since_started.hours_opening", engine = engine, n = n, hours = format::digits(format!("{n}")))
            } else {
                t!("common.since_started.hours", engine = engine, n = n, hours = format::digits(format!("{n}")))
            }
        }
        (Some(h), opening) => {
            let n = (h * 60.0).round().max(1.0);
            if opening {
                t!(
                    "common.since_started.minutes_opening",
                    engine = engine,
                    n = n,
                    minutes = format::digits(format!("{n}"))
                )
            } else {
                t!("common.since_started.minutes", engine = engine, n = n, minutes = format::digits(format!("{n}")))
            }
        }
        (None, false) => t!("common.since_started.unknown", engine = engine),
        (None, true) => t!("common.since_started.unknown_opening", engine = engine),
    }
}

pub fn days_between(from: &str, to: &str) -> Option<f64> {
    let a = parse_epoch_seconds(from)?;
    let b = parse_epoch_seconds(to)?;
    Some((b - a) / 86_400.0)
}

/// Seconds since 1970 for an ISO timestamp (`2026-10-14T08:54:29Z`, with or without an offset).
pub fn parse_epoch_seconds(text: &str) -> Option<f64> {
    format::epoch_seconds(text)
}

/// Days of cumulative counters when they cover at least an hour (`RATE_MIN_HOURS`): enough to compare a rate with a
/// threshold.
pub fn counter_days_for_rate(uptime_hours: Option<f64>) -> Option<f64> {
    counter_days(uptime_hours).filter(|d| d * 24.0 >= RATE_MIN_HOURS)
}

/// The hours that a table's usage counters can have run at the most, by its own record. `None` if the row brings none.
pub fn own_counter_hours(table: &TableStat, taken_at: &str) -> Option<f64> {
    table.counted_from.as_ref()?.hours_until(taken_at)
}

/// The hours that a table's usage counters can have run at the most, so that no rate over them is too high. The time
/// that the table brings itself comes before the server's.
pub fn table_counter_hours(table: Option<&TableStat>, uptime_hours: Option<f64>, taken_at: &str) -> Option<f64> {
    let own = table.filter(|table| table.counted_from.is_some());
    own.map_or(uptime_hours, |table| own_counter_hours(table, taken_at))
}

/// The days for a daily number of a table's usage counters ([`table_counter_hours`]).
pub fn table_counter_days(table: Option<&TableStat>, uptime_hours: Option<f64>, taken_at: &str) -> Option<f64> {
    counter_days_for_rate(table_counter_hours(table, uptime_hours, taken_at))
}

/// A cumulative counter's `total` as a daily rate for comparing with a threshold. A total below zero is no count, so it
/// has no rate.
pub fn counter_rate_per_day(counted_hours: Option<f64>, total: f64) -> Option<f64> {
    AdmittedCounterRate::new(total, counted_hours? * 3_600.0).map(AdmittedCounterRate::per_day)
}

/// A counter's own declared reset, without borrowing the server or workload clock.
pub fn counter_days_since(reset: &ResetMarker, taken_at: &str) -> Option<f64> {
    counter_span_seconds(reset, taken_at).map(|seconds| seconds / 86_400.0)
}

pub fn counter_rate_per_day_since(total: f64, reset: &ResetMarker, taken_at: &str) -> Option<f64> {
    AdmittedCounterRate::new(total, counter_span_seconds(reset, taken_at)?).map(AdmittedCounterRate::per_day)
}

/// Days the usage counters have surely counted, for a claim of absence (an index never read, a table never deleted
/// from).
#[allow(clippy::too_many_arguments)]
pub fn watched_days<'a, P, C, V, W>(
    server: &ServerInfo,
    workload: Option<&Workload<P, C, V, W>>,
    uptime_hours: Option<f64>,
    taken_at: &str,
    sources: &[SourceOutcome],
    per_node_index_usage_source: Option<&str>,
    index_read_counters_since: impl Iterator<Item = Option<&'a str>>,
    profile: &Profile,
) -> Option<f64> {
    if profile.per_node_index_usage_resets() {
        let source = per_node_index_usage_source?;
        if !source_outcome(sources, source)
            .is_some_and(|o| matches!(o.state, SourceState::Collected | SourceState::Empty))
        {
            return None;
        }
        // Each contributing node can reset independently. The latest proven reset bounds absence, but cannot be
        // used as the denominator of older positive totals from the other nodes.
        return days_since_each(index_read_counters_since, taken_at)?.reduce(f64::min);
    }
    if statement_counters_may_have_reset(server, workload, profile) {
        return workload.and_then(|w| w.measurement_hours()).map(|hours| hours / 24.0);
    }
    // Without a start for all counters, the read of each index says since when it counts. The longest period is the
    // scan's: an index whose own counters started later is judged by its own (`index_findings::too_new`).
    counter_days(uptime_hours).or_else(|| days_since_each(index_read_counters_since, taken_at)?.reduce(f64::max))
}

/// The days each index has been counted. `None` when one of them doesn't say.
fn days_since_each<'a>(
    starts: impl Iterator<Item = Option<&'a str>>,
    taken_at: &str,
) -> Option<impl Iterator<Item = f64>> {
    let days = starts.map(|since| days_between(since?, taken_at)).collect::<Option<Vec<_>>>()?;
    Some(days.into_iter().filter(|days| *days >= 0.0))
}

/// Whether the usage counters have counted long enough to say that nothing read or changed something.
#[allow(clippy::too_many_arguments)]
pub fn watched_long_enough<'a, P, C, V, W>(
    server: &ServerInfo,
    workload: Option<&Workload<P, C, V, W>>,
    uptime_hours: Option<f64>,
    taken_at: &str,
    sources: &[SourceOutcome],
    per_node_index_usage_source: Option<&str>,
    index_read_counters_since: impl Iterator<Item = Option<&'a str>>,
    profile: &Profile,
) -> bool {
    crate::evidence::absence_is_supported(watched_days(
        server,
        workload,
        uptime_hours,
        taken_at,
        sources,
        per_node_index_usage_source,
        index_read_counters_since,
        profile,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_period_only_includes_a_duration_for_a_measured_start() {
        use culprit_model::key;
        let owner = key!("support.since.userstat");
        for (clock, expected_start, expected_days) in [
            (CounterClock::Unknown, key!("support.since.unknown"), None),
            (CounterClock::PerformanceSchema, key!("support.since.performance_schema"), None),
            (CounterClock::Owner(owner), owner, None),
            (CounterClock::Known { days: 0.25, reset: true }, key!("support.since.reset"), Some(0.25)),
            (CounterClock::Known { days: 2.0, reset: false }, key!("support.since.restart"), Some(2.0)),
        ] {
            let period = clock.period();
            assert_eq!(period.start, expected_start);
            assert_eq!(period.days, expected_days);
        }
    }

    #[test]
    fn a_start_after_the_scan_counts_no_days_and_a_missing_one_leaves_all_unknown() {
        let days = |starts: &[Option<&str>]| {
            days_since_each(starts.iter().copied(), "2026-10-11T12:00:00Z").map(Iterator::collect::<Vec<_>>)
        };
        let (early, same, late) = ("2026-10-01T12:00:00Z", "2026-10-11T12:00:00Z", "2026-10-11T12:00:01Z");
        assert_eq!(days(&[Some(early), Some(same), Some(late)]), Some(vec![10.0, 0.0]));
        assert_eq!(days(&[Some(early), None]), None);
    }

    #[test]
    fn epoch_parsing_handles_offsets() {
        let a = parse_epoch_seconds("2026-10-01T00:00:00Z").unwrap();
        let b = parse_epoch_seconds("2026-10-01T02:00:00+02:00").unwrap();
        assert_eq!(a, b);
        assert_eq!(days_between("2026-10-01T00:00:00Z", "2026-10-11T12:00:00Z"), Some(10.5));
        assert_eq!(days_between("2026-10-01T00:00:00Z", "2026-10-11 12:00:00"), None);
    }
}
