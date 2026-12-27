//! PostgreSQL configuration and `pg_stat_statements` eviction diagnoses.
use std::sync::LazyLock;

use culprit_check_kit::first_few;
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, MetricEvidence, MetricValue, Scan, ScoreBasis, Verdict,
    Wording, Words,
    counter_period::CounterPeriod,
    evidence::severity_for_workload_time,
    settings::{counter_rate_per_day, setting_change, setting_decision, setting_words},
    workload_finding::number as numeric,
};
use culprit_model::{
    Fix, MetricKey, Profile, Result, ServerInfo, Severity, SnapshotBase, Unit,
    catalog::TableStat,
    catalog_key,
    finding::{Category, Confidence, FindingCause},
    format, key,
    resources::signal_id,
    span::span_words,
    t,
    time::RATE_MIN_HOURS,
    waits::WaitClass,
    workload::{PER_DAY_MIN_HOURS, Workload},
};

use crate::{
    autovacuum::{VacuumDecision, VacuumPolicy},
    settings::cohort::PostgresConfigurationAdvice,
};
use culprit_model::{AdviceSizeUnit, SettingValue, SuggestedSql};
use culprit_postgres_portable::advice_fragments as frag;

fn value<'a>(base: &'a SnapshotBase, names: &[&str]) -> Option<&'a str> {
    names.iter().find_map(|name| base.setting(name).map(|setting| setting.value.as_str()))
}

fn days_between(from: &str, to: &str) -> Option<f64> {
    let start = format::epoch_seconds(from)?;
    let end = format::epoch_seconds(to)?;
    let days = (end - start) / 86_400.0;
    (days.is_finite() && days >= 0.0).then_some(days)
}

/// Change in the same statement counter, qualified by both scan clocks and reset markers.
#[derive(Clone, Copy)]
pub struct EvictionWindow<'s> {
    from: &'s str,
    rounds: u64,
    days: f64,
}

impl<'s> EvictionWindow<'s> {
    fn observed(base: &'s SnapshotBase, workload: &Workload, now: culprit_model::Counter) -> Option<Self> {
        let fields = base.fields();
        let before = fields.evictions_before.as_ref()?;
        let identity = fields.identity.as_ref()?;
        if identity.engine != fields.server.engine || identity.database != fields.server.database {
            return None;
        }
        let current =
            culprit_model::MeasurementContext::workload(identity.clone(), workload, fields.taken_at.as_str(), None);
        let rounds = before.continued_delta(now, &current)?;
        let from = before.reference.taken_at.as_str();
        let days = days_between(from, fields.taken_at.as_str())?;
        (days >= RATE_MIN_HOURS / 24.0).then_some(Self { from, rounds, days })
    }

    fn entries_per_day(self, per_round: f64) -> f64 {
        self.rounds as f64 * per_round / self.days
    }
}

fn statement_evictions(base: &SnapshotBase) -> Option<Case<'_>> {
    let workload = base.fields().workload.as_ref()?;
    if !workload.is_cumulative() || workload.kind() != Some(culprit_model::WorkloadKind::StatementStats) {
        return None;
    }
    let rounds = workload.eviction_rounds.filter(|count| count.get() > 0)?;
    let since = EvictionWindow::observed(base, workload, rounds);
    let evicted = Evictions::of(base, rounds, since);
    let quiet = evicted.quiet_days(evicted.raised_room());
    if since.is_some_and(|window| window.rounds == 0 && window.days >= quiet) {
        return None;
    }
    let severity = evictions_severity(base, &evicted, since);
    Some(Case::StatementsEvicted { evicted, since, severity })
}

const MAX_VACUUM_TARGETS: usize = 5;

#[derive(Clone, Copy)]
struct VacuumTarget<'s> {
    table: &'s TableStat,
    rows: f64,
    trigger: f64,
}

/// Both the headline and the SQL start with the largest table eligible for the proposed setting.
#[derive(Clone)]
pub struct VacuumScaleAdvice<'s> {
    configured_factor: String,
    largest: VacuumTarget<'s>,
    additional: Vec<&'s TableStat>,
    more_tables: bool,
}

impl<'s> VacuumScaleAdvice<'s> {
    fn select(tables: &'s [TableStat], policy: VacuumPolicy<'_>) -> Option<Self> {
        let configured = policy.configured_scale()?;
        let mut targets: Vec<_> = tables
            .iter()
            .filter_map(|table| {
                let VacuumDecision::ServerScale { live, trigger } = policy.assess(table)? else { return None };
                Some(VacuumTarget { table, rows: live, trigger })
            })
            .collect();
        targets.sort_unstable_by(|a, b| {
            b.rows
                .total_cmp(&a.rows)
                .then_with(|| a.table.schema.cmp(&b.table.schema))
                .then_with(|| a.table.name.cmp(&b.table.name))
        });
        let more_tables = targets.len() > MAX_VACUUM_TARGETS;
        let mut selected = first_few(MAX_VACUUM_TARGETS, targets).into_iter();
        Some(Self {
            configured_factor: configured.value.clone(),
            largest: selected.next()?,
            additional: selected.map(|target| target.table).collect(),
            more_tables,
        })
    }

    fn words(&self) -> Words {
        let VacuumTarget { table, rows, trigger } = self.largest;
        let targets = std::iter::once(table).chain(self.additional.iter().copied());
        let mut words = setting_words(
            t!("check.config.autovacuum_scale.title", share = format::percent(trigger / rows), table = &table.name),
            t!(
                "check.config.autovacuum_scale.summary",
                factor = format::digits(self.configured_factor.clone()),
                table = table.qualified(),
                rows = format::count(rows),
                changed = format::count(trigger)
            ),
            Fix {
                summary: t!("check.config.autovacuum_scale.fix"),
                sql: crate::maintenance_advice::lower_vacuum_scale(targets),
                cost: None,
            },
        );
        words.verify = vec![if self.more_tables {
            t!("check.config.autovacuum_scale.verify.more_tables")
        } else {
            t!("check.config.autovacuum_scale.verify.gone")
        }];
        words
    }
}

/// What PostgreSQL's settings establish, one finding each.
#[derive(Clone)]
pub enum Case<'s> {
    TrackIoTiming,
    AutovacuumOff,
    AutovacuumScale(VacuumScaleAdvice<'s>),
    StatementsNotTracked,
    /// pg_stat_statements ran out of room: its evictions, and the rounds since the scan the count is read against.
    StatementsEvicted {
        evicted: Evictions,
        since: Option<EvictionWindow<'s>>,
        severity: Severity,
    },
    /// shared_buffers this small beside this much data; `slow_io`: this database's measured I/O time is real.
    SharedBuffers {
        shared: f64,
        data: f64,
        slow_io: bool,
    },
    /// WAL buffers filled this many times.
    WalBuffers {
        full: f64,
        /// Since the statistics of the WAL were reset. They have a time of their own.
        hours: f64,
        current: Option<&'s str>,
    },
}

fn decide<'s>(base: &'s SnapshotBase, configuration: Option<&PostgresConfigurationAdvice>) -> Vec<Case<'s>> {
    let mut out = Vec::new();
    // Planner cost constants are a model of this installation's cache and storage. A default ratio, including on
    // managed storage, proves no slow plan and justifies no database-wide change. Keep them visible in settings.
    if crate::settings::io_timing_disabled(&base.fields().settings) {
        out.push(Case::TrackIoTiming);
    }
    out.extend(health(base, configuration));
    out
}

fn health<'s>(base: &'s SnapshotBase, configuration: Option<&PostgresConfigurationAdvice>) -> Vec<Case<'s>> {
    let fields = base.fields();
    let mut out = Vec::new();
    if configuration.and_then(|read| read.setting("autovacuum")).is_some_and(culprit_model::catalog::Setting::is_off) {
        out.push(Case::AutovacuumOff);
    }

    let maintenance = VacuumPolicy::new(&fields.settings, configuration);
    if let Some(advice) = VacuumScaleAdvice::select(&fields.tables, maintenance) {
        out.push(Case::AutovacuumScale(advice));
    }

    if value(base, &["pg_stat_statements.track"]).is_some_and(|v| v.eq_ignore_ascii_case("none")) {
        out.push(Case::StatementsNotTracked);
    }

    out.extend(statement_evictions(base));

    let shared = value(base, &["shared_buffers"]).and_then(bytes);
    let data = data_bytes(base);
    if !fields.server.is_managed()
        && let Some(shared) = shared
        && shared <= 128.0 * 1024.0 * 1024.0
        && data >= 2.0 * 1024.0 * 1024.0 * 1024.0
    {
        // A miss can be an operating-system cache hit. Only this database's measured I/O time establishes a cost.
        let io_ms: f64 = fields
            .waits
            .iter()
            .filter(|w| w.category == Some(WaitClass::Io))
            .filter_map(|w| w.wait_ms.filter(|ms| ms.is_finite() && *ms >= 0.0))
            .sum();
        let workload = fields.workload.as_ref();
        let runtime = workload.map(|w| w.total_time_ms).unwrap_or(0.0);
        let slow_io = runtime > 0.0
            && severity_for_workload_time(
                workload,
                workload.and_then(|w| w.rate_per_day(io_ms)),
                io_ms,
                io_ms / runtime,
            ) >= Severity::Medium;
        out.push(Case::SharedBuffers { shared, data, slow_io });
    }

    let filled = MetricKey::from_static(signal_id::WAL_BUFFERS_FULL);
    let filled = fields.pressure.as_ref().and_then(|p| p.signal(&filled));
    if let Some((full, hours)) = filled.and_then(|signal| Some((signal.value, signal.counted_hours?)))
        && counter_rate_per_day(Some(hours), full).is_some_and(|r| r >= 24_000.0)
        && value(base, &["wal_buffers"]).and_then(bytes).is_none_or(|b| b < 64.0 * 1024.0 * 1024.0)
    {
        out.push(Case::WalBuffers { full, hours, current: value(base, &["wal_buffers"]) });
    }
    out
}

fn verdict(case: &Case<'_>) -> Verdict {
    let (severity, confidence) = match *case {
        Case::AutovacuumOff => (Severity::High, Confidence::High),
        Case::StatementsNotTracked => (Severity::Medium, Confidence::Medium),
        Case::StatementsEvicted { severity, .. } => (severity, Confidence::High),
        Case::SharedBuffers { slow_io: true, .. } => (Severity::Medium, Confidence::Medium),
        _ => (Severity::Low, Confidence::Medium),
    };
    Verdict { category: Category::Configuration, severity, confidence, actionability: Default::default() }
}

fn evidence<'s>(
    case: Case<'s>,
    profile: &'static Profile,
    workload: Option<&'s Workload>,
) -> Decision<PostgresConfigCase<'s>> {
    let severity = verdict(&case).severity;
    let (key, metrics) = match &case {
        Case::TrackIoTiming => (crate::settings::IO_TIMING, vec![]),
        Case::AutovacuumOff => ("autovacuum", vec![]),
        Case::AutovacuumScale(_) => ("autovacuum-scale", vec![]),
        Case::StatementsNotTracked => ("pg_stat_statements.track", vec![]),
        Case::StatementsEvicted { evicted, since, .. } => {
            let count = |value| MetricEvidence { key: None, value: MetricValue::Number { value, unit: Unit::Count } };
            let mut metrics = vec![numeric(
                catalog_key!("check.config.statements_evicted.metric.rounds"),
                evicted.rounds.get() as f64,
                Unit::Count,
            )];
            metrics.extend(recent_rounds(*since).map(|window| count(window.rounds as f64)));
            metrics.push(count(evicted.entries));
            ("pg_stat_statements.max", metrics)
        }
        Case::SharedBuffers { .. } => ("shared_buffers", vec![]),
        Case::WalBuffers { full, .. } => (
            "wal_buffers",
            vec![numeric(catalog_key!("check.config.wal_buffers.metric.full_writes"), *full, Unit::Count)],
        ),
    };
    let track_io = matches!(case, Case::TrackIoTiming);
    let statistics_capture = matches!(case, Case::StatementsNotTracked | Case::StatementsEvicted { .. });
    let mut decision = setting_decision(PostgresConfigCase { case, profile, workload }, key, severity);
    decision.evidence.metrics = metrics;
    if statistics_capture {
        decision.facts.cause = Some(FindingCause::StatisticsCapture);
    }
    if track_io {
        decision.evidence.impact.score = ScoreBasis::Explicit(4.0);
    }
    decision
}

fn words<P, C, V, W>(
    case: &Case<'_>,
    server: &ServerInfo,
    profile: &Profile,
    workload: Option<&Workload<P, C, V, W>>,
    taken_at: &str,
) -> Words {
    match *case {
        Case::TrackIoTiming => {
            let change = crate::settings::timing_change(server, profile);
            setting_words(
                t!("check.config.track_io_timing.title"),
                t!("check.config.track_io_timing.summary"),
                Fix {
                    summary: [t!("check.config.track_io_timing.fix"), change.how].join(" "),
                    sql: change.sql.map(SuggestedSql::advice),
                    cost: None,
                },
            )
        }
        Case::AutovacuumOff => {
            let change =
                setting_change(server, "autovacuum", &SettingValue::static_fragment(frag::SETTING_ON), profile);
            setting_words(
                t!("check.config.autovacuum.title"),
                t!("check.config.autovacuum.summary"),
                Fix {
                    summary: [t!("check.config.autovacuum.fix"), change.how].join(" "),
                    sql: change.sql.map(SuggestedSql::advice),
                    cost: None,
                },
            )
        }
        Case::AutovacuumScale(ref advice) => advice.words(),
        Case::StatementsNotTracked => {
            let change = setting_change(
                server,
                "pg_stat_statements.track",
                &SettingValue::static_fragment(frag::TRACK_TOP),
                profile,
            );
            setting_words(
                t!("check.config.statements_track.title"),
                t!("check.config.statements_track.summary"),
                Fix {
                    summary: [t!("check.config.statements_track.fix"), change.how].join(" "),
                    sql: change.sql.map(SuggestedSql::advice),
                    cost: None,
                },
            )
        }
        Case::StatementsEvicted { evicted, since, .. } => {
            statements_evicted_words(server, profile, workload, taken_at, &evicted, since)
        }
        Case::SharedBuffers { shared, data, slow_io } => {
            let title = if (shared - 128.0 * 1024.0 * 1024.0).abs() < 1.0 {
                t!("check.config.shared_buffers.title_default")
            } else {
                t!("check.config.shared_buffers.title", size = format::bytes(shared))
            };
            let mut words = setting_words(
                title,
                t!("check.config.shared_buffers.summary", size = format::bytes(shared), data = format::bytes(data)),
                Fix {
                    summary: t!("check.config.shared_buffers.fix"),
                    // The server's memory isn't readable over SQL: the size is the reader's to fill in, never a guess
                    // that could keep a small server from starting.
                    sql: slow_io.then(|| SuggestedSql::from_fragment(frag::SET_SHARED_BUFFERS)),
                    cost: Some(t!("check.config.shared_buffers.fix_cost")),
                },
            );
            words.verify = vec![t!("check.config.verify.after_restart")];
            words
        }
        Case::WalBuffers { full, hours, current } => {
            let current = match current {
                Some(current) => format::name(current),
                None => t!("check.config.wal_buffers.auto_sized"),
            };
            let change =
                setting_change(server, "wal_buffers", &SettingValue::size(64, AdviceSizeUnit::Megabytes), profile);
            let period = CounterPeriod { start: key!("support.since.reset"), days: Some(hours / 24.0) };
            let since = period.say();
            let count = format::count(full);
            let mut words = setting_words(
                t!("check.config.wal_buffers.title", n = full, count = &count, since = &since),
                t!("check.config.wal_buffers.summary", current = current, n = full, count = &count, since = &since),
                Fix {
                    summary: [t!("check.config.wal_buffers.fix"), change.how, t!("check.config.restart_needed")]
                        .join(" "),
                    sql: change.sql.map(SuggestedSql::advice),
                    cost: Some(t!("check.config.wal_buffers.fix_cost")),
                },
            );
            words.metric_labels.push(t!("check.config.wal_buffers.metric.full_writes"));
            words.verify = vec![t!("check.config.verify.after_restart")];
            words
        }
    }
}

/// "128MB", "4GB", "8192kB" (Postgres' pretty values) to bytes.
fn bytes(text: &str) -> Option<f64> {
    let t = text.trim();
    let split = t.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(t.len());
    let (n, unit) = t.split_at(split);
    let n: f64 = n.parse().ok()?;
    let scale = match unit.trim() {
        "B" | "" => 1.0,
        "kB" => 1024.0,
        "MB" => 1024.0 * 1024.0,
        "GB" => 1024.0 * 1024.0 * 1024.0,
        "TB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some(n * scale)
}

fn data_bytes(base: &SnapshotBase) -> f64 {
    base.fields().tables.iter().filter_map(|t| t.total_bytes).sum()
}

/// pg_stat_statements' evictions, counted. `dealloc` counts rounds, not entries: each time the table is full it drops
/// the least-used 5% of its entries, at least 10 (`entry_dealloc`), so the entries lost are about that many times the
/// rounds. A limit above its default may have been raised after some of the rounds: then the default's 5% is the floor.
#[derive(Clone, Copy)]
pub struct Evictions {
    rounds: culprit_model::Counter,
    max: Option<f64>,
    default: Option<f64>,
    raised_from: Option<f64>,
    per_round: f64,
    entries: f64,
    /// The entries evicted a day now: over Culprit's scans where they cover a day and saw rounds (`since`), like a
    /// statement's runs on running totals, otherwise over the window the count covers (an hour of it at least). While
    /// the table is full, new statements arrive as fast as old ones are evicted: it is also how fast new room fills.
    per_day: Option<f64>,
    /// The entries evicted a day over the window the count covers, said beside the scans' rate where the two differ
    /// twofold. `None` where `per_day` is it.
    since_reset: Option<f64>,
}

impl Evictions {
    /// `since`: the scan the count is read against (when it was taken, the rounds since, the days between).
    fn of(base: &SnapshotBase, rounds: culprit_model::Counter, since: Option<EvictionWindow<'_>>) -> Evictions {
        let setting = culprit_model::catalog::Setting::unique_server(&base.fields().settings, "pg_stat_statements.max");
        let positive_limit = |value: &str| value.trim().parse::<i32>().ok().filter(|n| *n > 0).map(f64::from);
        let max = setting.and_then(|s| positive_limit(&s.value));
        let default = setting.and_then(|s| s.default_value.as_deref()).and_then(positive_limit);
        let raised_from = default.zip(max).filter(|(d, m)| d < m).map(|(d, _)| d);
        // From a full table, so 5% of the limit; without the limit only the floor of 10 a round is known.
        let per_round = raised_from.or(max).map_or(10.0, per_round_at);
        let entries = rounds.get() as f64 * per_round;
        // Evictions since its statistics were reset, as a rate over that same window: a burst long ago isn't today's.
        let all = base.fields().workload.as_ref().and_then(|w| w.rate_per_day(entries));
        // What Culprit's scans measured over a day or more of them, where they saw rounds: what goes on now.
        let scans = recent_rounds(since)
            .filter(|window| window.days >= SCANS_DAY)
            .map(|window| window.entries_per_day(per_round));
        let (per_day, since_reset) = match scans {
            Some(now) => (Some(now), all),
            None => (all, None),
        };
        Evictions { rounds, max, default, raised_from, per_round, entries, per_day, since_reset }
    }

    /// The rate over the window the count covers, said beside the scans' (`per_day`) where the two differ twofold
    /// ("about 2.9K a day since its statistics were reset").
    fn beside(&self) -> Option<f64> {
        match (self.per_day, self.since_reset) {
            (Some(now), Some(all)) if now >= all * 2.0 || now * 2.0 <= all => Some(all),
            _ => None,
        }
    }

    /// The room a raise of the limit added, at most: from its default to the limit now. None when it wasn't raised.
    fn raised_room(&self) -> f64 {
        self.raised_from.zip(self.max).map_or(0.0, |(d, m)| m - d)
    }

    /// How long a later scan must see no new round before the table counts as having room: a day, or, after the limit
    /// was raised by `room` entries, as long as that room takes to fill at the rate entries are evicted now.
    fn quiet_days(&self, room: f64) -> f64 {
        let fill = match self.per_day {
            _ if room <= 0.0 => 0.0,
            Some(per_day) if per_day > 0.0 => room / per_day,
            _ => 7.0,
        };
        fill.clamp(SCANS_DAY, 7.0)
    }
}

/// What counts as a day between scans, for an eviction count and for a quiet stretch (`PER_DAY_MIN_HOURS`).
const SCANS_DAY: f64 = PER_DAY_MIN_HOURS / 24.0;

/// The entries one round evicts from a full table of `limit`: the least-used 5%, at least 10.
fn per_round_at(limit: f64) -> f64 {
    (limit * 0.05).floor().max(10.0).min(limit)
}

/// How serious the evictions are: Medium where this database's statements fill the table (it holds more than a quarter
/// of the limit) and it loses a thousand entries a day or more, now (over Culprit's scans) or over the count's window
/// where the limit wasn't raised since.
fn evictions_severity(base: &SnapshotBase, evicted: &Evictions, since: Option<EvictionWindow<'_>>) -> Severity {
    let mine = base.fields().workload.as_ref().map(|w| w.query_count).filter(|n| *n > 0.0);
    let fills = mine.zip(evicted.max).is_some_and(|(n, limit)| n * 4.0 > limit);
    let losing = match recent_rounds(since) {
        Some(window) => window.entries_per_day(evicted.per_round) >= 1000.0,
        None => evicted.raised_from.is_none() && evicted.per_day.is_some_and(|d| d >= 1000.0),
    };
    if fills && losing { Severity::Medium } else { Severity::Low }
}

fn recent_rounds(since: Option<EvictionWindow<'_>>) -> Option<EvictionWindow<'_>> {
    since.filter(|window| window.rounds > 0)
}

/// The finding about pg_stat_statements' evictions.
fn statements_evicted_words<P, C, V, W>(
    server: &ServerInfo,
    profile: &Profile,
    workload: Option<&Workload<P, C, V, W>>,
    taken_at: &str,
    evicted: &Evictions,
    since: Option<EvictionWindow<'_>>,
) -> Words {
    let Evictions { rounds, max, default, raised_from, per_round, entries, per_day: entries_per_day, since_reset } =
        *evicted;
    let exact_rounds = rounds;
    let rounds = rounds.get() as f64;
    let over_scans = since_reset.is_some();
    let room = max.map_or(20_000.0, |m| (m * 2.0).max(20_000.0));
    let change =
        setting_change(server, "pg_stat_statements.max", &SettingValue::number(room.round_ties_even() as i64), profile);
    // An estimate at today's limit where it was never raised; a floor otherwise.
    let estimate = if max.is_some() && raised_from.is_none() { "yes" } else { "no" };
    let reset_on = workload.and_then(|w| w.window_start.as_deref()).map(|start| format::friendly_date(start, taken_at));
    let reset = if reset_on.is_some() { "dated" } else { "undated" };
    let reset_on = reset_on.unwrap_or_default();
    let mine = workload.map(|w| w.query_count).filter(|n| *n > 0.0);
    let others = mine.zip(max).filter(|(n, limit)| *n * 4.0 <= *limit).map(|(n, _)| n);
    let fills = mine.zip(max).is_some_and(|(n, limit)| n * 4.0 > limit);
    let max_said = max.map(|m| format::digits(format!("{m:.0}"))).unwrap_or_default();
    let per_day = workload.and_then(|w| w.per_day_measured(entries)).filter(|_| !over_scans);
    // The rounds since Culprit's scan: (rounds, entries, when), and the sentence that says them.
    let recent = recent_rounds(since).map(|window| {
        let EvictionWindow { from: taken_at, rounds, days } = window;
        let new = rounds as f64;
        let new_entries = new * per_round;
        let when = format::when_phrase(taken_at);
        let beside = evicted.beside();
        let said = t!(
            "check.config.statements_evicted.summary.recent",
            n = new,
            rounds = format::count(new),
            when = &when,
            estimate = estimate,
            entries = format::count(new_entries),
            rate = if days >= SCANS_DAY { "per_day" } else { "span" },
            per_day = format::count(new_entries / days),
            beside = if beside.is_some() { "yes" } else { "no" },
            since_reset = beside.map(format::count).unwrap_or_default(),
            span = span_words(days * 24.0)
        );
        (new, new_entries, said, when)
    });
    let whose = if others.is_some() { "yes" } else { "no" };
    let fix = match raised_from {
        Some(d) if recent.is_some() => {
            t!(
                "check.config.statements_evicted.fix.raised_growing",
                default = format::digits(format!("{d:.0}")),
                whose = whose
            )
        }
        Some(d) => {
            t!("check.config.statements_evicted.fix.raised", default = format::digits(format!("{d:.0}")), whose = whose)
        }
        None => t!("check.config.statements_evicted.fix.keep_more", whose = whose),
    };
    let title = match &recent {
        Some((new, new_entries, _, when)) => t!(
            "check.config.statements_evicted.title.since_scan",
            n = *new,
            rounds = format::count(*new),
            when = when,
            estimate = estimate,
            entries = format::count(*new_entries)
        ),
        None => t!(
            "check.config.statements_evicted.title",
            n = rounds,
            rounds = format::count(rounds),
            estimate = estimate,
            entries = format::count(entries)
        ),
    };
    let mut summary = vec![
        t!(
            "check.config.statements_evicted.summary.limit",
            limit = if max.is_some() { "known" } else { "unknown" },
            max = &max_said
        ),
        t!(
            "check.config.statements_evicted.summary.rounds",
            reset = reset,
            date = &reset_on,
            n = rounds,
            rounds = format::count(rounds),
            each = match (max, raised_from) {
                (Some(_), Some(_)) => "raised",
                (Some(_), None) => "limit",
                (None, _) => "floor",
            },
            per_round_now = max.map(|m| format::count(per_round_at(m))).unwrap_or_default(),
            per_round = format::count(per_round),
            per_round_default = raised_from.map(|d| format::count(per_round_at(d))).unwrap_or_default(),
            max = &max_said,
            default = raised_from.map(|d| format::digits(format!("{d:.0}"))).unwrap_or_default(),
            estimate = estimate,
            entries = format::count(entries),
            rated = if per_day.is_some() { "yes" } else { "no" },
            per_day = per_day.map(format::count).unwrap_or_default()
        ),
    ];
    if let Some((_, _, said, _)) = &recent {
        summary.push(said.clone());
    }
    summary.push(t!("check.config.statements_evicted.summary.incomplete"));
    match others {
        Some(n) => {
            summary.push(t!("check.config.statements_evicted.summary.other_databases", count = format::count(n)))
        }
        None if fills => summary.push(t!("check.config.statements_evicted.summary.distinct_statements")),
        None => {}
    }
    let mut words = setting_words(
        title,
        summary.join(" "),
        Fix {
            summary: [fix, change.how, t!("check.config.restart_needed")].join(" "),
            sql: change.sql.map(SuggestedSql::advice),
            cost: Some(t!(
                "check.config.statements_evicted.fix_cost",
                size = format::bytes(room * 512.0),
                room = format::digits(format!("{room:.0}"))
            )),
        },
    );
    words.metric_labels.push(t!("check.config.statements_evicted.metric.rounds"));
    if let Some((_, _, _, when)) = &recent {
        words.metric_labels.push(t!("check.config.statements_evicted.metric.rounds_since_scan", when = when));
    }
    words.metric_labels.push(if estimate == "yes" {
        t!("check.config.statements_evicted.metric.entries_estimate")
    } else {
        t!("check.config.statements_evicted.metric.entries_at_least")
    });
    let added = room - default.filter(|d| *d < room).or(max).unwrap_or(0.0);
    let quiet = evicted.quiet_days(added);
    let span = match quiet.ceil() {
        d if d <= 1.0 => "day",
        d if d >= 7.0 => "week",
        _ => "days",
    };
    let mut verify = vec![t!(
        "check.config.statements_evicted.verify.rescan",
        span = span,
        days = format::digits(format!("{:.0}", quiet.ceil())),
        rounds = format::digits(exact_rounds.to_string())
    )];
    match entries_per_day {
        _ if quiet <= SCANS_DAY => {}
        Some(a_day) => {
            verify.push(t!(
                "check.config.statements_evicted.verify.room_fills",
                added = format::count(added),
                per_day = format::count(a_day),
                measured = if over_scans { "scans" } else { "count" }
            ));
            if added / a_day > 7.0 {
                verify.push(t!("check.config.statements_evicted.verify.after_the_week"));
            }
        }
        None => verify.push(t!("check.config.statements_evicted.verify.rate_unknown")),
    }
    verify.push(t!("check.config.statements_evicted.verify.count_starts_over"));
    words.verify = vec![verify.join(" ")];
    let mut covers = vec![t!("check.config.statements_evicted.caveat.count_covers", reset = reset, date = &reset_on)];
    if default.is_none() {
        covers.push(t!("check.config.statements_evicted.caveat.raised_after"));
    }
    words.caveats.push(covers.join(" "));
    match (max, raised_from) {
        (Some(m), Some(_)) => words.caveats.push(t!(
            "check.config.statements_evicted.caveat.floor",
            per_round = format::count(per_round),
            max = format::digits(format!("{m:.0}")),
            per_round_now = format::count(per_round_at(m))
        )),
        (Some(_), None) if default.is_none() => {
            words.caveats.push(t!("check.config.statements_evicted.caveat.estimated"))
        }
        _ => {}
    }
    words
}

pub struct PostgresConfigCase<'s> {
    case: Case<'s>,
    profile: &'static Profile,
    workload: Option<&'s Workload>,
}

pub struct PostgresConfigDiagnosis(Contributed<Option<PostgresConfigurationAdvice>>);

impl PostgresConfigDiagnosis {
    pub fn bind(configuration: Contributed<Option<PostgresConfigurationAdvice>>) -> Self {
        Self(configuration)
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::Engines(crate::APPLICABLE_ENGINES),
    ..(*culprit_check_kit::settings::CONFIGURATION).clone()
});

impl Diagnosis for PostgresConfigDiagnosis {
    type Case<'s> = PostgresConfigCase<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let configuration = scan.contribution(&self.0)?.as_ref();
        let base = scan.base();
        let fields = base.fields();
        let profile = scan.engine().spec();
        let workload = fields.workload.as_ref();
        Ok(decide(base, configuration).into_iter().map(|case| evidence(case, profile, workload)).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(&case.case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(&case.case, wording.server(), case.profile, case.workload, wording.taken_at().as_str())
    }
}

culprit_check_kit::diagnose!(PostgresConfigDiagnosis);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_advice_uses_the_effective_trigger_and_breaks_size_ties_by_qualified_name() {
        use culprit_model::catalog::Setting;
        let setting = |name: &str, value: &str| Setting {
            name: name.into(),
            value: value.into(),
            default_value: None,
            scope: "server".into(),
        };
        let mut read = PostgresConfigurationAdvice {
            settings: vec![
                setting("autovacuum_vacuum_scale_factor", "0.2"),
                setting("autovacuum_vacuum_max_threshold", "1000"),
                setting("autovacuum", "on"),
            ],
            limitations: Vec::new(),
        };
        let tables = [("b", "orders"), ("a", "sales"), ("a", "orders")].map(|(schema, name)| {
            serde_json::from_value(serde_json::json!({
                "schema": schema, "name": name, "has_primary_key": true,
                "rows": 10_000_000.0, "updates": 200_000.0
            }))
            .unwrap()
        });
        let select =
            |read: &PostgresConfigurationAdvice| VacuumScaleAdvice::select(&tables, VacuumPolicy::new(&[], Some(read)));
        assert!(select(&read).is_none());
        read.settings[1].value = "900000".into();
        let advice = select(&read).unwrap();
        assert_eq!(advice.largest.table.qualified(), "a.orders");
        assert_eq!(advice.largest.trigger, 900_000.0);
        assert_eq!(advice.additional[0].qualified(), "a.sales");
        assert_eq!(advice.additional[1].qualified(), "b.orders");
        read.settings[2].value = "off".into();
        assert!(select(&read).is_none());
        read.settings.clear();
        assert!(select(&read).is_none());
    }

    #[test]
    fn bytes_parses_postgres_pretty_units() {
        assert_eq!(bytes("128MB"), Some(128.0 * 1024.0 * 1024.0));
        assert_eq!(bytes("8192kB"), Some(8192.0 * 1024.0));
        assert_eq!(bytes("4GB"), Some(4.0 * 1024.0 * 1024.0 * 1024.0));
        assert_eq!(bytes("64B"), Some(64.0));
        assert_eq!(bytes("16PB"), None);
    }

    #[test]
    fn per_round_respects_floor_and_limit() {
        assert_eq!(per_round_at(5_000.0), 250.0);
        assert_eq!(per_round_at(100.0), 10.0);
        assert_eq!(per_round_at(5.0), 5.0);
    }

    fn server_fields() -> culprit_model::SnapshotBaseFields {
        culprit_model::SnapshotBaseFields {
            id: "s1".into(),
            connection: "pg".into(),
            environment: culprit_model::Environment::Production,
            taken_at: culprit_model::UtcInstant::parse("2026-10-15T12:00:00Z").unwrap(),
            duration_ms: 10.0,
            server: ServerInfo {
                engine: crate::ID,
                product: "PostgreSQL".into(),
                version: "16.0".into(),
                edition: None,
                cloud: None,
                platform: None,
                database: "app".into(),
                database_size_bytes: None,
                started_at: None,
                read_only_session: true,
                capabilities: Vec::new(),
                missing: Vec::new(),
            },
            identity: None,
            runtime_populations: None,
            workload: Some(Workload {
                population: None,
                population_catalog: None,
                source: "pg_stat_statements".into(),
                kind: None,
                windowed: false,
                log: None,
                window_start: None,
                window_end: None,
                window_hours: Some(24.0),
                total_time_ms: 100_000.0,
                total_cpu_ms: None,
                recorded_totals: None,
                contributors: None,
                total_executions: 1_000.0,
                query_count: 1.0,
                queries: Vec::new(),
                timeline: None,
                untracked_time_ms: None,
                hourly_time_ms: None,
                min_logged_ms: None,
                history_inputs: Vec::new(),
                counter_set: None,
                eviction_rounds: None,
                source_label: None,
            }),
            query_families: Vec::new(),
            tables: vec![TableStat {
                schema: "public".into(),
                name: "events".into(),
                rows: None,
                total_bytes: Some(4.0 * 1024.0 * 1024.0 * 1024.0),
                data_bytes: Some(4.0 * 1024.0 * 1024.0 * 1024.0),
                index_bytes: None,
                has_primary_key: true,
                is_heap: None,
                seq_scans: None,
                seq_rows_read: None,
                index_scans: None,
                inserts: None,
                updates: None,
                deletes: None,
                dead_rows: None,
                modifications_since_analyze: None,
                last_vacuum: None,
                last_analyze: None,
                forwarded_records: None,
                xid_age: None,
                forwarded_fetches: None,
                storage: None,
                in_row_bytes: None,
                lob_bytes: None,
                overflow_bytes: None,
                partition_of: None,
                counters_since: None,
                counted_from: None,
                unfinished_index_operation: None,
                kind: None,
                definition: None,
            }],
            indexes: Vec::new(),
            columns: Vec::new(),
            foreign_keys: Vec::new(),
            missing_indexes: Vec::new(),
            statistics: Vec::new(),
            constraints: Vec::new(),
            histograms: None,
            settings: vec![culprit_model::catalog::Setting {
                name: "shared_buffers".into(),
                value: "128MB".into(),
                default_value: None,
                scope: "server".into(),
            }],
            waits: vec![
                culprit_model::waits::WaitStat {
                    mechanism: None,
                    category: Some(WaitClass::Lock),
                    wait_type: Some("relation".into()),
                    wait_ms: Some(90_000.0),
                    tasks: None,
                },
                culprit_model::waits::WaitStat {
                    mechanism: None,
                    category: None,
                    wait_type: Some("Other".into()),
                    wait_ms: Some(90_000.0),
                    tasks: None,
                },
            ],
            resources: Vec::new(),
            pressure: None,
            deadlocks: None,
            evictions_before: None,
            sizes_before: None,
            scan_request: None,
            notes: Vec::new(),
            sources: Vec::new(),
            closed: Vec::new(),
        }
    }

    #[test]
    fn wal_buffers_need_a_measured_rate_of_a_thousand_full_writes_an_hour() {
        use crate::fixtures::scripted::row;
        use crate::scan::pressure::{ScanPressure, push_wal_buffers_full_signal};

        let warns = |full, reset| {
            let mut fields = server_fields();
            let mut pressure = ScanPressure::default();
            let native = row(&[("wal_buffers_full", Some(full)), ("stats_reset", reset)]);
            push_wal_buffers_full_signal(&native, "2026-10-15T12:00:00Z", &mut pressure);
            fields.pressure = Some(pressure.base);
            let base = SnapshotBase::assemble(fields, culprit_model::Coverage::default()).unwrap();
            health(&base, None).iter().any(|case| matches!(case, Case::WalBuffers { .. }))
        };
        let two_hours = Some("2026-10-15T10:00:00Z");
        assert!(warns("2000", two_hours));
        assert!(!warns("1999", two_hours));
        assert!(!warns("2000", Some("2026-10-15T11:30:00Z")));
        assert!(!warns("2000", None));
    }

    #[test]
    fn shared_buffers_slow_io_counts_only_typed_io_waits() {
        let mut fields = server_fields();
        let base_non_io = SnapshotBase::assemble(fields.clone(), culprit_model::Coverage::default()).unwrap();
        let non_io_case = decide(&base_non_io, None)
            .into_iter()
            .find_map(|c| match c {
                Case::SharedBuffers { slow_io, .. } => Some(slow_io),
                _ => None,
            })
            .expect("shared_buffers case");
        assert!(!non_io_case);

        fields.waits.push(culprit_model::waits::WaitStat {
            mechanism: None,
            category: Some(WaitClass::Io),
            wait_type: Some("DataFileRead".into()),
            wait_ms: Some(70_000.0),
            tasks: None,
        });
        let base_io = SnapshotBase::assemble(fields, culprit_model::Coverage::default()).unwrap();
        let io_case = decide(&base_io, None)
            .into_iter()
            .find_map(|c| match c {
                Case::SharedBuffers { slow_io, .. } => Some(slow_io),
                _ => None,
            })
            .expect("shared_buffers case");
        assert!(io_case);
    }
}
