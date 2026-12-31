//! Source clocks, periods, and intrinsic evidence comparisons.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(not(culprit_browser_catalog))]
use crate::t;
pub use crate::wire_leaves::{Counter, Digest, UtcInstant, parse_utc_instant};
use crate::{
    MeasurementScope, Period, Result,
    identity::{DatabaseIdentity, NativeIdentity},
};

/// Under this much data a count isn't a rate at all: a threshold on a rate (runs a day, ms a day) needs at least an
/// hour of it, so minutes of counters can't pass for a busy day. Saying "a day" in a sentence needs
/// `workload::PER_DAY_MIN_HOURS`.
pub const RATE_MIN_HOURS: f64 = 1.0;

/// The kind of evidence that a workload records.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum WorkloadKind {
    /// Terminal statement events on the selected database and node.
    TerminalQueryLog,
    /// Runtime statistics by selected interval.
    #[serde(rename = "query-store")]
    IntervalHistory,
    /// Totals since each plan was cached.
    PlanCache,
    /// Statement totals since the statistics reset.
    StatementStats,
    /// Digest totals from a performance instrumentation schema.
    PerformanceSchema,
    /// The recorded slow runs from a server's log table.
    SlowLog,
    /// Statement events from an application's own log.
    QueryLog,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ComparisonReason {
    DifferentEngine,
    DifferentDatabase,
    DifferentEndpoint,
    UnknownIdentity,
    DifferentSource,
    DifferentScope,
    DifferentPeriod,
    Reset,
    InvalidTime,
}

#[cfg(not(culprit_browser_catalog))]
impl ComparisonReason {
    pub fn explanation(&self) -> String {
        match self {
            Self::DifferentEngine => t!("model.comparison.different_engine"),
            Self::DifferentDatabase => t!("model.comparison.different_database"),
            Self::DifferentEndpoint => t!("model.comparison.different_endpoint"),
            Self::UnknownIdentity => t!("model.comparison.unknown_identity"),
            Self::DifferentSource => t!("model.comparison.different_source"),
            Self::DifferentScope => t!("model.comparison.different_scope"),
            Self::DifferentPeriod => t!("model.comparison.different_period"),
            Self::Reset => t!("model.comparison.reset"),
            Self::InvalidTime => t!("model.comparison.invalid_time"),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "reason", rename_all = "kebab-case")]
pub enum Comparison {
    Compatible,
    Incompatible(ComparisonReason),
}

impl Comparison {
    pub fn allows_comparison(&self) -> bool {
        !matches!(self, Self::Incompatible(_))
    }
    pub fn reason(&self) -> Option<&ComparisonReason> {
        if let Self::Incompatible(reason) = self { Some(reason) } else { None }
    }

    /// Evidence that came with a scan can be shown if nobody knows whether it is about the same database, as long as
    /// the report says so: `Some(true)`. `None` refuses evidence that is known to be about another one.
    pub fn unknown_unless_refused(&self) -> Option<bool> {
        match self {
            Self::Compatible => Some(false),
            Self::Incompatible(ComparisonReason::UnknownIdentity) => Some(true),
            Self::Incompatible(_) => None,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "source", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum MeasurementSource {
    Workload(WorkloadKind),
    Named(String),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum MeasurementPeriod {
    Window { span: Option<Period>, hours: Option<f64>, requested_minutes: Option<u32> },
    Cumulative { observed_at: String, hours: Option<f64> },
    ObservedScans { span: Period },
    Sample { span: Period },
    Instant { at: String },
    Unknown,
}

impl MeasurementPeriod {
    pub fn hours(&self) -> Option<f64> {
        let hours = match self {
            Self::Window { span: Some(span), hours, .. } => {
                let actual = span.hours();
                if actual <= 0.0 || hours.is_some_and(|h| !h.is_finite() || ((h - actual) * 3600.0).abs() > 1.0) {
                    return None;
                }
                Some(actual)
            }
            Self::ObservedScans { span } | Self::Sample { span } => Some(span.hours()),
            Self::Window { hours, .. } | Self::Cumulative { hours, .. } => *hours,
            _ => None,
        };
        hours.filter(|h| h.is_finite() && *h > 0.0)
    }
    pub fn is_cumulative(&self) -> bool {
        matches!(self, Self::Cumulative { .. })
    }
    pub fn is_windowed(&self) -> bool {
        matches!(self, Self::Window { .. } | Self::ObservedScans { .. } | Self::Sample { .. })
    }
    pub fn observed_at(&self) -> Option<&str> {
        match self {
            Self::Cumulative { observed_at, .. } => Some(observed_at),
            Self::Window { span: Some(span), .. } | Self::ObservedScans { span } | Self::Sample { span } => {
                Some(&span.end)
            }
            Self::Instant { at } => Some(at),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ResetMarker {
    At(String),
    Generation(String),
    #[default]
    Unknown,
}

impl ResetMarker {
    pub fn at(&self) -> Option<&str> {
        if let Self::At(at) = self { Some(at) } else { None }
    }
}

/// The earliest start of counters, and what proves that none of them is older.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CountedFrom {
    pub at: crate::UtcInstant,
    pub proof: CounterStart,
}

impl CountedFrom {
    /// The hours until then.
    pub fn hours_until(&self, taken_at: &str) -> Option<f64> {
        let until = crate::UtcInstant::parse(taken_at).ok()?;
        let hours = (until.epoch_seconds() - self.at.epoch_seconds()) / 3_600.0;
        (hours >= 0.0).then_some(hours)
    }

    /// The start that all these counters have. `None` if they differ, or if nobody knows one of them.
    pub fn shared<'a>(mut starts: impl Iterator<Item = Option<&'a Self>>) -> Option<&'a Self> {
        let first = starts.next()??;
        starts.all(|start| start == Some(first)).then_some(first)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum CounterStart {
    /// The counters are gone when the server stops.
    ServerStart,
    /// Somebody set them all to zero then.
    StatisticsReset,
    /// The server's data was set up then. Counters that outlive a restart are never older than that.
    ServerSetUp,
}

pub fn valid_reset(reset: &crate::ResetMarker) -> bool {
    match reset {
        crate::ResetMarker::Unknown => true,
        crate::ResetMarker::At(at) => parse_utc_instant(at).is_ok(),
        crate::ResetMarker::Generation(id) => crate::ids::valid_evidence_key(id),
    }
}

pub fn valid_local_time(at: &str) -> bool {
    parse_local_time(at).is_some()
}

/// Canonical spelling of an offset-free native clock. This does not assign a time zone.
pub fn canonical_local_time(at: &str) -> Option<String> {
    parse_local_time(at).map(|time| time.format(LOCAL_TIME_FORMAT).to_string())
}

const LOCAL_TIME_FORMAT: &str = "%Y-%m-%dT%H:%M:%S%.f";

/// A clock an engine sent without an offset. It has its own type, so it can't pass for a UTC moment.
pub fn parse_local_time(at: &str) -> Option<chrono::NaiveDateTime> {
    if !crate::wire_leaves::fits_an_instant(at) {
        return None;
    }
    chrono::NaiveDateTime::parse_from_str(at, LOCAL_TIME_FORMAT).ok().filter(within_a_minute)
}

/// Second 60 is refused here for the same reason as in a UTC moment.
fn within_a_minute(time: &impl chrono::Timelike) -> bool {
    time.nanosecond() < 1_000_000_000
}

/// A clock from a log or a database's own text. Only one that names its offset is a moment, so each reader has to say
/// what it does with the other kind.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Clock {
    Utc(DateTime<Utc>),
    Local(chrono::NaiveDateTime),
}

impl Clock {
    /// The clock's own reading as if its zone were UTC. Fit for a difference between two clocks of one source, or for
    /// a limit that days decide. It is never when something happened.
    pub fn read_as_utc(self) -> DateTime<Utc> {
        match self {
            Self::Utc(time) => time,
            Self::Local(time) => time.and_utc(),
        }
    }
}

/// Seconds since 1970, with the fraction.
pub fn seconds(at: DateTime<Utc>) -> f64 {
    at.timestamp() as f64 + f64::from(at.timestamp_subsec_nanos()) / 1_000_000_000.0
}

/// Read a date and a time with a `T` or a space between them, and an offset after them if there is one: `Z`, `UTC`,
/// `+02`, `+0200` or `+02:00`, with or without a space before it.
pub fn parse_clock(text: &str) -> Option<Clock> {
    if !crate::wire_leaves::fits_an_instant(text) {
        return None;
    }
    let (date, time) = text.split_at_checked("YYYY-MM-DD".len())?;
    let iso = format!("{date}T{}", time.strip_prefix([' ', 'T'])?);
    if let Some(utc) = ["UTC", "Z"].into_iter().find_map(|zone| iso.strip_suffix(zone)) {
        return parse_local_time(utc.trim_end()).map(|time| Clock::Utc(time.and_utc()));
    }
    let offset = DateTime::parse_from_str(&iso, "%Y-%m-%dT%H:%M:%S%.f%#z").ok().filter(within_a_minute);
    offset.map(|time| Clock::Utc(time.to_utc())).or_else(|| parse_local_time(&iso).map(Clock::Local))
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct MeasurementContext {
    pub database: DatabaseIdentity,
    pub source: MeasurementSource,
    /// The source-native execution population. It is independent of endpoints and display role names.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub population: Option<NativeIdentity>,
    pub scope: MeasurementScope,
    pub period: MeasurementPeriod,
    pub reset: ResetMarker,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CounterTransition {
    Continued,
    Reset,
    Unmarked,
    Incompatible(ComparisonReason),
}

impl MeasurementContext {
    pub fn series_comparison(&self, other: &Self) -> Comparison {
        use ComparisonReason::*;
        let identity = self.database.comparison(&other.database);
        if !identity.allows_comparison() {
            return identity;
        }
        if self.source != other.source {
            return Comparison::Incompatible(DifferentSource);
        }
        if self.population.as_ref().is_some_and(|population| !population.is_valid())
            || other.population.as_ref().is_some_and(|population| !population.is_valid())
            || self.population != other.population
        {
            return Comparison::Incompatible(DifferentScope);
        }
        if self.scope != other.scope || self.scope == MeasurementScope::Unknown {
            return Comparison::Incompatible(DifferentScope);
        }
        identity
    }

    /// A counter reset is an engine fact, never inferred merely because a number shrank.
    pub fn counter_transition(&self, later: &Self) -> CounterTransition {
        if let Comparison::Incompatible(reason) = self.series_comparison(later) {
            return CounterTransition::Incompatible(reason);
        }
        if !self.period.is_cumulative() || !later.period.is_cumulative() {
            return CounterTransition::Incompatible(ComparisonReason::DifferentPeriod);
        }
        let times = self
            .period
            .observed_at()
            .and_then(|at| parse_utc_instant(at).ok())
            .zip(later.period.observed_at().and_then(|at| parse_utc_instant(at).ok()));
        let Some((before, after)) = times.filter(|(a, b)| b > a) else {
            return CounterTransition::Incompatible(ComparisonReason::InvalidTime);
        };
        for (reset, observed) in [(&self.reset, before), (&later.reset, after)] {
            if let ResetMarker::At(value) = reset
                && parse_utc_instant(value).ok().is_none_or(|reset| reset > observed)
            {
                return CounterTransition::Incompatible(ComparisonReason::InvalidTime);
            }
        }
        match (&self.reset, &later.reset) {
            (ResetMarker::At(a), ResetMarker::At(b)) => {
                let Some((a, b)) = parse_utc_instant(a).ok().zip(parse_utc_instant(b).ok()) else {
                    return CounterTransition::Incompatible(ComparisonReason::InvalidTime);
                };
                if a > before || b > after {
                    return CounterTransition::Incompatible(ComparisonReason::InvalidTime);
                }
                if (b - a).abs() <= chrono::TimeDelta::seconds(1) {
                    CounterTransition::Continued
                } else if b > before {
                    CounterTransition::Reset
                } else {
                    CounterTransition::Incompatible(ComparisonReason::InvalidTime)
                }
            }
            (_, ResetMarker::At(b)) => match parse_utc_instant(b).ok() {
                Some(b) if b > before && b <= after => CounterTransition::Reset,
                Some(b) if b <= after => CounterTransition::Unmarked,
                _ => CounterTransition::Incompatible(ComparisonReason::InvalidTime),
            },
            (ResetMarker::Generation(a), ResetMarker::Generation(b)) => {
                if a == b {
                    CounterTransition::Continued
                } else {
                    CounterTransition::Reset
                }
            }
            _ => CounterTransition::Unmarked,
        }
    }

    /// Findings from different selected windows cannot verify each other's absence.
    pub fn report_comparison(&self, other: &Self) -> Comparison {
        let series = self.series_comparison(other);
        if !series.allows_comparison() {
            return series;
        }
        let same_period = match (&self.period, &other.period) {
            (MeasurementPeriod::Cumulative { .. }, MeasurementPeriod::Cumulative { .. }) => {
                match self.counter_transition(other) {
                    CounterTransition::Reset => return Comparison::Incompatible(ComparisonReason::Reset),
                    CounterTransition::Incompatible(reason) => return Comparison::Incompatible(reason),
                    _ => true,
                }
            }
            (
                MeasurementPeriod::Window { requested_minutes: a, .. },
                MeasurementPeriod::Window { requested_minutes: b, .. },
            ) => {
                a == b
                    && self.period.hours().zip(other.period.hours()).is_some_and(|(before, after)| {
                        // The source may include whole boundary intervals. Two reads of the same selected
                        // window naturally differ by seconds or an interval boundary (up to an hour) as that
                        // window rolls. When the database or source is younger than the requested window
                        // (for example, 1 day old yesterday and 2 days old today, or capped at 2 days of
                        // retention under a 7-day request), the window grows or rolls across hour boundaries
                        // without losing earlier history; only a shrinking partial window cannot verify
                        // disappearance.
                        let complete = a.is_some_and(|minutes| {
                            let requested = f64::from(minutes) / 60.0;
                            before + 1.0 >= requested * 0.9 && after + 1.0 >= requested * 0.9
                        });
                        let growing = before >= RATE_MIN_HOURS && after + 1.0 >= before && after >= before * 0.8;
                        complete || growing || ((before - after) * 3600.0).abs() <= 1.0
                    })
            }
            _ => false,
        };
        if same_period { series } else { Comparison::Incompatible(ComparisonReason::DifferentPeriod) }
    }
}

pub fn canonical_time(value: &str) -> Result<String> {
    UtcInstant::parse(value).map(|time| time.canonical())
}

/// Whether `value` is exactly how PostgreSQL's reads write a moment: UTC as `YYYY-MM-DDTHH:MM:SS.ffffffZ`, always
/// with six digits. A session's generation and the plan redactor need that one spelling, not only the moment.
pub fn is_canonical_utc_instant(value: &str) -> bool {
    parse_utc_instant(value).is_ok_and(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true) == value)
}

/// Local acquisition bounds qualify observation clocks, never native event times or an atomic source snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservationBounds {
    from: DateTime<Utc>,
    until: DateTime<Utc>,
}

impl ObservationBounds {
    pub fn new(from: &str, until: &str) -> Option<Self> {
        let from = parse_utc_instant(from).ok()?;
        let until = parse_utc_instant(until).ok()?;
        (from <= until).then_some(Self { from, until })
    }

    pub fn start(&self) -> DateTime<Utc> {
        self.from
    }

    pub fn end(&self) -> DateTime<Utc> {
        self.until
    }

    pub fn contains(&self, instant: &str) -> bool {
        parse_utc_instant(instant).is_ok_and(|instant| self.from <= instant && instant <= self.until)
    }

    pub fn has_positive_duration(&self) -> bool {
        self.from < self.until
    }

    /// Compare the already validated interval without rounding native instants to a floating-point epoch.
    pub fn duration_at_most(&self, maximum: std::time::Duration) -> bool {
        self.duration().is_some_and(|elapsed| elapsed <= maximum)
    }

    pub fn duration(&self) -> Option<std::time::Duration> {
        self.until.signed_duration_since(self.from).to_std().ok()
    }
}

/// UTC bounds during which an observation was read.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ObservationWindow {
    pub observed_from: UtcInstant,
    pub observed_until: UtcInstant,
}

impl ObservationWindow {
    /// Compare instants at native precision. The winning observations keep their original wire spelling.
    pub fn covering<'a>(instants: impl IntoIterator<Item = &'a UtcInstant>) -> Option<Self> {
        let mut clocks = instants.into_iter().map(|at| (at.datetime(), at));
        let first = clocks.next()?;
        let (mut earliest, mut latest) = (first, first);
        for at in clocks {
            if at.0 < earliest.0 {
                earliest = at;
            }
            if at.0 > latest.0 {
                latest = at;
            }
        }
        Some(Self { observed_from: earliest.1.clone(), observed_until: latest.1.clone() })
    }

    pub fn bounds(&self) -> Option<ObservationBounds> {
        let from = self.observed_from.datetime();
        let until = self.observed_until.datetime();
        (from <= until).then_some(ObservationBounds { from, until })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct TelemetryInterval {
    pub native_id: String,
    pub from: String,
    pub until: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum SourceContinuity {
    Unverified,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineId;

    #[test]
    fn a_clock_without_an_offset_and_a_utc_moment_are_never_read_as_each_other() {
        let clock = "2026-01-02T03:04:05.25";
        assert_eq!(canonical_local_time(clock).as_deref(), Some("2026-01-02T03:04:05.250"));
        assert!(parse_utc_instant(clock).is_err());
        let long = format!("2026-01-02T03:04:05.{}", "0".repeat(50));
        for other in ["2026-01-02T03:04:05Z", "2026-01-02T03:04:05+02:00", "2026-01-02T03:04:60", &long] {
            assert!(!valid_local_time(other), "{other}");
        }
    }

    #[test]
    fn a_clock_is_a_moment_only_when_it_names_its_offset() {
        let moment = parse_utc_instant("2026-10-15T12:00:01.5Z").unwrap();
        for utc in [
            "2026-10-15T12:00:01.5Z",
            "2026-10-15 12:00:01.5 UTC",
            "2026-10-15 12:00:01.500000+00",
            "2026-10-15 14:00:01.5 +0200",
            "2026-10-15T07:30:01.500-04:30",
        ] {
            assert_eq!(parse_clock(utc), Some(Clock::Utc(moment)), "{utc}");
        }
        for local in ["2026-10-15 12:00:01.5", "2026-10-15T12:00:01.500"] {
            assert_eq!(parse_clock(local), Some(Clock::Local(moment.naive_utc())), "{local}");
        }
        for neither in [
            "2026-10-15",
            "2026-02-30 12:00:01",
            "2026-10-15 12:00:60 UTC",
            "2026-10-15 12:00:01 CET",
            "2026-10-15 12:00:01.1234567891",
        ] {
            assert_eq!(parse_clock(neither), None, "{neither}");
        }
    }

    #[test]
    fn observation_bounds_compare_instants_and_keep_the_original_wire_spelling() {
        let window = ObservationWindow {
            observed_from: UtcInstant::parse("2026-01-02T03:04:05.000000001+02:00").unwrap(),
            observed_until: UtcInstant::parse("2026-01-02T01:04:05.000000002Z").unwrap(),
        };
        let bounds = window.bounds().unwrap();
        assert_eq!(bounds.duration(), Some(std::time::Duration::from_nanos(1)));
        assert!(bounds.contains("2026-01-02T01:04:05.000000001Z"));
        assert!(!bounds.contains("2026-01-02T01:04:05Z"));
        assert!(UtcInstant::parse("2026-01-02T01:04:05.0000000001Z").is_err());
        let json = serde_json::to_string(&window).unwrap();
        assert_eq!(
            json,
            r#"{"observed_from":"2026-01-02T03:04:05.000000001+02:00","observed_until":"2026-01-02T01:04:05.000000002Z"}"#
        );
        assert_eq!(serde_json::from_str::<ObservationWindow>(&json).unwrap(), window);
    }

    #[test]
    fn cumulative_clock_comparison_distinguishes_consecutive_nanoseconds() {
        let measurement = |observed_at: &str| MeasurementContext {
            database: DatabaseIdentity::server(EngineId::from_static("fixture"), "sample", "db.example", 1234, None),
            source: MeasurementSource::Named("custom stats".into()),
            population: None,
            scope: MeasurementScope::Database,
            period: MeasurementPeriod::Cumulative { observed_at: observed_at.into(), hours: None },
            reset: ResetMarker::Unknown,
        };
        let before = measurement("2026-01-02T01:04:05.000000001Z");
        let after = measurement("2026-01-02T01:04:05.000000002Z");
        assert_eq!(before.counter_transition(&after), CounterTransition::Unmarked);
        let same = measurement("2026-01-02T03:04:05.000000001+02:00");
        assert_eq!(before.counter_transition(&same), CounterTransition::Incompatible(ComparisonReason::InvalidTime));
    }

    fn database(host: &str) -> DatabaseIdentity {
        DatabaseIdentity::server(EngineId::from_static("primary"), "shop", host, 5432, None)
    }

    fn context(at: &str, reset: ResetMarker) -> MeasurementContext {
        MeasurementContext {
            database: database("db.example"),
            source: MeasurementSource::Workload(crate::WorkloadKind::StatementStats),
            population: None,
            scope: MeasurementScope::Database,
            period: MeasurementPeriod::Cumulative { observed_at: at.into(), hours: Some(24.0) },
            reset,
        }
    }

    #[test]
    fn execution_populations_cannot_verify_or_subtract_each_other() {
        let mut first = context("2026-11-01T12:00:00Z", ResetMarker::At("2026-10-30T00:00:00Z".into()));
        first.population = Some(crate::identity::NativeIdentity::new("17"));
        let mut later = first.clone();
        later.period = MeasurementPeriod::Cumulative { observed_at: "2026-11-01T13:00:00Z".into(), hours: Some(25.0) };
        assert_eq!(first.counter_transition(&later), CounterTransition::Continued);
        assert!(first.report_comparison(&later).allows_comparison());
        for population in
            [None, Some(crate::identity::NativeIdentity::new("18")), Some(crate::identity::NativeIdentity::new(""))]
        {
            later.population = population;
            assert_eq!(first.series_comparison(&later), Comparison::Incompatible(ComparisonReason::DifferentScope));
            assert!(!first.report_comparison(&later).allows_comparison());
            assert_eq!(
                first.counter_transition(&later),
                CounterTransition::Incompatible(ComparisonReason::DifferentScope)
            );
        }
    }

    #[test]
    fn identity_includes_endpoint_port_file_and_incarnation() {
        use crate::identity::DatabaseLocation;
        let a = database("DB.EXAMPLE.");
        assert_eq!(a.comparison(&database("db.example")), Comparison::Compatible);
        assert_eq!(
            a.comparison(&database("other.example")),
            Comparison::Incompatible(ComparisonReason::DifferentEndpoint)
        );
        let mut b = database("db.example");
        if let DatabaseLocation::Server { port, .. } = &mut b.location {
            *port = 55432;
        }
        assert!(!a.comparison(&b).allows_comparison());
        let mut b = a.clone();
        b.database = "Shop".into();
        assert!(!a.comparison(&b).allows_comparison(), "observed database identifiers retain their case");
        let mut a = a;
        a.incarnation = Some("first".into());
        let mut b = a.clone();
        b.incarnation = Some("replacement".into());
        assert!(!a.comparison(&b).allows_comparison());
        let file_engine = EngineId::from_static("embedded");
        let a = DatabaseIdentity::file(file_engine.clone(), "shop", "/apps/one/shop.db".into());
        let b = DatabaseIdentity::file(file_engine, "shop", "/apps/two/shop.db".into());
        assert!(!a.comparison(&b).allows_comparison());
    }

    #[test]
    fn socket_paths_are_not_normalized_as_dns_names() {
        let engine = EngineId::from_static("primary");
        let a = DatabaseIdentity::server(engine.clone(), "shop", "/tmp/Socket", 5432, None);
        let b = DatabaseIdentity::server(engine, "shop", "/tmp/socket", 5432, None);
        assert!(!a.comparison(&b).allows_comparison());
    }

    #[test]
    fn an_unknown_location_compares_with_nothing_whatever_the_names() {
        use crate::identity::DatabaseLocation;
        let mut a = database("db.example");
        a.location = DatabaseLocation::Unknown;
        assert_eq!(a.comparison(&a.clone()), Comparison::Incompatible(ComparisonReason::UnknownIdentity));
        assert_eq!(a.comparison(&database("db.example")), Comparison::Incompatible(ComparisonReason::UnknownIdentity));
        let mut invalid = database("");
        invalid.database.clear();
        assert!(!invalid.comparison(&invalid).allows_comparison());
    }

    #[test]
    fn counter_comparison_requires_matching_source_scope_and_clock_order() {
        let a = context("2026-10-10T00:00:00Z", ResetMarker::Unknown);
        let b = context("2026-10-11T00:00:00Z", ResetMarker::Unknown);
        assert_eq!(a.counter_transition(&b), CounterTransition::Unmarked);
        assert!(matches!(b.counter_transition(&a), CounterTransition::Incompatible(ComparisonReason::InvalidTime)));
        let mut wrong = b.clone();
        wrong.scope = MeasurementScope::Server;
        assert!(matches!(
            a.counter_transition(&wrong),
            CounterTransition::Incompatible(ComparisonReason::DifferentScope)
        ));
        wrong = b.clone();
        wrong.source = MeasurementSource::Workload(crate::WorkloadKind::PlanCache);
        assert!(matches!(
            a.counter_transition(&wrong),
            CounterTransition::Incompatible(ComparisonReason::DifferentSource)
        ));
        wrong = b.clone();
        wrong.database = database("elsewhere.example");
        assert!(matches!(
            a.counter_transition(&wrong),
            CounterTransition::Incompatible(ComparisonReason::DifferentEndpoint)
        ));
    }

    #[test]
    fn reset_marker_equivalent_timezones_and_confirmed_resets_have_distinct_results() {
        let a = context("2026-10-10T00:00:00Z", ResetMarker::At("2026-10-01T00:00:00Z".into()));
        let mut b = context("2026-10-11T00:00:00Z", ResetMarker::At("2026-10-01T03:00:00+03:00".into()));
        assert_eq!(a.counter_transition(&b), CounterTransition::Continued);
        b.reset = ResetMarker::At("2026-10-10T12:00:00Z".into());
        assert_eq!(a.counter_transition(&b), CounterTransition::Reset);
        assert_eq!(a.report_comparison(&b), Comparison::Incompatible(ComparisonReason::Reset));
        b.reset = ResetMarker::At("2026-10-09T12:00:00Z".into());
        assert!(matches!(a.counter_transition(&b), CounterTransition::Incompatible(ComparisonReason::InvalidTime)));
        b.reset = ResetMarker::At("bad timestamp".into());
        assert!(matches!(a.counter_transition(&b), CounterTransition::Incompatible(ComparisonReason::InvalidTime)));
    }

    #[test]
    #[cfg(not(culprit_browser_catalog))]
    fn interval_measurements_are_never_subtracted_as_running_totals() {
        use crate::changes::Period;
        let a = context("2026-10-10T00:00:00Z", ResetMarker::Unknown);
        let mut b = context("2026-10-11T00:00:00Z", ResetMarker::Unknown);
        b.period = MeasurementPeriod::ObservedScans {
            span: Period { start: "2026-10-10T00:00:00Z".into(), end: "2026-10-11T00:00:00Z".into() },
        };
        assert_eq!(b.period.hours(), Some(24.0));
        assert!(matches!(a.counter_transition(&b), CounterTransition::Incompatible(ComparisonReason::DifferentPeriod)));
    }

    #[test]
    #[cfg(not(culprit_browser_catalog))]
    fn selected_window_mismatches_cannot_verify_a_fix() {
        use crate::changes::Period;
        let mut a = context("2026-10-10T00:00:00Z", ResetMarker::Unknown);
        a.period = MeasurementPeriod::Window {
            span: Some(Period { start: "2026-10-09T00:00:00Z".into(), end: "2026-10-10T00:00:00Z".into() }),
            hours: Some(24.0),
            requested_minutes: Some(1440),
        };
        let mut b = a.clone();
        assert_eq!(a.report_comparison(&b), Comparison::Compatible);
        if let MeasurementPeriod::Window { requested_minutes, .. } = &mut b.period {
            *requested_minutes = Some(60);
        }
        assert_eq!(a.report_comparison(&b), Comparison::Incompatible(ComparisonReason::DifferentPeriod));
        b = a.clone();
        if let MeasurementPeriod::Window { hours, .. } = &mut b.period {
            *hours = Some(1.0);
        }
        assert!(b.period.hours().is_none(), "contradictory clocks are not silently reconciled");
    }

    #[test]
    fn rolling_selected_windows_compare_when_both_cover_the_request() {
        let mut a = context("2026-10-10T00:00:00Z", ResetMarker::Unknown);
        a.period = MeasurementPeriod::Window { span: None, hours: Some(24.2), requested_minutes: Some(1440) };
        let mut b = a.clone();
        b.period = MeasurementPeriod::Window { span: None, hours: Some(24.8), requested_minutes: Some(1440) };
        assert!(a.report_comparison(&b).allows_comparison());
        b.period = MeasurementPeriod::Window { span: None, hours: Some(23.8), requested_minutes: Some(1440) };
        assert!(a.report_comparison(&b).allows_comparison(), "interval boundary jitter compares");
        a.period = MeasurementPeriod::Window { span: None, hours: Some(48.08), requested_minutes: Some(7 * 1440) };
        b.period = MeasurementPeriod::Window { span: None, hours: Some(48.01), requested_minutes: Some(7 * 1440) };
        assert!(
            a.report_comparison(&b).allows_comparison(),
            "2-day retention under 7d request with cron jitter compares"
        );
        b.period = MeasurementPeriod::Window { span: None, hours: Some(2.0), requested_minutes: Some(1440) };
        a.period = MeasurementPeriod::Window { span: None, hours: Some(24.2), requested_minutes: Some(1440) };
        assert!(!a.report_comparison(&b).allows_comparison(), "partial coverage cannot verify disappearance");
        b.period = MeasurementPeriod::Window { span: None, hours: Some(24.8), requested_minutes: Some(60) };
        assert!(!a.report_comparison(&b).allows_comparison(), "different requests still do not compare");
    }

    #[test]
    fn positive_duration_uses_strict_instants_without_rejecting_point_observations() {
        let point = ObservationBounds::new("2026-11-17T08:00:00+02:00", "2026-11-17T06:00:00Z").unwrap();
        assert!(!point.has_positive_duration());
        assert!(point.contains("2026-11-17T06:00:00Z"));
        let span = ObservationBounds::new("2026-11-17T06:00:00.000000001Z", "2026-11-17T06:00:00.000000002Z").unwrap();
        assert!(span.has_positive_duration());
        assert!(ObservationBounds::new("2026-11-17T06:00:00.0000000001Z", "2026-11-17T06:00:01Z").is_none());
    }

    #[test]
    fn a_time_belongs_to_a_read_from_its_start_to_its_end() {
        let at = |second: u8| format!("2026-11-17T06:00:0{second}Z");
        let read = ObservationBounds::new(&at(1), &at(3)).unwrap();
        assert!(read.contains(&at(1)) && read.contains(&at(3)));
        assert!(!read.contains(&at(0)) && !read.contains(&at(4)));
        assert!(ObservationBounds::new(&at(3), &at(1)).is_none(), "a read that ends before it starts");
    }

    #[test]
    fn interval_duration_preserves_exact_limits_offsets_and_point_observations() {
        let point = ObservationBounds::new("2026-11-17T08:00:00+02:00", "2026-11-17T06:00:00Z").unwrap();
        assert!(point.duration_at_most(std::time::Duration::ZERO));
        let exact =
            ObservationBounds::new("2026-11-17T08:00:00.000000001+02:00", "2026-11-17T06:00:01.000000001Z").unwrap();
        assert!(exact.duration_at_most(std::time::Duration::from_secs(1)));
        assert!(!exact.duration_at_most(std::time::Duration::from_nanos(999_999_999)));
        let over = ObservationBounds::new("2026-11-17T06:00:00Z", "2026-11-17T06:00:01.000000001Z").unwrap();
        assert!(!over.duration_at_most(std::time::Duration::from_secs(1)));
        assert!(ObservationBounds::new("2026-11-17T06:00:01.000000001Z", "2026-11-17T06:00:01Z").is_none());
    }
}
