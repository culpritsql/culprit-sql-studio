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

/// Minimum observed period used for rates and growing-window comparisons.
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

fn parse_local_time(at: &str) -> Option<chrono::NaiveDateTime> {
    (at.len() <= 64).then(|| chrono::NaiveDateTime::parse_from_str(at, LOCAL_TIME_FORMAT).ok()).flatten()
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
    parse_utc_instant(value).map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}

/// True iff `value` is the single canonical microsecond UTC RFC 3339 instant
/// `YYYY-MM-DDTHH:MM:SS.ffffffZ`: always six fractional digits, uppercase `T` and `Z`,
/// and seconds `00` to `59`. Rejects omitted or differently sized fractions, leap second `:60`,
/// non-UTC offsets (`+02:00`, `-05:00`, `+00:00`, `-00:00`), missing offsets, lowercase `t`/`z`,
/// and space separators.
pub fn is_canonical_utc_instant(value: &str) -> bool {
    use chrono::Timelike as _;
    let bytes = value.as_bytes();
    if bytes.len() != 27 {
        return false;
    }
    let valid_syntax = bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && bytes[10] == b'T'
        && bytes[11..13].iter().all(u8::is_ascii_digit)
        && bytes[13] == b':'
        && bytes[14..16].iter().all(u8::is_ascii_digit)
        && bytes[16] == b':'
        && bytes[17..19].iter().all(u8::is_ascii_digit)
        && &bytes[17..19] != b"60"
        && bytes[19] == b'.'
        && bytes[20..26].iter().all(u8::is_ascii_digit)
        && bytes[26] == b'Z';
    valid_syntax && parse_utc_instant(value).is_ok_and(|dt| dt.nanosecond() < 1_000_000_000)
}

/// Local acquisition bounds qualify observation clocks, never native event times or an atomic source snapshot.
#[derive(Clone, Copy, Debug)]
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
}
