//! What a read of connection counters shows, and what it says it couldn't establish.
use super::*;
use culprit_check_kit::test_support::profile;
use culprit_model::{
    DatabaseIdentity, ErrorCode,
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    resources::{ConnectionOutcomeMetricSpec, ConnectionOutcomeProperties},
};
use culprit_protocol::{CollectionTarget, NativeReadContext, ObservationReadContext, SourcePartition};

const SOURCE: &str = "fixture-connections";
const FROM: &str = "2026-10-11T12:00:00Z";
const UNTIL: &str = "2026-10-11T12:00:01Z";
const ATTEMPTS: ConnectionOutcomeMetricKind = ConnectionOutcomeMetricKind::ConnectionAttempts;
const RUNNING: ConnectionOutcomeMetricKind = ConnectionOutcomeMetricKind::ThreadsRunning;

fn native(id: &str) -> NativeIdentity {
    NativeIdentity { id: id.into(), qualifiers: Default::default() }
}

fn counter(kind: ConnectionOutcomeMetricKind, key: &str, reset: ResetMarker) -> NativeCounterSample {
    let scope = MeasurementScope::Database;
    let mut sample = NativeCounterSample::gauge(key, 7, kind.unit(), scope, "fixture_connections", key);
    (sample.nature, sample.reset) = (kind.nature(), reset);
    sample
}

fn row(id: &str, counters: Vec<NativeCounterSample>, clock: bool) -> ConnectionOutcomeObservation {
    let read_at = clock.then(|| ("read_at".to_owned(), FROM.to_owned()));
    ConnectionOutcomeObservation {
        source: SOURCE.into(),
        counters: NativeCounterSet {
            identity: native(id),
            scope: MeasurementScope::Database,
            counters,
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            properties: read_at.into_iter().chain([("role".to_owned(), "client".to_owned())]).collect(),
        },
    }
}

/// One read of a database's connection counters.
struct Case {
    rows: Vec<ConnectionOutcomeObservation>,
    sources: Vec<StateSourceCoverage>,
    metrics: Vec<ConnectionOutcomeMetricSpec>,
    /// Whether the read knew which server process it came from.
    owned: bool,
    collector_clock: bool,
    complete: bool,
}

fn case(rows: Vec<ConnectionOutcomeObservation>) -> Case {
    let spec = |kind, native_key| ConnectionOutcomeMetricSpec {
        kind,
        native_key,
        availability: ConnectionOutcomeAvailability::Supported,
    };
    Case {
        sources: vec![StateSourceCoverage::collected(SOURCE.into(), rows.len() as u32)],
        rows,
        metrics: vec![spec(ATTEMPTS, "attempts"), spec(RUNNING, "running")],
        owned: true,
        collector_clock: false,
        complete: true,
    }
}

fn reset() -> ResetMarker {
    ResetMarker::At("2026-10-01T00:00:00Z".into())
}

fn measured() -> Vec<ConnectionOutcomeObservation> {
    vec![row("one", vec![counter(ATTEMPTS, "attempts", reset()), counter(RUNNING, "running", reset())], true)]
}

impl Case {
    fn explain(&self) -> ConnectionOutcomeReport {
        let target: CollectionTarget = DatabaseIdentity::server(profile::ID, "orders", "db.invalid", 1000, None).into();
        let member = SharedResourceIdentity {
            engine: profile::ID,
            kind: SharedResourceKind::Instance,
            namespace: native("host"),
            native: native("node"),
        };
        let context = if self.collector_clock {
            ObservationReadContext::Collector { observed_from: FROM.into(), observed_until: UNTIL.into() }
        } else {
            let partition = if self.owned {
                SourcePartition::InstanceLocal { member: Some(member), epoch: Some("started".into()) }
            } else {
                SourcePartition::Target
            };
            let context = NativeReadContext {
                target: target.clone(),
                partition,
                observed_from: FROM.into(),
                observed_until: UNTIL.into(),
                database_writable: None,
            };
            ObservationReadContext::Native { context: Box::new(context) }
        };
        let read = ConnectionOutcomeRead {
            target: &target,
            context: &context,
            sources: &self.sources,
            observations: &self.rows,
        };
        explain(read, self.complete, |_| {
            Some(ConnectionOutcomeProfile {
                scope: MeasurementScope::Database,
                metrics: self.metrics.clone(),
                properties: ConnectionOutcomeProperties { observed_at: Some("read_at"), ..Default::default() },
            })
        })
        .unwrap()
    }

    fn says(&self, limit: &str) -> bool {
        self.explain().limitations.iter().any(|said| said.contains(limit))
    }
}

const LIFETIME: &str = "A rate needs the counter";
const UNSUPPORTED: &str = "did not expose one or more";
const NOTHING: &str = "No recognized connection";
const UNREAD: &str = "unavailable in this read";
const PARTIAL: &str = "incomplete or unavailable coverage";
const CLOCK: &str = "completed client read";
const ORIGIN: &str = "physical member continuity";
const SHORTENED: &str = "Only a bounded set";

#[test]
fn a_full_read_leaves_nothing_unsaid() {
    let full = case(measured());
    for limit in [LIFETIME, UNSUPPORTED, NOTHING, UNREAD, PARTIAL, CLOCK, ORIGIN, SHORTENED] {
        assert!(!full.says(limit), "{limit}");
    }
    let report = full.explain();
    assert_eq!((report.native_rows, report.observed_rows, report.mapped_rows), (1, 1, 1));
    assert_eq!(report.entries[0].title, "Database session outcomes");
    let metrics = &report.entries[0].metrics;
    assert_eq!(metrics[0].display_value.as_deref(), Some("7"));
    assert!(metrics[0].rate.is_some() && metrics[1].rate.is_none(), "how many run now has no rate");
}

/// A total becomes a rate only with its own reset and a clock from the same read.
#[test]
fn a_total_without_its_lifetime_has_no_rate() {
    let with = |kind, key, reset, clock| case(vec![row("one", vec![counter(kind, key, reset)], clock)]);
    assert!(!with(ATTEMPTS, "attempts", reset(), true).says(LIFETIME));
    assert!(with(ATTEMPTS, "attempts", ResetMarker::Unknown, true).says(LIFETIME));
    assert!(with(ATTEMPTS, "attempts", reset(), false).says(LIFETIME));
    assert!(!with(RUNNING, "running", ResetMarker::Unknown, false).says(LIFETIME), "it counts no lifetime");
    assert!(!case(vec![row("one", Vec::new(), false)]).says(LIFETIME));
}

/// A counter that is missing from the row is unknown, not zero. One that the engine doesn't have stays unsupported.
#[test]
fn a_missing_counter_is_unknown() {
    let availability = |case: &Case| -> Vec<_> {
        let entry = case.explain().entries.remove(0);
        entry.metrics.into_iter().map(|metric| (metric.availability, metric.value.is_some())).collect()
    };
    use ConnectionOutcomeAvailability::{Supported, Unknown, Unsupported};
    let mut some = case(vec![row("one", vec![counter(ATTEMPTS, "attempts", reset())], true)]);
    assert_eq!(availability(&some), [(Supported, true), (Unknown, false)]);
    assert!(!some.says(UNSUPPORTED));
    some.metrics[1].availability = Unsupported;
    assert_eq!(availability(&some), [(Supported, true), (Unsupported, false)]);
    assert!(some.says(UNSUPPORTED));
}

#[test]
fn a_report_says_what_the_read_left_out() {
    assert!(case(Vec::new()).says(NOTHING));
    assert!(Case { owned: false, ..case(measured()) }.says(ORIGIN));
    let outside = Case { collector_clock: true, ..case(measured()) };
    assert!(outside.says(CLOCK) && outside.says(ORIGIN));

    let state = |case: &Case| {
        let source = case.explain().sources.remove(0);
        (source.state, source.reason.is_some())
    };
    assert_eq!(state(&case(measured())), (SourceState::Collected, false));
    let cut = Case { complete: false, ..case(measured()) };
    assert!(cut.says(UNREAD));
    assert_eq!(state(&cut), (SourceState::Partial, true));

    let mut denied = case(Vec::new());
    denied.sources = vec![StateSourceCoverage::unavailable(SOURCE.into(), ErrorCode::PermissionDenied, None)];
    assert!(denied.says(PARTIAL));
    assert_eq!(state(&denied), (SourceState::Unavailable, true));
    denied.complete = false;
    assert_eq!(state(&denied), (SourceState::Unavailable, true), "it was never read, not cut short");
}

#[test]
fn a_long_list_is_shortened_and_still_counted() {
    let rows = |count: usize| {
        let many = (0..count).map(|at| row(&at.to_string(), Vec::new(), false)).collect();
        let report = case(many).explain();
        (report.entries.len(), report.mapped_rows as usize, report.entries_limited)
    };
    const LIMIT: usize = MAX_CONNECTION_OUTCOME_REPORT_ENTRIES;
    assert_eq!(rows(LIMIT), (LIMIT, LIMIT, false));
    assert_eq!(rows(LIMIT + 1), (LIMIT, LIMIT + 1, true));
}

#[test]
fn a_duration_is_shown_as_time_and_a_count_as_digits() {
    use culprit_model::runtime_measurement::MeasurementValue;
    assert_eq!(display(&MeasurementValue::count(1_500), CounterUnit::Milliseconds), format::duration(1_500.0));
    assert_eq!(display(&MeasurementValue::Real(1_500.0), CounterUnit::Milliseconds), format::duration(1_500.0));
    assert_eq!(display(&MeasurementValue::count(1_500), CounterUnit::Count), format::digits("1500".into()));
}
