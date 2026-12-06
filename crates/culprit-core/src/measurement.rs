//! The identity and clock behind a measurement. Comparisons ask this contract before subtracting values.
//! A scan that doesn't say where its database is compares with none; a known endpoint is never filled in from today's
//! connection.

use crate::{Period, SnapshotDraft as Snapshot, Workload, WorkloadKind};
use serde::Serialize;

pub use culprit_model::MeasurementScope;
pub use culprit_model::identity::{DatabaseIdentity, DatabaseLocation};
pub use culprit_model::time::{
    Comparison, ComparisonReason, CounterTransition, MeasurementContext, MeasurementPeriod, MeasurementSource,
    ResetMarker,
};

fn counter_generation(value: &impl Serialize) -> Option<String> {
    use sha2::{Digest, Sha256};
    let encoded = serde_json::to_vec(value).ok()?;
    Some(Sha256::digest(encoded).iter().map(|byte| format!("{byte:02x}")).collect())
}

mod telemetry_measurement {
    use super::{
        Comparison, ComparisonReason, CounterTransition, DatabaseIdentity, DatabaseLocation, MeasurementContext,
        MeasurementPeriod, MeasurementScope, MeasurementSource, Period, ResetMarker, Serialize, Snapshot, Workload,
        WorkloadKind, counter_generation,
    };

    /// Construct a measurement from Core's workload and capture options.
    pub trait MeasurementContextExt: Sized {
        fn workload(
            identity: DatabaseIdentity,
            workload: &Workload,
            taken_at: &str,
            requested_minutes: Option<u32>,
        ) -> Self;
    }

    impl MeasurementContextExt for MeasurementContext {
        fn workload(
            identity: DatabaseIdentity,
            workload: &Workload,
            taken_at: &str,
            requested_minutes: Option<u32>,
        ) -> Self {
            let mut source = workload
                .kind()
                .map(MeasurementSource::Workload)
                .unwrap_or_else(|| MeasurementSource::Named(workload.source.clone()));
            let hours = workload.measurement_hours().filter(|h| *h > 0.0);
            let bounds = workload
                .window_start
                .as_ref()
                .zip(workload.window_end.as_ref())
                .map(|(start, end)| Period { start: start.clone(), end: end.clone() });
            let invalid_bounds = bounds.as_ref().is_some_and(|p| p.hours() <= 0.0);
            let hours = hours.filter(|_| !invalid_bounds);
            let span = bounds.filter(|p| hours.is_some() && p.hours() > 0.0);
            let mut period = if workload.windowed {
                MeasurementPeriod::Window {
                    span,
                    hours,
                    requested_minutes: if matches!(workload.kind(), Some(WorkloadKind::QueryLog)) {
                        None
                    } else {
                        requested_minutes
                    },
                }
            } else {
                MeasurementPeriod::Cumulative {
                    // A cache's window_end can be the last execution, even on a later scan with no new calls.
                    // Counter differences are bounded by collection times, not by the most recent execution.
                    observed_at: taken_at.into(),
                    hours,
                }
            };
            let inferred = workload.history_inputs.iter().any(|r| r.purpose == crate::BaselinePurpose::WindowInference);
            let mut reset =
                if workload.windowed || !matches!(workload.kind(), Some(WorkloadKind::StatementStats)) || inferred {
                    // The oldest cached plan/digest is not a source-wide reset marker, nor is the earliest start the scan before
                    // allowed (`infer_window`): a bound, not when the counters started.
                    ResetMarker::Unknown
                } else {
                    workload.window_start.clone().map(ResetMarker::At).unwrap_or(ResetMarker::Unknown)
                };
            let mut scope = MeasurementScope::Database;
            if let Some(counters) = &workload.counter_set {
                let members: Vec<_> = counters.members.keys().collect();
                source = MeasurementSource::Named(format!(
                    "{}:{:?}:{}",
                    workload.source,
                    counters.scope,
                    counter_generation(&members).unwrap_or_default()
                ));
                let known = counters.epochs_known();
                if known {
                    reset = counter_generation(&counters.members)
                        .map(ResetMarker::Generation)
                        .unwrap_or(ResetMarker::Unknown);
                } else {
                    reset = ResetMarker::Unknown;
                    scope = MeasurementScope::Unknown;
                    if let MeasurementPeriod::Cumulative { hours, .. } = &mut period {
                        *hours = None;
                    }
                }
            }
            Self { database: identity, source, population: workload.population.clone(), scope, period, reset }
        }
    }

    impl Snapshot {
        pub fn database_identity(&self) -> DatabaseIdentity {
            self.identity.clone().unwrap_or_else(|| DatabaseIdentity {
                engine: self.server.engine.clone(),
                database: self.server.database.clone(),
                location: DatabaseLocation::Unknown,
                incarnation: None,
            })
        }
        /// Whether the identity a provider bound names this scan's own engine and database. One that names another is a
        /// collector's mistake; one that can't say where the database is still names it (it only compares with nothing).
        pub fn identity_names_this_database(&self) -> bool {
            self.identity.as_ref().is_none_or(|i| i.engine == self.server.engine && i.database == self.server.database)
        }
        pub fn database_comparison(&self, other: &Self) -> Comparison {
            if !self.identity_names_this_database() || !other.identity_names_this_database() {
                return Comparison::Incompatible(ComparisonReason::UnknownIdentity);
            }
            self.database_identity().comparison(&other.database_identity())
        }
        pub fn same_database(&self, other: &Self) -> bool {
            self.database_comparison(other).allows_comparison()
        }
        /// Whether this scan's workload can be compared with another scan's: its identity says which database it read well
        /// enough to compare (a location, not only a name), and its source measures that database alone. Not whether the
        /// workload is this database's: see [`Self::identity_names_this_database`].
        pub fn measurement_consistency(&self) -> Comparison {
            let identity = self.database_comparison(self);
            if !identity.allows_comparison() {
                return Comparison::Incompatible(ComparisonReason::UnknownIdentity);
            }
            match self.workload_measurement() {
                Some(context) if context.scope != MeasurementScope::Database => {
                    Comparison::Incompatible(ComparisonReason::DifferentScope)
                }
                _ => identity,
            }
        }
        /// The workload's measurement context, for a scan that knows which database it read; `None` for one that doesn't,
        /// which compares with nothing.
        pub fn identified_measurement(&self) -> Option<MeasurementContext> {
            self.identity.as_ref().and(self.workload_measurement())
        }
        pub fn report_comparison(&self, later: &Self) -> Comparison {
            for snapshot in [self, later] {
                let consistency = snapshot.measurement_consistency();
                if !consistency.allows_comparison() {
                    return consistency;
                }
            }
            let identity = self.database_comparison(later);
            if !identity.allows_comparison() {
                return identity;
            }
            match (self.workload_measurement(), later.workload_measurement()) {
                (Some(a), Some(b)) => a.report_comparison(&b),
                (None, None) => identity,
                _ => Comparison::Incompatible(ComparisonReason::DifferentSource),
            }
        }
        /// The workload's measurement context: what its own period fields say, with the database it read. Worked out each
        /// time from the workload, never stored beside it, so there is one description of the period to keep right.
        pub fn workload_measurement(&self) -> Option<MeasurementContext> {
            let workload = self.workload.as_ref()?;
            Some(MeasurementContext::workload(
                self.database_identity(),
                workload,
                &self.taken_at,
                self.options.as_ref().map(|o| o.window_in_minutes()),
            ))
        }
        /// Record which database the scan read: what its comparisons with other scans are decided by.
        pub fn bind_identity(&mut self, identity: DatabaseIdentity) {
            self.identity = Some(identity);
        }
    }

    impl crate::Digest {
        pub fn database_comparison(&self, later: &Snapshot) -> Comparison {
            if self.identity.as_ref().is_some_and(|i| i.database != self.database)
                || !later.database_comparison(later).allows_comparison()
            {
                return Comparison::Incompatible(ComparisonReason::UnknownIdentity);
            }
            match (&self.identity, &later.identity) {
                (Some(a), Some(b)) => a.comparison(b),
                _ => Comparison::Incompatible(ComparisonReason::UnknownIdentity),
            }
        }
        pub fn comparison(&self, later: &Snapshot) -> Comparison {
            let identity = self.database_comparison(later);
            if !identity.allows_comparison() {
                return identity;
            }
            if !later.measurement_consistency().allows_comparison() {
                return Comparison::Incompatible(ComparisonReason::UnknownIdentity);
            }
            match (&self.measurement, later.workload_measurement()) {
                (Some(a), Some(b)) => {
                    if self.identity.as_ref().is_some_and(|id| !id.comparison(&a.database).allows_comparison())
                        || a.database.database != self.database
                    {
                        Comparison::Incompatible(ComparisonReason::UnknownIdentity)
                    } else {
                        a.report_comparison(&b)
                    }
                }
                (None, None) => identity,
                _ => Comparison::Incompatible(ComparisonReason::DifferentSource),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{
            Comparison, ComparisonReason, CounterTransition, DatabaseIdentity, DatabaseLocation, MeasurementContext,
            MeasurementContextExt, MeasurementPeriod, MeasurementScope, MeasurementSource, Period, ResetMarker,
            Serialize, Snapshot, Workload, WorkloadKind, counter_generation,
        };
        #[test]
        fn distributed_counter_sets_survive_identity_binding_and_compare_each_native_epoch() {
            let mut before: Snapshot =
                serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
            before.server.engine = crate::engine_ids::YUGABYTE;
            before.taken_at = "2026-10-23T00:00:00Z".into();
            let w = before.workload.as_mut().unwrap();
            w.source = "YSQL cluster statements".into();
            w.counter_set = Some(crate::CounterSet {
                scope: crate::CounterScope::Cluster,
                complete: true,
                members: [
                    ("node-a".into(), Some(culprit_model::UtcInstant::parse("2026-10-01T00:00:00Z").unwrap())),
                    ("node-b".into(), Some(culprit_model::UtcInstant::parse("2026-10-02T00:00:00Z").unwrap())),
                ]
                .into(),
            });
            let identity = DatabaseIdentity::server(
                crate::engine_ids::YUGABYTE,
                &before.server.database,
                "cluster.example",
                5433,
                None,
            );
            before.bind_identity(identity.clone());
            let a = before.workload_measurement().unwrap();
            let mut later = before.clone();
            later.taken_at = "2026-10-24T00:00:00Z".into();
            later.bind_identity(identity.clone());
            assert_eq!(a.counter_transition(&later.workload_measurement().unwrap()), CounterTransition::Continued);
            later
                .workload
                .as_mut()
                .unwrap()
                .counter_set
                .as_mut()
                .unwrap()
                .members
                .insert("node-b".into(), Some(culprit_model::UtcInstant::parse("2026-10-23T12:00:00Z").unwrap()));
            later.bind_identity(identity.clone());
            assert_eq!(a.counter_transition(&later.workload_measurement().unwrap()), CounterTransition::Reset);
            later.workload.as_mut().unwrap().counter_set.as_mut().unwrap().members.remove("node-b");
            later.bind_identity(identity.clone());
            assert_eq!(
                a.counter_transition(&later.workload_measurement().unwrap()),
                CounterTransition::Incompatible(ComparisonReason::DifferentSource)
            );
            later.workload.as_mut().unwrap().counter_set.as_mut().unwrap().complete = false;
            later.bind_identity(identity);
            let context = later.workload_measurement().unwrap();
            assert_eq!(context.scope, MeasurementScope::Unknown);
            assert_eq!(context.period.hours(), None);
        }
        fn database(host: &str) -> DatabaseIdentity {
            DatabaseIdentity::server(crate::engine_ids::POSTGRES, "shop", host, 5432, None)
        }
        fn context(at: &str, reset: ResetMarker) -> MeasurementContext {
            MeasurementContext {
                database: database("db.example"),
                source: MeasurementSource::Workload(WorkloadKind::StatementStats),
                population: None,
                scope: MeasurementScope::Database,
                period: MeasurementPeriod::Cumulative { observed_at: at.into(), hours: Some(24.0) },
                reset,
            }
        }
        #[test]
        fn execution_populations_cannot_verify_or_subtract_each_other() {
            let mut first = context("2026-11-01T12:00:00Z", ResetMarker::At("2026-10-30T00:00:00Z".into()));
            first.population = Some(crate::telemetry::NativeIdentity::new("17"));
            let mut later = first.clone();
            later.period =
                MeasurementPeriod::Cumulative { observed_at: "2026-11-01T13:00:00Z".into(), hours: Some(25.0) };
            assert_eq!(first.counter_transition(&later), CounterTransition::Continued);
            assert!(first.report_comparison(&later).allows_comparison());
            for population in [
                None,
                Some(crate::telemetry::NativeIdentity::new("18")),
                Some(crate::telemetry::NativeIdentity::new("")),
            ] {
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
            let a = DatabaseIdentity::file(crate::engine_ids::SQLITE, "shop", "/apps/one/shop.sqlite".into());
            let b = DatabaseIdentity::file(crate::engine_ids::SQLITE, "shop", "/apps/two/shop.sqlite".into());
            assert!(!a.comparison(&b).allows_comparison());
        }
        #[test]
        fn socket_paths_are_not_normalized_as_dns_names() {
            let a = DatabaseIdentity::server(crate::engine_ids::POSTGRES, "shop", "/tmp/Socket", 5432, None);
            let b = DatabaseIdentity::server(crate::engine_ids::POSTGRES, "shop", "/tmp/socket", 5432, None);
            assert!(!a.comparison(&b).allows_comparison());
        }
        #[test]
        fn an_unknown_location_compares_with_nothing_whatever_the_names() {
            let mut a = database("db.example");
            a.location = DatabaseLocation::Unknown;
            assert_eq!(a.comparison(&a.clone()), Comparison::Incompatible(ComparisonReason::UnknownIdentity));
            assert_eq!(
                a.comparison(&database("db.example")),
                Comparison::Incompatible(ComparisonReason::UnknownIdentity)
            );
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
            wrong.source = MeasurementSource::Workload(WorkloadKind::PlanCache);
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
        fn interval_measurements_are_never_subtracted_as_running_totals() {
            let a = context("2026-10-10T00:00:00Z", ResetMarker::Unknown);
            let mut b = context("2026-10-11T00:00:00Z", ResetMarker::Unknown);
            b.period = MeasurementPeriod::ObservedScans {
                span: Period { start: "2026-10-10T00:00:00Z".into(), end: "2026-10-11T00:00:00Z".into() },
            };
            assert_eq!(b.period.hours(), Some(24.0));
            assert!(matches!(
                a.counter_transition(&b),
                CounterTransition::Incompatible(ComparisonReason::DifferentPeriod)
            ));
        }
        #[test]
        fn selected_window_mismatches_cannot_verify_a_fix() {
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
        fn a_digest_tables_oldest_entry_is_not_a_reset() {
            let s: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
            let mut w = s.workload.unwrap();
            w.kind = Some(WorkloadKind::PerformanceSchema);
            let c = MeasurementContext::workload(database("db.example"), &w, &s.taken_at, Some(60));
            assert_eq!(c.reset, ResetMarker::Unknown);
        }
        #[test]
        fn cumulative_collection_time_is_not_the_last_execution_time() {
            let s: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
            let mut w = s.workload.unwrap();
            w.kind = Some(WorkloadKind::PlanCache);
            w.window_end = Some("2026-10-01T00:00:00Z".into());
            let before = MeasurementContext::workload(database("db.example"), &w, "2026-10-10T00:00:00Z", None);
            let after = MeasurementContext::workload(database("db.example"), &w, "2026-10-11T00:00:00Z", None);
            assert_eq!(before.counter_transition(&after), CounterTransition::Unmarked);
            assert_eq!(after.period.observed_at(), Some("2026-10-11T00:00:00Z"));
        }
        #[test]
        fn rolling_selected_windows_compare_when_both_cover_the_request() {
            let mut a = context("2026-10-10T00:00:00Z", ResetMarker::Unknown);
            a.period = MeasurementPeriod::Window { span: None, hours: Some(24.2), requested_minutes: Some(1440) };
            let mut b = a.clone();
            b.period = MeasurementPeriod::Window { span: None, hours: Some(24.8), requested_minutes: Some(1440) };
            assert!(a.report_comparison(&b).allows_comparison());
            b.period = MeasurementPeriod::Window { span: None, hours: Some(23.8), requested_minutes: Some(1440) };
            assert!(a.report_comparison(&b).allows_comparison(), "Query Store interval boundary jitter compares");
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
        fn an_unknown_selected_window_never_claims_one_minute_or_a_daily_rate() {
            let s: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
            let mut w = s.workload.unwrap();
            // A windowed source that didn't say how long its window is.
            (w.windowed, w.window_hours) = (true, Some(0.0));
            assert!(
                MeasurementContext::workload(database("db.example"), &w, &s.taken_at, Some(60))
                    .period
                    .hours()
                    .is_none()
            );
            assert_eq!(w.window_phrase(), "the recorded workload window");
            assert!(w.rate_per_day(1000.0).is_none());
        }
        #[test]
        fn untimed_log_records_never_acquire_a_period_from_other_records_dates() {
            let s: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
            let mut w = s.workload.unwrap();
            w.kind = Some(WorkloadKind::QueryLog);
            w.log = Some("JSON".into());
            w.windowed = true;
            w.window_hours = Some(0.0);
            w.window_start = Some("2026-10-10T00:00:00Z".into());
            w.window_end = Some("2026-10-11T00:00:00Z".into());
            let c = MeasurementContext::workload(database("db.example"), &w, &s.taken_at, Some(60));
            assert!(c.period.hours().is_none());
            if let MeasurementPeriod::Window { requested_minutes, .. } = c.period {
                assert_eq!(requested_minutes, None);
            } else {
                panic!("log span");
            }
        }
    }
}

pub use telemetry_measurement::MeasurementContextExt;
