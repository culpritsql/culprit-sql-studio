//! The identity and clock behind a measurement. Comparisons ask this contract before subtracting values.
//! A scan that doesn't say where its database is compares with none; a known endpoint is never filled in from today's
//! connection.

use crate::SnapshotDraft as Snapshot;

mod telemetry_measurement {
    use super::Snapshot;
    use culprit_model::reports::digest::Digest;
    use culprit_model::{
        MeasurementScope,
        identity::{DatabaseIdentity, DatabaseLocation},
        time::{Comparison, ComparisonReason, MeasurementContext},
    };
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

        /// Compare an earlier digest with this scan after validating the published database and workload.
        pub fn digest_comparison(&self, previous: &Digest) -> Comparison {
            if previous.identity.as_ref().is_some_and(|i| i.database != previous.database)
                || !self.database_comparison(self).allows_comparison()
            {
                return Comparison::Incompatible(ComparisonReason::UnknownIdentity);
            }
            let identity = match (&previous.identity, &self.identity) {
                (Some(a), Some(b)) => a.comparison(b),
                _ => Comparison::Incompatible(ComparisonReason::UnknownIdentity),
            };
            if !identity.allows_comparison() {
                return identity;
            }
            if !self.measurement_consistency().allows_comparison() {
                return Comparison::Incompatible(ComparisonReason::UnknownIdentity);
            }
            match (&previous.measurement, self.workload_measurement()) {
                (Some(a), Some(b)) => {
                    if previous.identity.as_ref().is_some_and(|id| !id.comparison(&a.database).allows_comparison())
                        || a.database.database != previous.database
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
        use super::{ComparisonReason, DatabaseIdentity, MeasurementContext, MeasurementScope, Snapshot};
        use culprit_model::{
            WorkloadKind,
            time::{CounterTransition, MeasurementPeriod, ResetMarker},
        };
        #[test]
        fn distributed_counter_sets_survive_identity_binding_and_compare_each_native_epoch() {
            let mut before: Snapshot =
                serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
            before.server.engine = culprit_portable_roster::engine_ids::YUGABYTE;
            before.taken_at = "2026-10-23T00:00:00Z".into();
            let w = before.workload.as_mut().unwrap();
            w.source = "YSQL cluster statements".into();
            w.counter_set = Some(culprit_model::workload::CounterSet {
                scope: culprit_model::workload::CounterScope::Cluster,
                complete: true,
                members: [
                    ("node-a".into(), Some(culprit_model::UtcInstant::parse("2026-10-01T00:00:00Z").unwrap())),
                    ("node-b".into(), Some(culprit_model::UtcInstant::parse("2026-10-02T00:00:00Z").unwrap())),
                ]
                .into(),
            });
            let identity = DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::YUGABYTE,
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
            DatabaseIdentity::server(culprit_portable_roster::engine_ids::POSTGRES, "shop", host, 5432, None)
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
