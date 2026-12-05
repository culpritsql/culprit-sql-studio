//! Narrow wording inputs for index advice shared by the check and legacy presentation paths.

use crate::analysis::support::{counter_days, counters_may_be_reset_in, days_between};
use crate::{EngineAccess, SnapshotDraft as Snapshot};
use culprit_model::i18n::{CatalogKey, Message};
use culprit_model::{key, t};

#[derive(Clone, Copy)]
pub(crate) struct CounterPeriod {
    start: CatalogKey<'static>,
    days: Option<f64>,
}

impl CounterPeriod {
    pub fn from_snapshot(snapshot: &Snapshot, access: EngineAccess) -> Self {
        use crate::engines::CounterResetBasis;
        let profile = access.profile();
        let days = counter_days(snapshot);
        let start = profile.unknown_counter_start_key(profile.server_policy(&snapshot.server));
        if let Some(start) = start.filter(|key| days.is_none() || *key == key!("support.since.userstat")) {
            return Self { start, days: None };
        }
        if counters_may_be_reset_in(snapshot, profile) {
            return Self { start: key!("support.since.performance_schema"), days: None };
        }
        let hours = snapshot.pressure.as_ref().and_then(|pressure| pressure.uptime_hours);
        let reset = match profile.counter_reset_basis() {
            CounterResetBasis::AlwaysResetTimestamp => hours.is_some(),
            CounterResetBasis::CompareWithServerStart => snapshot
                .server
                .started_at
                .as_deref()
                .and_then(|started| days_between(started, &snapshot.taken_at))
                .zip(hours)
                .is_some_and(|(elapsed, hours)| (elapsed * 24.0 - hours).abs() > 0.1),
            CounterResetBasis::ServerRestart => false,
        };
        let start = match (days, reset) {
            (None, _) => key!("support.since.unknown"),
            (Some(_), true) => key!("support.since.reset"),
            (Some(_), false) => key!("support.since.restart"),
        };
        Self { start, days }
    }

    pub fn portable(self) -> culprit_checks::indexes::CounterPeriod {
        culprit_checks::indexes::CounterPeriod { start: self.start, days: self.days }
    }

    pub fn say(self) -> String {
        self.portable().say()
    }

    pub fn how_many(self, total: f64, days: f64, noun: &str, per_day: bool) -> String {
        self.portable().how_many(total, days, noun, per_day)
    }
}

pub(crate) struct BetweenScans(Option<Message>);

impl BetweenScans {
    pub fn for_snapshot(snapshot: &Snapshot) -> Self {
        Self(snapshot.workload.as_ref().filter(|w| !w.is_windowed()).map(|w| w.source_message()))
    }

    pub fn applies(&self) -> bool {
        self.0.is_some()
    }

    pub fn verify(&self, queries: &str, between: &str) -> Option<String> {
        let source = self.0.as_ref()?.render();
        Some(
            [
                t!("queries.verify.running_totals", source = source, queries = queries),
                t!(
                    "queries.verify.what_changed",
                    command = crate::analysis::queries::WHAT_CHANGED_COMMAND,
                    between = between
                ),
            ]
            .join(" "),
        )
    }
}

pub(crate) fn counter_rate_basis(measured: bool, days: f64) -> culprit_check_kit::evidence::RateBasis {
    use culprit_check_kit::evidence::RateBasis;
    if measured { RateBasis::CounterHours(days * 24.0) } else { RateBasis::ObservedTotal }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_recipes_preserve_period_wording_on_the_three_catalog_sources() {
        for fixture in [
            include_str!("../../../../../../fixtures/mssql-demo.json"),
            include_str!("../../../../../../fixtures/postgres-demo.json"),
            include_str!("../../../../../../fixtures/mysql-demo.json"),
        ] {
            let snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
            let access = crate::analysis::test_engine_access(&snapshot);
            let period = CounterPeriod::from_snapshot(&snapshot, access);
            assert_eq!(period.say(), crate::analysis::support::since_phrase_in(&snapshot, access));
            for days in [0.25, 2.0] {
                for count in [0.0, 2048.0] {
                    let noun = key!("common.noun.write");
                    let per_day =
                        crate::analysis::support::counters_measure_a_day_in(&snapshot, days, access.profile());
                    assert_eq!(
                        period.how_many(count, days, noun, per_day),
                        crate::analysis::support::how_many_in(&snapshot, count, days, noun, access),
                    );
                }
            }
        }
    }
}
