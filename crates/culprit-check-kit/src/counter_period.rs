//! Wording for a measured counter period and its established reset source.

use culprit_model::catalog::{IndexStat, TableStat};
use culprit_model::i18n::{CatalogKey, Message};
use culprit_model::{EngineOwners, format, key, t};

/// The measured rate window and the source-specific reset policy for a set of counters.
#[derive(Clone, Copy, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CounterWindow {
    pub period: CounterPeriod,
    pub days: Option<f64>,
    pub say_per_day: bool,
    pub may_have_reset: bool,
}

impl CounterWindow {
    pub fn on_scan(scan: &crate::Scan<'_>) -> Self {
        let fields = scan.base().fields();
        Self::observed(
            &fields.server,
            fields.workload.as_ref(),
            fields.pressure.as_ref().and_then(|pressure| pressure.uptime_hours),
            scan.engine().spec(),
        )
    }

    /// The window of the index usage counters. Where the scan has no clock for all counters, they bring their own
    /// (`settings::watched_days`). It started no later than that, so it's the denominator of no rate.
    pub fn of_index_usage(mut self, watched_days: Option<f64>) -> Self {
        if watched_days.is_some() && self.period.start == key!("support.since.unknown") {
            self.period = CounterPeriod { start: key!("support.since.counted"), days: watched_days };
        }
        self
    }

    /// The window of one table's usage counters, which the writes of its indexes share. A table that brings its own time
    /// is judged by that.
    pub fn of_table(self, table: Option<&TableStat>, taken_at: &str) -> Self {
        use crate::settings;
        use culprit_model::CounterStart;
        let Some((table, from)) = table.and_then(|table| Some((table, table.counted_from.as_ref()?))) else {
            return self;
        };
        let start = match from.proof {
            CounterStart::ServerStart => key!("support.since.restart"),
            CounterStart::StatisticsReset => key!("support.since.reset"),
            CounterStart::ServerSetUp => key!("support.since.set_up"),
        };
        let hours = settings::own_counter_hours(table, taken_at);
        let days = settings::counter_days_for_rate(hours);
        Self {
            period: CounterPeriod { start, days: settings::counter_days(hours) },
            days,
            say_per_day: days.is_some_and(settings::per_day_is_measured) && !self.may_have_reset,
            may_have_reset: self.may_have_reset,
        }
    }

    pub fn how_many(self, total: f64, days: f64, noun: &str) -> String {
        self.period.how_many(total, days, noun, self.say_per_day)
    }

    /// The daily number of a total, only where [`Self::how_many`] says "a day" too. Counters that may have started over
    /// have counted for an unknown time, so the server's uptime is no measure of them.
    pub fn per_day(self, total: f64) -> Option<f64> {
        self.days.filter(|_| self.say_per_day).map(|days| total / days)
    }

    pub fn observed<P, C, V, W>(
        server: &culprit_model::ServerInfo,
        workload: Option<&culprit_model::workload::Workload<P, C, V, W>>,
        uptime_hours: Option<f64>,
        profile: &culprit_model::Profile,
    ) -> Self {
        use crate::settings;
        let days = settings::counter_days_for_rate(uptime_hours);
        Self {
            period: settings::CounterClock::observed(server, workload, uptime_hours, profile).period(),
            days,
            say_per_day: days.is_some_and(|days| settings::counters_measure_a_day(server, workload, days, profile)),
            may_have_reset: settings::statement_counters_may_have_reset(server, workload, profile),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CounterPeriod {
    pub start: CatalogKey<'static>,
    pub days: Option<f64>,
}

impl CounterPeriod {
    /// How long one index has been counted, where that is shorter than the scan's period: it may be newer than the
    /// counters, or its own may have started over.
    pub fn of_index(index: &IndexStat, taken_at: &str, watched_days: Option<f64>) -> Option<Self> {
        let age = crate::index_findings::age_days(index, taken_at)?;
        (age < watched_days?).then_some(Self { start: key!("support.since.own"), days: Some(age) })
    }

    pub fn say(self) -> String {
        let since = Message::catalog(self.start, &[]).render();
        match self.days {
            Some(days) if days >= 2.0 => t!("support.since.days", days = format::days_counted(days), since = since),
            Some(days) if days * 24.0 < 1.0 => {
                t!("support.since.minutes", n = (days * 24.0 * 60.0).round().max(1.0), since = since)
            }
            Some(days) => t!("support.since.hours", n = (days * 24.0).round(), since = since),
            None => since,
        }
    }

    pub fn how_many(self, total: f64, days: f64, noun: &str, per_day: bool) -> String {
        let counted = |n| culprit_model::i18n::t(noun, &[("n", culprit_model::i18n::Arg::Number(n))]);
        if per_day {
            let rate = total / days;
            t!("common.how_many.per_day", count = format::count(rate), noun = counted(rate.round()))
        } else {
            t!("common.how_many.since", count = format::count(total), noun = counted(total), since = self.say())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_counters_bring_their_own_period_only_where_the_scan_has_none() {
        let unknown = key!("support.since.unknown");
        let restart = key!("support.since.restart");
        let counted = key!("support.since.counted");
        for (start, days, watched, expected) in [
            (unknown, None, Some(9.0), (counted, Some(9.0))),
            (unknown, None, None, (unknown, None)),
            (restart, Some(30.0), Some(9.0), (restart, Some(30.0))),
            (restart, Some(30.0), None, (restart, Some(30.0))),
        ] {
            let period = CounterPeriod { start, days };
            let window = CounterWindow { period, days: None, say_per_day: false, may_have_reset: false };
            let period = window.of_index_usage(watched).period;
            assert_eq!((period.start, period.days), expected);
        }
    }

    #[test]
    fn a_table_says_what_its_own_counters_began_with() {
        use crate::test_support::{ScanFixture, counted_for};
        use culprit_model::CounterStart::{ServerSetUp, ServerStart, StatisticsReset};
        let period = CounterPeriod { start: key!("support.since.unknown"), days: None };
        let window = CounterWindow { period, days: None, say_per_day: false, may_have_reset: false };
        let own = |hours, proof| {
            let fixture = ScanFixture::healthy().table("orders", |_| {}).admit();
            let mut table = fixture.scan().base().fields().tables[0].clone();
            table.counted_from = counted_for(hours, ScanFixture::TAKEN_AT, proof);
            window.of_table(Some(&table), ScanFixture::TAKEN_AT)
        };
        assert_eq!(own(11.0, StatisticsReset).period.say(), "in the 11 hours since its statistics were last reset");
        assert_eq!(own(5.0, ServerStart).period.say(), "in the 5 hours since the server last restarted");
        assert_eq!(own(48.0, ServerSetUp).period.start, key!("support.since.set_up"));
        assert_eq!((own(0.5, ServerStart).days, own(5.0, ServerStart).say_per_day), (None, false));
        assert!(own(48.0, ServerStart).say_per_day);
        assert_eq!(window.of_table(None, ScanFixture::TAKEN_AT), window);
    }

    #[test]
    fn a_total_has_a_daily_number_only_where_its_sentence_says_a_day() {
        let period = CounterPeriod { start: key!("support.since.restart"), days: Some(10.0) };
        let daily = |days, say_per_day| {
            CounterWindow { period, days, say_per_day, may_have_reset: !say_per_day }.per_day(1_200.0)
        };
        assert_eq!(daily(Some(10.0), true), Some(120.0));
        assert_eq!(daily(Some(10.0), false), None, "the counters may have started over within these ten days");
        assert_eq!(daily(None, false), None);
    }

    #[test]
    fn an_index_has_a_period_of_its_own_only_when_that_is_shorter() {
        let own = |created: Option<&str>, watched| {
            let mut index = crate::index_remedy::test_index("ix_invoice", &["day"], None);
            index.created_at_latest = created.map(Into::into);
            CounterPeriod::of_index(&index, "2026-10-11T12:00:00Z", watched).map(|period| (period.start, period.days))
        };
        let ten_days_ago = Some("2026-10-01T12:00:00Z");
        assert_eq!(own(ten_days_ago, Some(10.1)), Some((key!("support.since.own"), Some(10.0))));
        assert_eq!(own(ten_days_ago, Some(10.0)), None);
        assert_eq!(own(ten_days_ago, None), None);
        assert_eq!(own(None, Some(30.0)), None);
    }
}
