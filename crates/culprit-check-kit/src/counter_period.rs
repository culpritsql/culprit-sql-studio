//! Wording for a measured counter period and its established reset source.

use culprit_model::catalog::{IndexStat, TableStat};
use culprit_model::i18n::{CatalogKey, Message};
use culprit_model::{CountedFrom, CounterStart, EngineOwners, format, key, t};

/// How far the time that an index was surely counted may fall short of the counters' whole period. Databases open one
/// after the other when a server starts.
const SAME_START_SECONDS: f64 = 60.0;

/// The measured rate window and the source-specific reset policy for a set of counters.
#[derive(Clone, Copy, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CounterWindow {
    pub period: CounterPeriod,
    pub days: Option<f64>,
    pub say_per_day: bool,
    pub may_have_reset: bool,
    /// The engine says itself what its counters began with, whatever date they bring.
    pub named_by_engine: bool,
}

impl CounterWindow {
    pub fn on_scan(scan: &crate::Scan<'_>) -> Self {
        Self::on_fields(scan.base().fields(), scan.engine().spec())
    }

    /// The window of the start that the usage counters of all tables share.
    pub fn on_fields(fields: &culprit_model::SnapshotBaseFields, profile: &culprit_model::Profile) -> Self {
        let from = CountedFrom::shared(fields.tables.iter().map(|table| table.counted_from.as_ref()));
        Self::observed(&fields.server, fields.workload.as_ref(), from, fields.taken_at.as_str(), profile)
    }

    /// The window of the index usage counters. The start that they share with the tables is said only if they have surely
    /// counted since then (`settings::watched_days`). Otherwise they started no later than the sure time, so that's the
    /// denominator of no rate.
    pub fn of_index_usage(mut self, watched_days: Option<f64>) -> Self {
        let Some(watched) = watched_days.filter(|_| !self.named_by_engine) else { return self };
        if self.period.days.is_none_or(|days| (days - watched) * 86_400.0 > SAME_START_SECONDS) {
            self.period = CounterPeriod { start: key!("support.since.counted"), days: Some(watched) };
        }
        self
    }

    /// The window of one table's usage counters, which the writes of its indexes share. A table that brings its own time
    /// is judged by that.
    pub fn of_table(self, table: Option<&TableStat>, taken_at: &str) -> Self {
        use crate::settings;
        let Some(from) = table.and_then(|table| table.counted_from.as_ref()) else { return self };
        let own = CounterPeriod::since(from, taken_at);
        let days = settings::counter_days_for_rate(from.hours_until(taken_at));
        Self {
            period: own.filter(|_| !self.named_by_engine).unwrap_or(self.period),
            days,
            say_per_day: days.is_some_and(settings::per_day_is_measured) && !self.may_have_reset,
            ..self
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
        from: Option<&CountedFrom>,
        taken_at: &str,
        profile: &culprit_model::Profile,
    ) -> Self {
        use crate::settings::{self, CounterClock};
        let days = settings::counter_days_for_rate(from.and_then(|from| from.hours_until(taken_at)));
        let clock = CounterClock::observed(server, workload, from, taken_at, profile);
        Self {
            period: clock.period(),
            days,
            say_per_day: days.is_some_and(|days| settings::counters_measure_a_day(server, workload, days, profile)),
            may_have_reset: settings::statement_counters_may_have_reset(server, workload, profile),
            named_by_engine: matches!(clock, CounterClock::Owner(_) | CounterClock::PerformanceSchema),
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
    /// `None` for a start after the scan.
    pub fn since(from: &CountedFrom, taken_at: &str) -> Option<Self> {
        let start = match from.proof {
            CounterStart::ServerStart => key!("support.since.restart"),
            CounterStart::StatisticsReset => key!("support.since.reset"),
            CounterStart::ServerSetUp => key!("support.since.set_up"),
        };
        Some(Self { start, days: Some(from.hours_until(taken_at)? / 24.0) })
    }

    /// How long one index has been counted, where that is shorter than the scan's period: it may be newer than the
    /// counters, or its own may have started over.
    pub fn of_index(index: &IndexStat, taken_at: &str, watched_days: Option<f64>) -> Option<Self> {
        let age = crate::index_findings::age_days(index, taken_at)?;
        (age < watched_days?).then_some(Self { start: key!("support.since.own"), days: Some(age) })
    }

    /// What the counters began with, without how long ago that was.
    pub fn since_words(self) -> String {
        Message::catalog(self.start, &[]).render()
    }

    /// For a number that stands beside it, not within a sentence.
    pub fn label(self) -> String {
        let since = self.since_words();
        match self.days {
            Some(days) => t!("support.since.span", since = since, span = format::duration(days * 86_400_000.0)),
            None => since,
        }
    }

    pub fn say(self) -> String {
        let since = self.since_words();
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

    fn window(start: CatalogKey<'static>, days: Option<f64>) -> CounterWindow {
        let period = CounterPeriod { start, days };
        CounterWindow { period, days: None, say_per_day: false, may_have_reset: false, named_by_engine: false }
    }

    #[test]
    fn index_counters_have_the_start_of_the_tables_only_if_they_surely_counted_since_then() {
        let unknown = key!("support.since.unknown");
        let restart = key!("support.since.restart");
        let counted = key!("support.since.counted");
        let seconds = |seconds: f64| seconds / 86_400.0;
        for (start, days, watched, expected) in [
            (unknown, None, Some(9.0), (counted, Some(9.0))),
            (unknown, None, None, (unknown, None)),
            (restart, Some(30.0), Some(30.0), (restart, Some(30.0))),
            (restart, Some(30.0), Some(30.0 - seconds(59.0)), (restart, Some(30.0))),
            (restart, Some(30.0), Some(30.0 - seconds(61.0)), (counted, Some(30.0 - seconds(61.0)))),
            (restart, Some(30.0), Some(9.0), (counted, Some(9.0))),
            (restart, Some(30.0), None, (restart, Some(30.0))),
        ] {
            let period = window(start, days).of_index_usage(watched).period;
            assert_eq!((period.start, period.days), expected);
        }
        let own = key!("support.since.userstat");
        let named = CounterWindow { named_by_engine: true, ..window(own, None) };
        assert_eq!(named.of_index_usage(Some(9.0)), named);
    }

    #[test]
    fn a_table_says_what_its_own_counters_began_with() {
        use crate::test_support::{ScanFixture, counted_for};
        use culprit_model::CounterStart::{ServerSetUp, ServerStart, StatisticsReset};
        let window = window(key!("support.since.unknown"), None);
        let dated = |window: CounterWindow, hours, proof| {
            let fixture = ScanFixture::healthy().table("orders", |_| {}).admit();
            let mut table = fixture.scan().base().fields().tables[0].clone();
            table.counted_from = counted_for(hours, ScanFixture::TAKEN_AT, proof);
            window.of_table(Some(&table), ScanFixture::TAKEN_AT)
        };
        let own = |hours, proof| dated(window, hours, proof);
        assert_eq!(own(11.0, StatisticsReset).period.say(), "in the 11 hours since its statistics were last reset");
        assert_eq!(own(11.0, StatisticsReset).period.label(), "since its statistics were last reset (11 h)");
        assert_eq!(own(5.0, ServerStart).period.say(), "in the 5 hours since the server last restarted");
        assert_eq!(own(48.0, ServerSetUp).period.start, key!("support.since.set_up"));
        assert_eq!((own(0.5, ServerStart).days, own(5.0, ServerStart).say_per_day), (None, false));
        assert!(own(48.0, ServerStart).say_per_day);
        assert_eq!(window.of_table(None, ScanFixture::TAKEN_AT), window);

        let named = CounterWindow { named_by_engine: true, ..window };
        let seen = dated(named, 48.0, ServerStart);
        assert_eq!((seen.period, seen.days), (window.period, Some(2.0)), "the engine knows more than the date");
    }

    #[test]
    fn a_total_has_a_daily_number_only_where_its_sentence_says_a_day() {
        let period = CounterPeriod { start: key!("support.since.restart"), days: Some(10.0) };
        let daily = |days, say_per_day: bool| {
            let may_have_reset = !say_per_day;
            CounterWindow { period, days, say_per_day, may_have_reset, named_by_engine: false }.per_day(1_200.0)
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
