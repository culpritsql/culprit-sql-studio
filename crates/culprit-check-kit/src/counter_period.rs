//! Wording for a measured counter period and its established reset source.

use culprit_model::i18n::{CatalogKey, Message};
use culprit_model::{EngineOwners, format, t};

/// The measured rate window and the source-specific reset policy for a set of counters.
#[derive(Clone, Copy, EngineOwners)]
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
            fields.taken_at.as_str(),
            scan.engine().spec(),
        )
    }

    pub fn how_many(self, total: f64, days: f64, noun: &str) -> String {
        self.period.how_many(total, days, noun, self.say_per_day)
    }

    pub fn observed<P, C, V, W>(
        server: &culprit_model::ServerInfo,
        workload: Option<&culprit_model::workload::Workload<P, C, V, W>>,
        uptime_hours: Option<f64>,
        taken_at: &str,
        profile: &culprit_model::Profile,
    ) -> Self {
        use crate::settings;
        let days = settings::counter_days_for_rate(uptime_hours);
        Self {
            period: settings::CounterClock::observed(server, workload, uptime_hours, taken_at, profile).period(),
            days,
            say_per_day: days.is_some_and(|days| settings::counters_measure_a_day(server, workload, days, profile)),
            may_have_reset: settings::statement_counters_may_have_reset(server, workload, profile),
        }
    }
}

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CounterPeriod {
    pub start: CatalogKey<'static>,
    pub days: Option<f64>,
}

impl CounterPeriod {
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
