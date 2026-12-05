//! Wording for a measured counter period and its established reset source.

use culprit_model::i18n::{CatalogKey, Message};
use culprit_model::{EngineOwners, format, t};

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
