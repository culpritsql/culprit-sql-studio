//! What an hour has only for the day after it. It needs the most room, so it goes when that day is over.
use super::{HeavyHour, plans::keep_replaced_plans};
use culprit_model::ledger::{HourPage, UtcHour};

/// The newest hour is compared with every hour from this one on in all details.
pub fn first_hour_with_details(newest: UtcHour) -> UtcHour {
    let window = HeavyHour::LIMIT.window(newest);
    window.before.earlier(window.hours.into())
}

pub fn has_details(page: &HourPage) -> bool {
    !page.plans.is_empty() || !page.events.is_empty()
}

/// `hours` are those that the page was compared with. A later hour is only compared with the plans that were replaced.
pub fn forget_details(page: &mut HourPage, hours: &[HourPage]) {
    keep_replaced_plans(page, hours);
    page.events.clear();
}

/// For a part of an hour whose day is over. Which of its plans were replaced is already decided.
pub fn come_without_details(part: &mut HourPage) {
    part.plans.clear();
    part.events.clear();
}
