//! Whether what the main statements of an hour did is normal for them.
use super::{HeavyHour, HoursBefore, Ledger, take};
use crate::work_share;
use culprit_model::{
    TelemetryInterval, UtcInstant,
    ledger::{HourPage, UtcHour},
    workload::share::RankedStatements,
};

/// The hours that have to be known to compare an interval. The last one is its own hour, because another part of it can
/// have been read before.
pub fn hours_to_compare(interval: &TelemetryInterval) -> Option<HoursBefore> {
    let from = UtcInstant::parse(&interval.from).ok()?;
    Some(HeavyHour::LIMIT.window(UtcHour::containing(&from)))
}

/// `page` has the numbers of these statements. `saved` is what was read before, also about other histories.
pub fn compare(ranked: &mut RankedStatements, page: &HourPage, saved: &[HourPage]) {
    let limit = HeavyHour::LIMIT;
    let same = saved.iter().filter(|other| other.scope == page.scope && other.source == page.source);
    let mut pages: Vec<_> = same.cloned().collect();
    match pages.iter_mut().find(|other| other.hour == page.hour) {
        Some(part) => {
            take(part, page.clone());
        }
        None => pages.push(page.clone()),
    }
    let ledger = Ledger::of(pages, limit.window(page.hour));
    let mut compared = Vec::new();
    for statement in &ranked.statements {
        let is_large = |measure| ranked.share(statement, measure).is_some_and(|share| share.ratio() >= limit.share);
        for measure in work_share::measures().filter(|&measure| is_large(measure)) {
            compared.extend(limit.compare(&ledger, &statement.id, measure));
        }
    }
    ranked.compared = compared;
}

#[cfg(test)]
mod tests;
