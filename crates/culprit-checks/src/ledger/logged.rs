//! What a report adds to the hours of its statements, for a server that has a log of them. Each report reads the last
//! minutes of the log, so it has some parts of an hour that the one before it had too. None of them may count twice.
use super::ranked::{PartOfHour, part_of_hour};
use culprit_model::{
    NativeValue, TelemetryInterval,
    ledger::{EarlierPages, HourPage},
    workload::{
        family::{RecordedInterval, RecordedPeriod, RecordedQuery, RecordedWork},
        share::OmittedStatements,
    },
};
use culprit_protocol::saved_scan::{LoggedPart, LoggedWork};
use std::collections::BTreeMap;

/// The parts that nobody has read before, as one interval. Only those of one hour, the older one, because the next report
/// has the first part of the new hour again. `None` if there's nothing new.
pub fn not_read_before<'a>(
    logged: &'a LoggedWork,
    saved: Option<&EarlierPages>,
    [scope, source]: [&str; 2],
) -> Option<RecordedInterval<'a>> {
    let saved = saved.iter().flat_map(|saved| &saved.hours);
    let pages: Vec<_> = saved.filter(|page| page.scope == scope && page.source == source).collect();
    let is_new = |own: &PartOfHour| {
        !pages.iter().any(|page: &&HourPage| page.hour == own.hour && page.covered.overlaps(&own.covered))
    };
    let parts = logged.parts.iter().filter_map(|part| Some((part, part_of_hour(&part.interval)?)));
    let mut new = parts.skip_while(|(_, own)| !is_new(own)).peekable();
    let hour = new.peek()?.1.hour;
    let new: Vec<_> = new.take_while(|(_, own)| own.hour == hour && is_new(own)).map(|(part, _)| part).collect();
    together(logged, &new)
}

/// Every part of a report, as one interval. `None` if it has none.
pub fn whole_report(logged: &LoggedWork) -> Option<RecordedInterval<'_>> {
    together(logged, &logged.parts.iter().collect::<Vec<_>>())
}

fn together<'a>(logged: &'a LoggedWork, parts: &[&LoggedPart]) -> Option<RecordedInterval<'a>> {
    static NOTHING: BTreeMap<String, NativeValue> = BTreeMap::new();
    let (first, last) = parts.first().zip(parts.last())?;
    let (from, until) = (first.interval.from.clone(), last.interval.until.clone());
    let interval = TelemetryInterval { native_id: format!("{from}/{until}"), from, until };
    let mut others = OmittedStatements::nothing();
    for part in parts {
        // Nobody knows how many of them are the same in each part.
        others.statements = others.statements.max(part.others);
        others.work.add(&part.work_of_others);
    }
    others.highest = others.work.clone();
    let mut whole = others.work.clone();
    let queries = logged.statements.iter().enumerate().map(|(at, statement)| {
        let mut work = RecordedWork::nothing();
        parts.iter().filter_map(|part| part.listed.get(at)).for_each(|own| work.add(own));
        whole.add(&work);
        let text = statement.sql.whole_text();
        RecordedQuery { query: &statement.identity, context: &NOTHING, text, plans: Vec::new(), work }
    });
    let queries = queries.collect();
    let unlisted = (others.statements > 0).then_some(others);
    Some(RecordedInterval { whole: RecordedPeriod::one(interval, whole), queries, undescribed: Vec::new(), unlisted })
}

#[cfg(test)]
mod tests;
