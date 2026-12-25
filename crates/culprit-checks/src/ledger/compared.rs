//! What the hours before say about the main statements of an hour.
use super::{HeavyHour, HoursBefore, Ledger, ReadInterval, page_of, take};
use crate::{
    query_family::{
        call_pattern::{self, CountedHour},
        recorded::TEXT_RULES,
    },
    work_share,
};
use culprit_model::{
    Digest, Result, TelemetryInterval, UtcInstant,
    ledger::{HourPage, LedgerKey, Reading, UtcHour},
    workload::{
        family::StatementFamily,
        heavy::HeavyStatement,
        share::{CallPattern, RankedStatements},
    },
};
use std::collections::{BTreeMap, btree_map::Entry};

/// The hours that have to be known to compare an interval. The last one is its own hour, because another part of it can
/// have been read before.
pub fn hours_to_compare(interval: &TelemetryInterval) -> Option<HoursBefore> {
    let from = UtcInstant::parse(&interval.from).ok()?;
    Some(HeavyHour::LIMIT.window(UtcHour::containing(&from)))
}

/// Whether the queries of a statement ran equally often, hour after hour. An hour in which some runs weren't counted
/// says nothing about that.
pub(crate) fn call_pattern_of(ledger: &Ledger, statement: &StatementFamily) -> Result<Option<CallPattern>> {
    let key = LedgerKey::calls_of(statement.id.clone());
    // In an hour with other IDs, nobody knows which queries were this statement.
    let of_hour = |(hour, calls): (UtcHour, Reading)| {
        calls.exact().filter(|_| ledger.has_current_ids(hour)).map(|calls| (hour, calls.size()))
    };
    let mut counted = ledger.hours(&key).rev().map(of_hour).peekable();
    if counted.peek().is_none_or(Option::is_none) {
        return Ok(None);
    }
    let matching = |hour| ledger.matching_calls(&statement.id, hour);
    call_pattern::pattern(
        statement,
        counted.flatten().map(|(hour, calls)| CountedHour { calls, matching: matching(hour) }),
    )
}

/// The hours of intervals that were all read from one source, the oldest interval first. An hour of which they only have
/// a part isn't in it.
pub(crate) fn of_window(intervals: &[RankedStatements]) -> Result<Ledger> {
    let mut pages = BTreeMap::<UtcHour, HourPage>::new();
    for interval in intervals {
        let Some(TelemetryInterval { native_id, until, .. }) = interval.whole.first().map(|period| &period.interval)
        else {
            continue;
        };
        let Ok(read_at) = UtcInstant::parse(until) else { continue };
        let input = Digest::sha256(native_id.as_bytes());
        let read = ReadInterval { scope: String::new(), source: String::new(), read_at, input };
        let Some(page) = page_of(read, interval)? else { continue };
        match pages.entry(page.hour) {
            Entry::Occupied(mut hour) => {
                take(hour.get_mut(), page);
            }
            Entry::Vacant(hour) => {
                hour.insert(page);
            }
        }
    }
    pages.retain(|_, page| page.is_whole());
    let hours = pages.first_key_value().zip(pages.last_key_value()).map(|((first, _), (last, _))| HoursBefore {
        before: last.earlier(-1),
        hours: u16::try_from(last.0 - first.0 + 1).unwrap_or(u16::MAX),
    });
    Ok(Ledger::of(pages.into_values(), hours.unwrap_or(HoursBefore { before: UtcHour(0), hours: 0 })))
}

/// `page` has the numbers of these statements. `saved` is what was read before, also about other histories. The result
/// has the statements that needed a large part of the hour.
pub fn compare(ranked: &mut RankedStatements, page: &HourPage, saved: &[HourPage]) -> Result<Vec<HeavyStatement>> {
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
    let (mut compared, mut call_patterns, mut heavy) = (Vec::new(), Vec::new(), Vec::new());
    for statement in &ranked.statements {
        let is_large = |measure| ranked.share(statement, measure).is_some_and(|share| share.ratio() >= limit.share);
        for &measure in work_share::MEASURES.iter().filter(|&&measure| is_large(measure)) {
            compared.extend(limit.compare(&ledger, &statement.id, measure));
        }
        call_patterns.extend(call_pattern_of(&ledger, statement)?);
        heavy.extend(heavy_statement(&ledger, statement, page.hour));
    }
    (ranked.compared, ranked.call_patterns) = (compared, call_patterns);
    Ok(heavy)
}

/// `None` if none of its work was a large part of the ledger's last hour.
fn heavy_statement(ledger: &Ledger, statement: &StatementFamily, hour: UtcHour) -> Option<HeavyStatement> {
    let heavy = HeavyStatement {
        statement: statement.id.clone(),
        text_rules: TEXT_RULES,
        hour: hour.start()?,
        queries: statement.members.iter().map(|member| member.query.clone()).collect(),
        work: HeavyHour::LIMIT.heavy_work(ledger, &statement.id),
    };
    heavy.is_valid().then_some(heavy)
}

#[cfg(test)]
mod tests;
