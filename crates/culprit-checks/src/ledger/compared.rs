//! What the hours before say about the main statements of an hour.
use super::{
    HeavyHour, HoursBefore, Ledger, OlderAmounts, ReadInterval, next_page_of, older::known, over_day::share_over_day,
    page_of, take,
};
use crate::{
    query_family::{
        call_pattern::{self, CountedHour},
        followed::{KnownStatements, follow},
        recorded::TEXT_RULES,
    },
    work_share,
};
use culprit_model::{
    Digest, Result, TelemetryInterval, UtcInstant,
    cause::CauseSubject,
    ledger::{EarlierPages, HourPage, LedgerKey, OlderHours, Reading, UtcHour},
    workload::{
        family::{FollowedAs, StatementFamily, StatementId},
        heavy::HeavyStatement,
        share::{CallPattern, ComparedStatement, FollowedStatement, RankedStatements},
    },
};
use culprit_protocol::{IntervalRecording, QueryIdGeneration};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
};

/// Whether the queries of a statement ran equally often, hour after hour. An hour in which some runs weren't counted
/// says nothing about that. `goes_on_as` is the ID that the ledger knows it by.
pub(crate) fn call_pattern_of(
    ledger: &Ledger,
    statement: &StatementFamily,
    goes_on_as: &StatementId,
) -> Result<Option<CallPattern>> {
    let key = LedgerKey::calls_of(goes_on_as.clone());
    // In an hour with other IDs or without its text, nobody knows which queries were this statement.
    let of_hour = |(hour, calls): (UtcHour, Reading)| {
        let is_certain = ledger.has_current_ids(hour) && ledger.has_text(goes_on_as, hour);
        calls.exact().filter(|_| is_certain).map(|calls| (hour, calls.size()))
    };
    let mut counted = ledger.hours(&key).rev().map(of_hour).peekable();
    if counted.peek().is_none_or(Option::is_none) {
        return Ok(None);
    }
    let matching = |hour| ledger.matching_calls(goes_on_as, hour);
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
        // They're all from one read, so a query has the same ID in each of them.
        // If the source began late in an hour, that's the same for all of them.
        let (query_ids, recording) = (QueryIdGeneration::InTarget, IntervalRecording::Throughout);
        let read = ReadInterval { scope: String::new(), source: String::new(), query_ids, recording, read_at, input };
        let Some(page) = page_of(read, interval)? else { continue };
        let next = interval.whole.first().and_then(|period| next_page_of(&page, &period.interval));
        for page in [page].into_iter().chain(next) {
            match pages.entry(page.hour) {
                Entry::Occupied(mut hour) => {
                    take(hour.get_mut(), page);
                }
                Entry::Vacant(hour) => {
                    hour.insert(page);
                }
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

/// `page` has the numbers of these statements. Afterwards both also say how each statement goes on from the hours before.
/// The result has the statements that needed a large part of the hour.
pub fn compare(
    ranked: &mut RankedStatements,
    page: &mut HourPage,
    saved: &EarlierPages,
) -> Result<Vec<HeavyStatement>> {
    let limit = HeavyHour::LIMIT;
    let is_same = |scope: &str, source: &str| *scope == page.scope && *source == page.source;
    let mut pages: Vec<_> = saved.hours.iter().filter(|other| is_same(&other.scope, &other.source)).cloned().collect();
    let older = saved.older.iter().filter(|other| is_same(&other.scope, &other.source) && other.epoch == page.epoch);
    let older: Vec<_> = older.collect();
    let not_listed = ranked.omitted.iter().flat_map(|rest| &rest.same_hash);
    let read: Vec<_> = ranked.statements.iter().map(|statement| &statement.id).chain(not_listed).collect();
    page.follow(follow(&read, &known_before(&pages, &older)));
    let goes_on = ranked.statements.iter().filter_map(|statement| match page.followed_as(&statement.id) {
        FollowedAs::Statement { id } => Some((statement, id)),
        // Nobody knows which hours before were this one.
        FollowedAs::OneOfSeveral => None,
    });
    let goes_on: Vec<_> = goes_on.collect();
    let subjects = goes_on.iter().map(|(_, id)| CauseSubject::Statement { id: id.clone() });
    let subjects: BTreeSet<_> = subjects.chain([CauseSubject::Database]).collect();
    // A scope has one entry for each source and epoch.
    let older = older.first().map(|other| {
        let amounts = other.amounts.iter().filter(|(key, _)| subjects.contains(&key.subject));
        let amounts = amounts.map(|(key, amounts)| (key.clone(), amounts.clone())).collect();
        OlderAmounts { amounts, read: other.read.clone() }
    });
    match pages.iter_mut().find(|other| other.hour == page.hour) {
        Some(part) => {
            take(part, page.clone());
        }
        None => pages.push(page.clone()),
    }
    let ledger = Ledger::of(pages, limit.window(page.hour)).with_older(older.unwrap_or_default());
    let (mut compared, mut call_patterns, mut heavy) = (Vec::new(), Vec::new(), Vec::new());
    for (statement, id) in &goes_on {
        let is_large = |measure| ranked.share(statement, measure).is_some_and(|share| share.ratio() >= limit.share);
        for &measure in work_share::MEASURES.iter().filter(|&&measure| is_large(measure)) {
            let hours_before = limit.compare(&ledger, id, measure);
            compared.extend(hours_before.map(|one| ComparedStatement {
                statement: statement.id.clone(),
                over_day: share_over_day(&ledger, id, measure, statement.also_in_callers),
                ..one
            }));
        }
        call_patterns.extend(call_pattern_of(&ledger, statement, id)?);
        heavy.extend(heavy_statement(&ledger, statement, id, page.hour));
    }
    (ranked.compared, ranked.call_patterns) = (compared, call_patterns);
    let followed = ranked.statements.iter().map(|StatementFamily { id, .. }| (id.clone(), page.followed_as(id)));
    let followed = followed.filter(|(id, followed)| !followed.is(id));
    ranked.followed = followed.map(|(statement, followed)| FollowedStatement { statement, followed }).collect();
    Ok(heavy)
}

fn known_before(hours: &[HourPage], older: &[&OlderHours]) -> KnownStatements {
    let mut hours: Vec<_> = hours.iter().collect();
    hours.sort_by_key(|page| Reverse(page.hour));
    let hours = hours.into_iter().flat_map(|page| known(page.text_rules, page.statements()));
    KnownStatements::of(hours.chain(older.iter().flat_map(|other| other.statements.clone())))
}

/// `None` if none of its work was a large part of the ledger's last hour.
fn heavy_statement(
    ledger: &Ledger,
    statement: &StatementFamily,
    goes_on_as: &StatementId,
    hour: UtcHour,
) -> Option<HeavyStatement> {
    let heavy = HeavyStatement {
        statement: goes_on_as.clone(),
        text_rules: TEXT_RULES,
        hour: hour.start()?,
        queries: statement.members.iter().map(|member| member.query.clone()).collect(),
        work: HeavyHour::LIMIT.heavy_work(ledger, goes_on_as),
    };
    heavy.is_valid().then_some(heavy)
}

#[cfg(test)]
mod tests;
