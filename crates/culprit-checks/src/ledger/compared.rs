//! What the hours before say about the main statements of an hour.
use super::{
    HeavyHour, HoursBefore, Ledger, OlderAmounts, ReadInterval,
    contended::contended,
    growing::growing,
    heavy_hour::{finished_work, heavy_work, own_key},
    next_page_of,
    older::known,
    over_day::share_over_day,
    page_of, take,
};
use crate::{
    query_family::{
        call_pattern::{self, CountedHour},
        followed::{KnownStatements, follow, has_text},
        recorded::TEXT_RULES,
    },
    work_share::{
        self,
        incident::{HourIncident, ShownBy},
    },
};
use culprit_model::{
    Digest, NativeQueryIdentity, Result, TelemetryInterval, UtcInstant,
    cause::CauseSubject,
    ledger::{EarlierPages, HourPage, LedgerKey, OlderHours, Reading, UtcHour},
    workload::{
        family::{FamilyMember, FollowedAs, StatementFamily, StatementId},
        heavy::{FinishedHour, HeavyStatement, ReadPart},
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
        let Some(page) = page_of(read, interval, None)? else { continue };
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

/// What the ledger says about the statements of an interval and its hour.
#[derive(Debug, Default, PartialEq)]
pub struct ComparedHour {
    /// The ones that needed a large part of the hour, or have done so by now if it isn't over.
    pub heavy: Vec<HeavyStatement>,
    /// If the hour is over with this interval: what the ones had in the end that needed a large part of it before.
    pub finished: Vec<FinishedHour>,
}

/// `page` has the numbers of these statements. Afterwards both also say how each statement goes on from the hours before.
pub fn compare(ranked: &mut RankedStatements, page: &mut HourPage, saved: &EarlierPages) -> Result<ComparedHour> {
    let limit = HeavyHour::LIMIT;
    let is_same = |scope: &str, source: &str| *scope == page.scope && *source == page.source;
    let mut pages: Vec<_> = saved.hours.iter().filter(|other| is_same(&other.scope, &other.source)).cloned().collect();
    let older = saved.older.iter().filter(|other| is_same(&other.scope, &other.source) && other.epoch == page.epoch);
    let older: Vec<_> = older.collect();
    let not_listed = ranked.omitted.iter().flat_map(|rest| &rest.same_hash);
    // The page also has the largest ones without a text.
    let in_page = page.statements();
    let read = ranked.statements.iter().map(|statement| &statement.id).chain(not_listed).chain(in_page.keys());
    let read: Vec<_> = read.collect::<BTreeSet<_>>().into_iter().collect();
    page.follow(follow(&read, &known_before(&pages, &older)));
    let goes_on = ranked.statements.iter().filter_map(|statement| match page.followed_as(&statement.id) {
        FollowedAs::Statement { id } => Some((statement, id)),
        // Nobody knows which hours before were this one.
        FollowedAs::OneOfSeveral => None,
    });
    let goes_on: Vec<_> = goes_on.collect();
    let hour = match pages.iter().position(|other| other.hour == page.hour) {
        Some(at) => {
            let mut hour = pages.swap_remove(at);
            take(&mut hour, page.clone());
            hour
        }
        None => page.clone(),
    };
    let (is_whole, is_over) = (hour.covered.is_whole(), hour.is_over());
    let so_far = hour.covered.part_of(hour.hour).filter(|_| !is_over);
    let was_large = hour.large_so_far.iter().filter(|_| is_over);
    let was_large = was_large.filter_map(|key| hour.followed_key(key)?.subject.statement().cloned());
    let was_large: BTreeSet<_> = was_large.collect();
    pages.push(hour);
    let subjects = goes_on.iter().map(|(_, id)| id).chain(&was_large);
    let subjects = subjects.map(|id| CauseSubject::Statement { id: id.clone() });
    let subjects: BTreeSet<_> = subjects.chain([CauseSubject::Database]).collect();
    // A scope has one entry for each source and epoch.
    let older = older.first().map(|other| {
        let amounts = other.amounts.iter().filter(|(key, _)| subjects.contains(&key.subject));
        let amounts = amounts.map(|(key, amounts)| (key.clone(), amounts.clone())).collect();
        let (read, large_so_far, days) = (other.read.clone(), other.large_so_far.clone(), other.days.clone());
        OlderAmounts { amounts, read, large_so_far, days }
    });
    let ledger = Ledger::of(pages, limit.window(page.hour)).with_older(older.unwrap_or_default());
    let (mut compared, mut call_patterns, mut heavy) = (Vec::new(), Vec::new(), Vec::new());
    for (statement, id) in &goes_on {
        let is_large = |measure| {
            ranked.share(statement, measure).is_some_and(|share| share.ratio() >= limit.share)
                || limit.is_large_so_far(&ledger, id, measure)
        };
        for &measure in work_share::MEASURES.iter().filter(|&&measure| is_large(measure)) {
            let hours_before = limit.compare(&ledger, id, measure);
            compared.extend(hours_before.map(|one| ComparedStatement {
                statement: statement.id.clone(),
                over_day: share_over_day(&ledger, id, measure, statement.also_in_callers),
                ..one
            }));
        }
        call_patterns.extend(call_pattern_of(&ledger, statement, id)?);
        heavy.extend(heavy_statements(&ledger, statement, id, page.hour, so_far.clone()));
    }
    let finished = was_large.into_iter().map(|id| FinishedHour {
        work: finished_work(&ledger, &id),
        statement: id,
        text_rules: TEXT_RULES,
    });
    let finished = finished.filter(FinishedHour::is_valid).collect();
    if !is_whole {
        for (statement, id) in &goes_on {
            let large = heavy.iter().filter(|heavy| heavy.statement == *id).flat_map(|heavy| &heavy.work);
            let large = large.map(|work| own_key(&statement.id, work.measure));
            page.large_so_far.extend(large.filter(|key| page.entries.contains_key(key)));
        }
    }
    (ranked.compared, ranked.call_patterns) = (compared, call_patterns);
    let followed = ranked.statements.iter().map(|StatementFamily { id, .. }| (id.clone(), page.followed_as(id)));
    let followed = followed.filter(|(id, followed)| !followed.is(id));
    ranked.followed = followed.map(|(statement, followed)| FollowedStatement { statement, followed }).collect();
    let is_listed = |id: &StatementId| goes_on.iter().any(|(_, listed)| listed == id);
    ranked.contended = Some(contended(&ledger, |id| has_text(id) || is_listed(id)));
    ranked.growing = growing(&ledger, goes_on.iter().map(|(statement, id)| (&statement.id, id)));
    Ok(ComparedHour { heavy, finished })
}

fn known_before(hours: &[HourPage], older: &[&OlderHours]) -> KnownStatements {
    let mut hours: Vec<_> = hours.iter().collect();
    hours.sort_by_key(|page| Reverse(page.hour));
    let hours = hours.into_iter().flat_map(|page| known(page.text_rules, page.statements()));
    KnownStatements::of(hours.chain(older.iter().flat_map(|other| other.statements.clone())))
}

/// What it had too much of in the ledger's last hour. Each kind of incident is a trouble of its own: it starts and ends
/// alone, and other questions are asked about it.
fn heavy_statements(
    ledger: &Ledger,
    statement: &StatementFamily,
    goes_on_as: &StatementId,
    hour: UtcHour,
    so_far: Option<ReadPart>,
) -> Vec<HeavyStatement> {
    let Some(start) = hour.start() else { return Vec::new() };
    let heavy = HourIncident::all().map(|kind| HeavyStatement {
        statement: goes_on_as.clone(),
        text_rules: TEXT_RULES,
        hour: start.clone(),
        so_far: so_far.clone(),
        queries: match kind.shown_by {
            ShownBy::EveryRun => statement.members.iter().map(|member| member.query.clone()).collect(),
            ShownBy::FailedRuns => failed_queries(statement),
        },
        work: heavy_work(ledger, goes_on_as, kind),
    });
    heavy.filter(HeavyStatement::is_valid).collect()
}

/// The queries of which some runs failed in this interval, the one that failed most often first. An earlier part of the
/// hour can have all of them. Then this one has nothing to show.
fn failed_queries(statement: &StatementFamily) -> Vec<NativeQueryIdentity> {
    let failed =
        |member: &FamilyMember| -> f64 { member.periods.iter().filter_map(|period| period.work.failed_calls).sum() };
    let members = statement.members.iter().map(|member| (failed(member), &member.query));
    let mut members: Vec<_> = members.filter(|(failed, _)| *failed > 0.0).collect();
    members.sort_by(|(one, _), (other, _)| other.total_cmp(one));
    members.into_iter().map(|(_, query)| query.clone()).collect()
}

#[cfg(test)]
mod tests;
