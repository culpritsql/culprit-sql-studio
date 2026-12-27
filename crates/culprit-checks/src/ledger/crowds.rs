//! In how many hours of a day many sessions waited for the same thing at once.
//!
//! A poll sees one moment. Only a moment with many sessions is kept, so an hour without one isn't known to be quiet.
use super::{
    HoursBefore, Ledger, ReadInterval,
    again::{self, HOURS, SeenIn, with_saved},
};
use crate::cause::Places;
use culprit_model::{
    Result, UtcInstant,
    cause::CauseSubject,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, Reading, UtcHour},
    wait_resources::{RepeatedWait, SharedThing},
};
use std::collections::BTreeMap;

/// Raise it when the number means something else than before, so that nobody compares the two.
const WAITING_AT_ONCE: &str = "waiting-at-once-1";

/// What many sessions waited for at one moment.
#[derive(Clone, Debug, PartialEq)]
pub struct SeenCrowd {
    pub thing: SharedThing,
    pub sessions: u32,
    /// How many of them each application had.
    pub applications: BTreeMap<String, u32>,
}

/// What one poll adds.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SeenCrowds {
    /// To be saved for later polls.
    pub pages: Vec<HourPage>,
    /// Only what no poll saw before in the same hour, so that one hour says it once.
    pub new_hours: Vec<RepeatedWait>,
}

pub fn hours_for_crowds(at: &UtcInstant) -> HoursBefore {
    again::hours_until(at)
}

/// `server` is the telemetry ID of the server that the database runs on, if it's known. `started` names its last start,
/// after which a page can have another meaning. `saved` is what earlier polls saw, also those of other databases that
/// share the same things.
pub fn see_crowds(
    read: &ReadInterval,
    server: Option<&str>,
    at: &UtcInstant,
    started: Option<&str>,
    crowds: &[SeenCrowd],
    saved: &[HourPage],
) -> Result<SeenCrowds> {
    let places = Places { own: &read.scope, server };
    let mut scopes = BTreeMap::<&str, Vec<&SeenCrowd>>::new();
    for crowd in crowds {
        scopes.entry(places.of(crowd.thing.of_the_server)).or_default().push(crowd);
    }
    let mut seen = SeenCrowds::default();
    for (scope, crowds) in scopes {
        let page = page(read, scope, at, started, &crowds)?;
        seen.new_hours.extend(new_hours(&page, at, &crowds, saved));
        seen.pages.push(page);
    }
    Ok(seen)
}

fn page(
    read: &ReadInterval,
    scope: &str,
    at: &UtcInstant,
    started: Option<&str>,
    crowds: &[&SeenCrowd],
) -> Result<HourPage> {
    let hour = UtcHour::containing(at);
    let second = hour.second_of(at);
    let seen = SeenIn {
        scope,
        hour,
        covered: Covered::part(second, second + 1)?,
        epoch: format!("{WAITING_AT_ONCE}/{}", started.unwrap_or("unknown")),
    };
    let entries = crowds.iter().flat_map(|crowd| entries(crowd)).collect();
    Ok(again::page(read, seen, entries, BTreeMap::new()))
}

fn new_hours(page: &HourPage, at: &UtcInstant, crowds: &[&SeenCrowd], saved: &[HourPage]) -> Vec<RepeatedWait> {
    let was_seen = |crowd: &&&SeenCrowd| saved.iter().any(|earlier| is_before(earlier, page, &crowd.thing.subject));
    let new = crowds.iter().filter(|crowd| !was_seen(crowd)).map(|crowd| &crowd.thing);
    let ledger = Ledger::of(with_saved(page, saved), hours_for_crowds(at));
    new.filter_map(|thing| hours_with(&ledger, thing)).collect()
}

fn entries(crowd: &SeenCrowd) -> Vec<(LedgerKey, LedgerValue)> {
    let entry = |by, sessions: u32| {
        let key = LedgerKey { subject: crowd.thing.subject.clone(), by, measure: LedgerMeasure::WaitingAtOnce };
        (key, LedgerValue::Highest { value: f64::from(sessions) })
    };
    let of =
        |(name, &sessions): (&String, &u32)| entry(Some(CauseSubject::Application { name: name.clone() }), sessions);
    std::iter::once(entry(None, crowd.sessions)).chain(crowd.applications.iter().map(of)).collect()
}

/// Whether an earlier moment of the same hour had it. The same poll can be judged twice.
fn is_before(earlier: &HourPage, page: &HourPage, thing: &CauseSubject) -> bool {
    let starts = |page: &HourPage| page.covered.parts().first().map(|&(from, _)| from);
    (&earlier.scope, &earlier.epoch, earlier.hour) == (&page.scope, &page.epoch, page.hour)
        && earlier.entries.keys().any(|key| key.subject == *thing)
        && starts(earlier).zip(starts(page)).is_some_and(|(earlier, now)| earlier < now)
}

fn hours_with(ledger: &Ledger, thing: &SharedThing) -> Option<RepeatedWait> {
    let read = |by: Option<CauseSubject>| {
        let key = LedgerKey { subject: thing.subject.clone(), by, measure: LedgerMeasure::WaitingAtOnce };
        let seen =
            |(hour, reading): (UtcHour, Reading)| Some((hour, reading.proven()?)).filter(|(_, most)| *most > 0.0);
        ledger.hours(&key).filter_map(seen).collect::<BTreeMap<_, _>>()
    };
    let all = read(None);
    let keys = ledger.keys(LedgerMeasure::WaitingAtOnce);
    let applications = keys.iter().filter(|key| key.subject == thing.subject).filter_map(|key| match &key.by {
        Some(by @ CauseSubject::Application { name }) => Some((name, by)),
        _ => None,
    });
    let led = applications.map(|(name, by)| {
        let own = read(Some(by.clone()));
        (name, all.iter().filter(|(hour, most)| own.get(hour).is_some_and(|own| own * 2.0 > **most)).count())
    });
    let mostly = led.max_by_key(|(_, hours)| *hours).filter(|(_, hours)| hours * 2 > all.len());
    Some(RepeatedWait {
        thing: thing.clone(),
        hours: u16::try_from(all.len()).ok()?,
        of: HOURS,
        most_at_once: all.values().copied().fold(0.0, f64::max) as u32,
        mostly: mostly.and_then(|(name, hours)| Some((name.clone(), u16::try_from(hours).ok()?))),
    })
}

#[cfg(test)]
mod tests;
