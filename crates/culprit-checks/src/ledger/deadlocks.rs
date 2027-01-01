//! How often the same deadlock came back in a day. Two are the same if they have the same pattern and the same tables.
//!
//! One read shows a few minutes, so the hours before it say how often. The same event can be read twice, and the server and
//! the collector can both have recorded it. It counts once.
use super::{
    HoursBefore, ReadInterval,
    again::{self, HOURS, SeenIn, events_until, with_saved},
};
use culprit_model::{
    Digest, Error, Result, UtcInstant,
    cause::CauseSubject,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, SeenEvent, SeenEvents, UtcHour},
    plan::deadlock::{Deadlock, DeadlockGroup, RepeatedDeadlock},
    t,
};
use std::collections::{BTreeMap, BTreeSet};

/// Raise it when two of them are the same by another rule than before. A restart of the server changes nothing.
const DEADLOCKS: &str = "deadlocks-1";

/// A finding links the newest ones. All of them count.
const MOST_INCIDENTS: usize = 20;

/// One that was just read.
pub struct ReadDeadlock<'a> {
    pub graph: &'a Deadlock,
    /// The ID of the incident that tells it. `None` where a deadlock opens none.
    pub incident: Option<Digest>,
}

/// What one read adds.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SeenDeadlocks {
    /// To be saved for later reads.
    pub pages: Vec<HourPage>,
    pub repeated: Vec<RepeatedDeadlock>,
}

/// The hours that a read of these deadlocks is compared with. `None` if there are none.
pub fn hours_for_deadlocks<'a>(at: impl IntoIterator<Item = &'a UtcInstant>) -> Option<HoursBefore> {
    let (first, last) = at.into_iter().fold(None, |known: Option<(&UtcInstant, &UtcInstant)>, at| {
        Some(known.map_or((at, at), |(first, last)| (first.min(at), last.max(at))))
    })?;
    let until = again::hours_until(last);
    // The day of the first one began at the same minute of an earlier hour.
    let more = until.before.0 - UtcHour::containing(first).0;
    Some(HoursBefore { hours: u16::try_from(more + i64::from(HOURS)).unwrap_or(u16::MAX), ..until })
}

/// `saved` is what earlier reads saw. A deadlock without a time counts for no day.
pub fn see_deadlocks(read: &ReadInterval, deadlocks: &[ReadDeadlock<'_>], saved: &[HourPage]) -> Result<SeenDeadlocks> {
    let mut hours = BTreeMap::<UtcHour, SeenHour>::new();
    let mut newest = BTreeMap::<DeadlockGroup, UtcInstant>::new();
    let mut alike = BTreeMap::<(i64, Vec<&str>), u32>::new();
    for deadlock in deadlocks {
        let Some(at) = deadlock.graph.at.as_deref() else { continue };
        let (at, group) = (UtcInstant::parse(at)?, deadlock.graph.group());
        let last = newest.entry(group.clone()).or_insert_with(|| at.clone());
        if at > *last {
            last.clone_from(&at);
        }
        // Every record of a deadlock has its sessions, and its time to the millisecond. If one read has two such
        // records, they are two deadlocks.
        let alike = alike.entry((at.millis(), sessions(deadlock.graph))).and_modify(|nth| *nth += 1).or_default();
        let name = Digest::json(&(DEADLOCKS, at.millis(), sessions(deadlock.graph), alike)).map_err(|_| invalid())?;
        let event = SeenEvent { at, incident: deadlock.incident.clone() };
        hours.entry(UtcHour::containing(&event.at)).or_default().add(group, deadlock.graph, name, event)?;
    }
    let page = |(hour, seen): (UtcHour, SeenHour)| {
        let place = SeenIn { scope: &read.scope, hour, covered: seen.covered, epoch: DEADLOCKS.into() };
        again::page(read, place, seen.entries, seen.events)
    };
    let pages: Vec<_> = hours.into_iter().map(page).collect();
    let mut known: Vec<_> = saved.iter().filter(|page| page.scope == read.scope).cloned().collect();
    for page in &pages {
        known = with_saved(page, &known);
    }
    let repeated = newest.into_iter().map(|(group, until)| {
        let events = until_then(&known, &group, &until);
        // Several deadlocks can have one incident, if the server wrote one report about them.
        let mut told = BTreeSet::new();
        let incidents = events.iter().filter_map(|event| event.incident.clone());
        let incidents = incidents.filter(|incident| told.insert(incident.clone()));
        let own = deadlocks.iter().filter(|deadlock| group.contains(deadlock.graph));
        RepeatedDeadlock {
            times: count(&events),
            hours: HOURS.into(),
            incidents: incidents.take(MOST_INCIDENTS).collect(),
            all_told: own.map(|deadlock| &deadlock.incident).all(Option::is_some),
            group,
        }
    });
    Ok(SeenDeadlocks { repeated: repeated.collect(), pages })
}

/// How often it came back in the day until then. `pages` are those of the same database or server.
pub fn times_until(pages: &[HourPage], group: &DeadlockGroup, until: &UtcInstant) -> u32 {
    count(&until_then(pages, group, until))
}

fn until_then<'a>(pages: &'a [HourPage], group: &DeadlockGroup, until: &UtcInstant) -> Vec<&'a SeenEvent> {
    let comparable = pages.iter().filter(|page| page.epoch == DEADLOCKS);
    events_until(comparable, &CauseSubject::Deadlock { group: group.clone() }, until)
}

fn count(events: &[&SeenEvent]) -> u32 {
    u32::try_from(events.len()).unwrap_or(u32::MAX)
}

#[derive(Default)]
struct SeenHour {
    covered: Covered,
    entries: BTreeMap<LedgerKey, LedgerValue>,
    events: SeenEvents,
}

impl SeenHour {
    fn add(&mut self, group: DeadlockGroup, graph: &Deadlock, name: Digest, event: SeenEvent) -> Result<()> {
        let second = UtcHour::containing(&event.at).second_of(&event.at);
        self.covered.add(&Covered::part(second, second + 1)?);
        let subject = CauseSubject::Deadlock { group };
        // Each of its sessions waited for the next one.
        let sessions = LedgerValue::Highest { value: graph.processes.len() as f64 };
        let key = LedgerKey { subject: subject.clone(), by: None, measure: LedgerMeasure::WaitingAtOnce };
        let most = self.entries.entry(key).or_insert(sessions);
        if sessions.size() > most.size() {
            *most = sessions;
        }
        self.events.entry(subject).or_default().insert(name, event);
        Ok(())
    }
}

fn sessions(graph: &Deadlock) -> Vec<&str> {
    let named = graph.processes.iter().map(|process| process.session.as_ref().unwrap_or(&process.id).as_str());
    let mut sessions: Vec<_> = named.collect();
    sessions.sort_unstable();
    sessions
}

fn invalid() -> Error {
    Error::internal(t!("collection.invalid_source"))
}

#[cfg(test)]
mod tests;
