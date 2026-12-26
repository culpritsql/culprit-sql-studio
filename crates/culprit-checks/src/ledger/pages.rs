//! How the parts of an hour become one page, so that nothing counts twice.
use super::{
    HeavyHour, plans,
    room::{keep_largest, leave_out},
};
use culprit_model::{
    Digest,
    cause::CauseSubject,
    ledger::{BusiestHours, Combined, DayPage, HourPage, HoursOfDay, LedgerKey, LedgerMeasure, LedgerValue, LeftOut},
    workload::{
        family::{FollowedAs, StatementId, WorkExtent},
        share::{MAX_RANKED_STATEMENTS, WorkMeasure},
    },
};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

/// How many of those who caused a number are kept.
const MOST_CAUSES: usize = 3;

/// Of an hour that is over: as many statements as one list has, and the database itself. Each part of the hour can bring
/// others.
const MOST_WORKERS: usize = MAX_RANKED_STATEMENTS + 1;

/// What became of a new part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// It's about another part of the hour.
    Added,
    /// It says everything that the page said, and it was read later.
    Replaced,
    /// The page has it already, or something newer.
    Unchanged,
    /// It's about a part that the page has and about one that it doesn't have, so nobody can say what it adds.
    Skipped,
}

/// Both are about the same hour, source and scope.
pub fn take(page: &mut HourPage, part: HourPage) -> Taken {
    let later = part.read_at > page.read_at;
    if part.input == page.input {
        return Taken::Unchanged;
    }
    if part.epoch == page.epoch && !(page.events.is_empty() && part.events.is_empty()) {
        return add_events(page, part, later);
    }
    if part.epoch != page.epoch || part.covered.contains(&page.covered) {
        if !later {
            return Taken::Unchanged;
        }
        *page = part;
        keep_main_causes(&mut page.entries);
        return Taken::Replaced;
    }
    if page.covered.contains(&part.covered) {
        return Taken::Unchanged;
    }
    if page.covered.overlaps(&part.covered) {
        page.skipped = true;
        return Taken::Skipped;
    }
    add(page, part, later);
    // While the hour goes on, each of them can still become one of the main ones.
    if page.is_over() && page.measured.iter().any(|measure| matches!(measure, LedgerMeasure::Work(_))) {
        keep_largest(page, MOST_WORKERS);
    }
    Taken::Added
}

/// Each event has a name, so nobody has to know which part of the hour somebody has read before.
fn add_events(page: &mut HourPage, part: HourPage, later: bool) -> Taken {
    let mut has_changed = false;
    for (key, value) in part.entries {
        let known = page.entries.get(&key).copied();
        let both = known.map_or(value, |known| combine(known, value, later));
        has_changed |= known != Some(both);
        page.entries.insert(key, both);
    }
    for (subject, events) in part.events {
        let known = page.events.entry(subject).or_default();
        for (id, event) in events {
            match known.entry(id) {
                Entry::Vacant(place) => {
                    place.insert(event);
                    has_changed = true;
                }
                // The incident goes on under the name that it got first.
                Entry::Occupied(mut known) if known.get().incident.is_none() && event.incident.is_some() => {
                    known.insert(event);
                    has_changed = true;
                }
                Entry::Occupied(_) => {}
            }
        }
    }
    if !has_changed {
        return Taken::Unchanged;
    }
    page.covered.add(&part.covered);
    page.skipped |= part.skipped;
    if later {
        (page.read_at, page.input) = (part.read_at, part.input);
    }
    Taken::Added
}

fn add(page: &mut HourPage, part: HourPage, later: bool) {
    page.matching_calls = matching_in_both(page, &part);
    plans::join(&mut page.plans, part.plans.clone());
    let followed = followed_in_both(page, &part);
    let partly_listed = merge((&mut page.entries, &mut page.left_out), (part.entries, part.left_out), later);
    page.partly_listed.extend(partly_listed.into_iter().chain(part.partly_listed));
    page.large_so_far.extend(part.large_so_far);
    page.follow(followed);
    // What only one of them measured isn't known for both.
    page.measured = page.measured.intersection(&part.measured).copied().collect();
    page.entries.retain(|key, _| page.measured.contains(&key.measure));
    page.left_out.retain(|measure, _| page.measured.contains(measure));
    page.partly_listed.retain(|key| page.measured.contains(&key.measure));
    page.large_so_far.retain(|key| page.measured.contains(&key.measure));
    keep_counted_matches(page);
    page.covered.add(&part.covered);
    page.skipped |= part.skipped;
    page.text_rules = page.text_rules.filter(|_| page.text_rules == part.text_rules);
    if later {
        (page.read_at, page.input) = (part.read_at, part.input);
    }
}

/// A query has to match the others in each part in which the statement ran.
fn matching_in_both(page: &HourPage, part: &HourPage) -> BTreeMap<StatementId, BTreeMap<Digest, f64>> {
    let ran = |page: &HourPage, id: &StatementId| {
        page.left_out.contains_key(&CALLS) || page.entries.contains_key(&LedgerKey::calls_of(id.clone()))
    };
    let mut both = BTreeMap::new();
    for (one, other) in [(page, part), (part, page)] {
        for (id, queries) in &one.matching_calls {
            let matching = match other.matching_calls.get(id) {
                Some(others) => {
                    let sum = |(query, own): (&Digest, &f64)| Some((query.clone(), own + others.get(query)?));
                    queries.iter().filter_map(sum).collect()
                }
                None if ran(other, id) => BTreeMap::new(),
                None => queries.clone(),
            };
            both.insert(id.clone(), matching);
        }
    }
    both.retain(|_, queries| !queries.is_empty());
    both
}

/// If the parts disagree about a statement, nobody knows whose work the sum of both is.
fn followed_in_both(page: &HourPage, part: &HourPage) -> BTreeMap<StatementId, FollowedAs> {
    let mut both = page.statements();
    for (id, followed) in part.statements() {
        match both.entry(id) {
            Entry::Vacant(place) => {
                place.insert(followed);
            }
            Entry::Occupied(mut known) if *known.get() != followed => {
                known.insert(FollowedAs::OneOfSeveral);
            }
            Entry::Occupied(_) => {}
        }
    }
    both
}

const CALLS: LedgerMeasure = LedgerMeasure::Work(WorkMeasure::Calls);

/// Without the number of its runs, nobody can use what matched.
pub(super) fn keep_counted_matches(page: &mut HourPage) {
    let entries = &page.entries;
    page.matching_calls.retain(|id, _| entries.contains_key(&LedgerKey::calls_of(id.clone())));
}

/// The day of these hours, which are all from one source. Numbers from before something started over don't count. A
/// statement has the ID under which it goes on, because a day doesn't keep who was who in each hour.
pub fn day(hours: impl IntoIterator<Item = HourPage>) -> Option<DayPage> {
    let mut hours: Vec<_> = hours.into_iter().collect();
    hours.sort_by_key(|page| page.hour);
    let last = hours.last()?;
    let mut day = DayPage {
        scope: last.scope.clone(),
        source: last.source.clone(),
        day: last.hour.in_day().0,
        epoch: last.epoch.clone(),
        text_rules: last.text_rules,
        measured: BTreeMap::new(),
        entries: BTreeMap::new(),
        busiest: BTreeMap::new(),
        left_out: BTreeMap::new(),
        followed: BTreeMap::new(),
    };
    let mut followed = BTreeMap::new();
    let mut amounts = BTreeMap::<LedgerKey, Vec<(u32, f64)>>::new();
    for page in hours {
        let (of_day, hour) = page.hour.in_day();
        if of_day != day.day || page.epoch != day.epoch {
            continue;
        }
        day.text_rules = day.text_rules.filter(|_| day.text_rules == page.text_rules);
        for measure in &page.measured {
            let read = day.measured.entry(*measure).or_default();
            if page.is_whole() {
                read.insert(hour);
            }
        }
        let (entries, mut left_out) = (followed_entries(&page), page.left_out.clone());
        // It can be work of several statements, so it's of none of them.
        for (key, &value) in page.entries.iter().filter(|(key, _)| key.by.is_none()) {
            if page.followed_key(key).is_none() {
                leave_out(&mut left_out, key, value);
            }
        }
        for (key, value) in entries.iter().filter(|(key, _)| key.has_busiest_hours()) {
            amounts.entry(key.clone()).or_default().push((hour, value.size()));
        }
        followed.extend(page.statements());
        for key in merge((&mut day.entries, &mut day.left_out), (entries, left_out), true) {
            day.entries.get_mut(&key).into_iter().for_each(at_least);
        }
    }
    day.follow(followed);
    day.busiest = amounts.into_iter().map(|(key, amounts)| (key, busiest(&amounts))).collect();
    Some(day)
}

/// The numbers of an hour under the IDs with which their statements go on. The parts of an hour can have had different
/// names for a statement. Its number is then the sum of both, and neither of them alone says how high the hour was.
pub(super) fn followed_entries(page: &HourPage) -> BTreeMap<LedgerKey, LedgerValue> {
    let mut entries = BTreeMap::new();
    for (key, &(mut value)) in &page.entries {
        if page.partly_listed.contains(key) {
            at_least(&mut value);
        }
        if let Some(followed) = page.followed_key(key) {
            entries.entry(followed).and_modify(|known| *known = combine(*known, value, true)).or_insert(value);
        }
    }
    entries
}

fn busiest(amounts: &[(u32, f64)]) -> BusiestHours {
    let highest = amounts.iter().map(|(_, amount)| *amount).fold(0.0, f64::max);
    let mut hours = HoursOfDay::default();
    for (hour, _) in amounts.iter().filter(|(_, amount)| HeavyHour::LIMIT.growth.is_like(highest, *amount)) {
        hours.insert(*hour);
    }
    BusiestHours { amount: highest, hours }
}

type Numbers = (BTreeMap<LedgerKey, LedgerValue>, BTreeMap<LedgerMeasure, LeftOut>);

/// The result are the sums that only one of the two names, although the other one left some out.
fn merge(
    (entries, left_out): (&mut BTreeMap<LedgerKey, LedgerValue>, &mut BTreeMap<LedgerMeasure, LeftOut>),
    (new, new_left_out): Numbers,
    later: bool,
) -> BTreeSet<LedgerKey> {
    // Where only one part names a subject, the other one can have left it out. Only of a part that has the number
    // itself can those who caused it be missing.
    let doubtful = |others: &BTreeMap<LedgerKey, LedgerValue>, left_out: &BTreeMap<_, _>, key: &LedgerKey| {
        left_out.contains_key(&key.measure)
            || key.by.is_some() && others.contains_key(&LedgerKey { by: None, ..key.clone() })
    };
    let mut partly_listed = BTreeSet::new();
    let mut mark = |key: &LedgerKey, value: &mut LedgerValue| {
        // How much was left out of those who caused a number is only known of all of them together.
        if key.by.is_some() {
            at_least(value);
        } else if value.combined() == Combined::Sum {
            partly_listed.insert(key.clone());
        }
    };
    for (key, value) in entries.iter_mut() {
        if !new.contains_key(key) && doubtful(&new, &new_left_out, key) {
            mark(key, value);
        }
    }
    let known = entries.clone();
    for (key, mut value) in new {
        match entries.get_mut(&key) {
            Some(known) => *known = combine(*known, value, later),
            None => {
                if doubtful(&known, left_out, &key) {
                    mark(&key, &mut value);
                }
                entries.insert(key, value);
            }
        }
    }
    keep_main_causes(entries);
    for (measure, left) in new_left_out {
        left_out
            .entry(measure)
            .and_modify(|known| {
                // Some of them can be the same ones, so this is the highest possible number.
                known.subjects = known.subjects.saturating_add(left.subjects);
                known.value = combine(known.value, left.value, later);
                known.unidentified = combine(known.unidentified, left.unidentified, later);
                known.highest = match measure.combined() {
                    Combined::Sum => known.highest + left.highest,
                    Combined::Highest | Combined::Level => known.highest.max(left.highest),
                };
            })
            .or_insert(left);
    }
    partly_listed
}

fn at_least(value: &mut LedgerValue) {
    if let LedgerValue::Sum { extent, .. } = value {
        *extent = WorkExtent::AtLeast;
    }
}

pub(super) fn combine(known: LedgerValue, new: LedgerValue, later: bool) -> LedgerValue {
    match (known, new) {
        (LedgerValue::Sum { amount, extent }, LedgerValue::Sum { amount: more, extent: other }) => {
            LedgerValue::Sum { amount: amount + more, extent: extent.max(other) }
        }
        (LedgerValue::Highest { value }, LedgerValue::Highest { value: other }) => {
            LedgerValue::Highest { value: value.max(other) }
        }
        (
            LedgerValue::Level { first, last, lowest, highest, limit },
            LedgerValue::Level { first: starts, last: ends, lowest: low, highest: high, limit: new_limit },
        ) => LedgerValue::Level {
            first: if later { first } else { starts },
            last: if later { ends } else { last },
            lowest: lowest.min(low),
            highest: highest.max(high),
            limit: if later { new_limit.or(limit) } else { limit.or(new_limit) },
        },
        // A page has one kind of number for each measure.
        _ => known,
    }
}

/// Of those who caused a number, the ones with the highest part of it.
fn keep_main_causes(entries: &mut BTreeMap<LedgerKey, LedgerValue>) {
    let mut causes = BTreeMap::<(CauseSubject, LedgerMeasure), Vec<(LedgerKey, f64)>>::new();
    for (key, value) in entries.iter().filter(|(key, _)| key.by.is_some()) {
        causes.entry((key.subject.clone(), key.measure)).or_default().push((key.clone(), value.size()));
    }
    for mut causes in causes.into_values() {
        causes.sort_by(|(_, one), (_, other)| other.total_cmp(one));
        for (key, _) in causes.into_iter().skip(MOST_CAUSES) {
            entries.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests;
