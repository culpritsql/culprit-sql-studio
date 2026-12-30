//! The main statements of several intervals together. Every amount is added up from what the intervals recorded, so the
//! share of a window is never an average of the shares of its hours.
use super::{keep, main_statements, put_in_order};
use crate::ledger;
use culprit_model::{
    Result, TelemetryInterval,
    workload::{
        family::{FamilyDifference, FamilyMember, MAX_FAMILY_PERIODS, RecordedPeriod, StatementFamily, StatementId},
        share::{OmittedStatements, RankedStatements},
    },
};
use std::collections::{BTreeMap, BTreeSet, HashMap, btree_map, hash_map};

/// The intervals are from one source and follow each other without a gap, the oldest first. Each of them comes with all
/// its statements, as [`super::recognize_statements`] finds them. `None` if there are none, or if two of them have the
/// same name.
pub fn rank_window(intervals: Vec<RankedStatements>) -> Result<Option<RankedStatements>> {
    let whole: Vec<_> = intervals.iter().flat_map(|interval| &interval.whole).cloned().collect();
    let Some(periods) = Periods::of(&whole) else { return Ok(None) };
    let listed = main_statements(&intervals);
    let left_out = left_out(&intervals, &listed);
    let intervals: Vec<_> = intervals.into_iter().map(|interval| keep(interval, &listed)).collect();
    let hours = ledger::of_window(&intervals)?;
    let mut omitted = OmittedStatements::nothing();
    let mut parts = BTreeMap::<StatementId, Vec<StatementFamily>>::new();
    for interval in intervals {
        if let Some(rest) = interval.omitted {
            omitted.add_work_of(&rest);
        }
        for statement in interval.statements {
            parts.entry(statement.id.clone()).or_default().push(statement);
        }
    }
    omitted.statements = left_out;
    let mut statements: Vec<_> = parts.into_values().filter_map(join).collect();
    put_in_order(&mut statements);
    let mut call_patterns = Vec::new();
    for statement in &mut statements {
        call_patterns.extend(ledger::call_pattern_of(&hours, statement, &statement.id)?);
        statement.members.iter_mut().for_each(|member| periods.shorten(&mut member.periods));
        statement.omitted.iter_mut().for_each(|rest| periods.shorten(&mut rest.periods));
    }
    let mut shorter = whole;
    periods.shorten(&mut shorter);
    Ok(Some(RankedStatements {
        whole: shorter,
        statements,
        omitted: (left_out > 0).then_some(omitted),
        compared: Vec::new(),
        call_patterns,
        followed: Vec::new(),
        contended: None,
        growing: None,
    }))
}

/// How many statements aren't listed. Nobody can say whether a query without a name was there in an earlier interval
/// too, so of those only the most of one interval count.
fn left_out(intervals: &[RankedStatements], listed: &BTreeSet<StatementId>) -> u32 {
    let ids = intervals.iter().flat_map(|interval| &interval.statements).map(|statement| &statement.id);
    let named = ids.filter(|id| !listed.contains(id)).collect::<BTreeSet<_>>().len();
    let nameless = intervals.iter().filter_map(|interval| interval.omitted.as_ref()).map(|rest| rest.statements).max();
    u32::try_from(named).unwrap_or(u32::MAX).saturating_add(nameless.unwrap_or(0))
}

/// One statement in several intervals, the oldest first. What sets its queries apart is known within each interval, and
/// the procedures are also known over all of them.
fn join(parts: Vec<StatementFamily>) -> Option<StatementFamily> {
    let mut parts = parts.into_iter();
    let mut all = parts.next()?;
    let mut places: HashMap<_, _> =
        all.members.iter().enumerate().map(|(at, member)| (member.query.clone(), at)).collect();
    for part in parts {
        all.differs_in.extend(part.differs_in);
        all.also_in_callers |= part.also_in_callers;
        for member in part.members {
            match places.entry(member.query.clone()) {
                hash_map::Entry::Occupied(place) => add_member(&mut all.members[*place.get()], member),
                hash_map::Entry::Vacant(place) => {
                    place.insert(all.members.len());
                    all.members.push(member);
                }
            }
        }
    }
    if all.members.iter().filter_map(|member| member.object.as_ref()).collect::<BTreeSet<_>>().len() > 1 {
        all.differs_in.insert(FamilyDifference::Object);
    }
    Some(all)
}

fn add_member(known: &mut FamilyMember, later: FamilyMember) {
    known.periods.extend(later.periods);
    if later.object.is_some() {
        known.object = later.object;
        known.object_lookup = None;
    } else if known.object.is_none() {
        known.object_lookup = later.object_lookup.or(known.object_lookup.take());
    }
    for plan in later.plans {
        if !known.plans.contains(&plan) {
            known.plans.push(plan);
        }
    }
}

/// A list has room for [`MAX_FAMILY_PERIODS`]. In a longer window, neighbouring intervals become one period.
struct Periods {
    /// By the name of an interval.
    places: HashMap<String, usize>,
    periods: Vec<TelemetryInterval>,
}

impl Periods {
    fn of(whole: &[RecordedPeriod]) -> Option<Self> {
        let size = whole.len().div_ceil(MAX_FAMILY_PERIODS).max(1);
        let (mut places, mut periods) = (HashMap::new(), Vec::new());
        for neighbours in whole.chunks(size) {
            let (first, last) = (neighbours.first()?, neighbours.last()?);
            for period in neighbours {
                places.insert(period.interval.native_id.clone(), periods.len());
            }
            periods.push(TelemetryInterval { until: last.interval.until.clone(), ..first.interval.clone() });
        }
        (!whole.is_empty() && places.len() == whole.len()).then_some(Self { places, periods })
    }

    /// Each interval is at most once in the list. The oldest period comes first afterwards.
    fn shorten(&self, list: &mut Vec<RecordedPeriod>) {
        let mut sums = BTreeMap::<usize, RecordedPeriod>::new();
        for period in std::mem::take(list) {
            let at = self.places[&period.interval.native_id];
            match sums.entry(at) {
                btree_map::Entry::Occupied(mut sum) => {
                    let sum = sum.get_mut();
                    sum.intervals += period.intervals;
                    sum.work.add(&period.work);
                }
                btree_map::Entry::Vacant(place) => {
                    place.insert(RecordedPeriod { interval: self.periods[at].clone(), ..period });
                }
            }
        }
        *list = sums.into_values().collect();
    }
}

#[cfg(test)]
mod tests;
