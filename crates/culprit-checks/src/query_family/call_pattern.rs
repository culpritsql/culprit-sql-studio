//! One query of a statement that runs as often as all its other queries together, such as one procedure that has the
//! same statement as two others. That can mean that one request does the same work twice. Counts alone don't prove it,
//! so this says only what was counted.
use culprit_model::{
    Digest, NativeQueryIdentity, Result,
    workload::{
        family::{FamilyBasis, StatementFamily},
        share::CallPattern,
    },
};
use std::collections::BTreeMap;

/// Two small numbers are often equal by chance.
const LEAST_CALLS: f64 = 100.0;
/// With equal counts in this many hours, chance is no good explanation any more.
const LEAST_HOURS: u16 = 3;
/// A run that starts at the end of an hour can be counted in the next one.
const TOLERANCE: f64 = 0.001;

/// How often the queries ran that match all others of the statement. Without a verified text, the queries can be
/// different statements, and then their counts say nothing about each other.
pub fn matching(statement: &StatementFamily) -> Result<BTreeMap<Digest, f64>> {
    if statement.basis != FamilyBasis::VerifiedDefinition {
        return Ok(BTreeMap::new());
    }
    let all = statement.work().calls;
    let mut matching = BTreeMap::new();
    for member in &statement.members {
        let own: f64 = member.periods.iter().map(|period| period.work.calls).sum();
        let others = all - own;
        if others > 0.0 && (own - others).abs() <= (own * TOLERANCE).max(1.0) {
            matching.insert(member.query.digest()?, own);
        }
    }
    Ok(matching)
}

/// One hour in which the statement ran.
pub struct CountedHour<'a> {
    pub calls: f64,
    /// What [`matching`] said about the hour.
    pub matching: Option<&'a BTreeMap<Digest, f64>>,
}

/// `hours` are the ones in which every run of the statement was counted, the newest first. The pattern goes back to the
/// first hour without it, because a new version of the application can have brought it.
pub fn pattern<'a>(
    statement: &StatementFamily,
    hours: impl IntoIterator<Item = CountedHour<'a>>,
) -> Result<Option<CallPattern>> {
    let mut queries = BTreeMap::<Digest, &NativeQueryIdentity>::new();
    for member in &statement.members {
        queries.insert(member.query.digest()?, &member.query);
    }
    let mut runs: BTreeMap<_, _> = queries.keys().map(|query| (query, Vec::new())).collect();
    let mut length = 0;
    for hour in hours.into_iter().filter(|hour| hour.calls >= LEAST_CALLS) {
        let own = |query: &Digest| hour.matching.and_then(|matching| matching.get(query)).copied();
        if !runs.keys().any(|query| own(query).is_some()) {
            break;
        }
        runs.retain(|query, runs| own(query).map(|own| runs.push(own)).is_some());
        length += 1;
    }
    // Two queries that ran equally often match each other. The one with more runs is the one that ran each time.
    let all = |runs: &[f64]| runs.iter().sum::<f64>();
    let longest = runs.into_iter().max_by(|(_, one), (_, other)| all(one).total_cmp(&all(other)));
    Ok(longest.filter(|_| length >= LEAST_HOURS).map(|(query, runs)| CallPattern {
        statement: statement.id.clone(),
        query: queries[query].clone(),
        hours: length,
        calls_per_hour: runs.into_iter().fold(f64::INFINITY, f64::min),
    }))
}

#[cfg(test)]
mod tests;
