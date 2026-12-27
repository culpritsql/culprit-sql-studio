//! A statement roster borrows its original observations. Population and clock checks precede any projection.

use std::{borrow::Cow, collections::HashSet};

use super::{
    EarlierTotals, ShownStatements, StatementCounterSample, StatementPopulation, temporary_work::RecordedTotals,
};
use crate::{CollectionBudget, NativeReadContext, ObservedSample, invalid_page, valid_key};
use culprit_model::{
    Result, SourceState, StateSourceCoverage, reports::statement_outcomes::StatementOutcomeCounts,
    time::ObservationBounds, workload::StatementTemporaryWork,
};

/// A single admitted envelope. The query key, scope and sample always refer to the same point.
pub struct StatementPoint<'a> {
    pub(super) source: &'a crate::ObservedSourceId,
    pub(super) key: Cow<'a, str>,
    pub(super) sample: &'a StatementCounterSample,
    pub(super) earlier: Option<&'a EarlierTotals>,
}

impl<'a> StatementPoint<'a> {
    pub fn bind(observed: ObservedSample<'a>, sample: &'a StatementCounterSample) -> Option<Self> {
        if !observed.is_plain_at(sample.scope) || !sample.is_valid() || sample.key().ok()? != observed.key {
            return None;
        }
        Some(Self { source: observed.source, key: Cow::Borrowed(observed.key), sample, earlier: None })
    }

    pub fn source(&self) -> &'a crate::ObservedSourceId {
        self.source
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn sample(&self) -> &'a StatementCounterSample {
        self.sample
    }

    /// What the read before had of it. None if this read isn't compared with another.
    pub fn earlier(&self) -> Option<&'a EarlierTotals> {
        self.earlier
    }

    fn totals(&self) -> Result<RecordedTotals> {
        if !StatementTemporaryWork::valid_source(self.source) {
            return Err(invalid_page());
        }
        RecordedTotals::read(&self.sample.totals)
    }

    /// A native point can carry both families of temporary work as well as independent outcome counters.
    pub fn measurements<Retries>(
        &self,
        retries: Option<Retries>,
    ) -> Result<(Vec<StatementTemporaryWork>, StatementOutcomeCounts<Retries>)> {
        let totals = self.totals()?;
        let outcomes = totals.outcomes(retries);
        Ok((totals.temporary_work(self.source), outcomes))
    }
}

/// What one record of a read holds.
pub enum CountedStatements<'a> {
    Listed(Vec<StatementPoint<'a>>),
    All(&'a StatementPopulation),
    Shown(&'a ShownStatements),
}

/// Native coverage describes the original population even if part of the archive could not be decoded.
pub struct StatementCounterRead<'a> {
    context: Option<Cow<'a, NativeReadContext>>,
    coverage: &'a StateSourceCoverage,
    points: Vec<StatementPoint<'a>>,
    /// For each point, the position of its record among the observations. Several statements can share one.
    records: Vec<usize>,
    population: Option<&'a StatementPopulation>,
    shown: Option<(usize, &'a ShownStatements)>,
    read_complete: bool,
}

impl<'a> StatementCounterRead<'a> {
    pub fn admit(
        source: &str,
        context: Option<Cow<'a, NativeReadContext>>,
        coverage: &'a StateSourceCoverage,
        observations: impl ExactSizeIterator<Item = Option<CountedStatements<'a>>>,
        read_complete: bool,
    ) -> Result<Self> {
        let records = coverage.records as usize;
        if !valid_key(source)
            || !coverage.is_valid()
            || coverage.source != source
            || records > CollectionBudget::upper_limits().max_snapshot_rows as usize
            || observations.len() > records
            || read_complete && observations.len() != records
        {
            return Err(invalid_page());
        }
        let Roster { points, records, population, shown } = match context.as_deref() {
            Some(native) => qualified_points(native, coverage, observations)?,
            None if observations.len() == 0
                && !coverage.complete_scope
                && matches!(
                    coverage.state,
                    SourceState::Partial | SourceState::Unavailable | SourceState::NotApplicable
                ) =>
            {
                Roster::default()
            }
            None => return Err(invalid_page()),
        };
        Ok(Self { context, coverage, points, records, population, shown, read_complete })
    }

    pub fn points(&self) -> &[StatementPoint<'a>] {
        &self.points
    }

    /// All statements of the server together.
    pub fn population(&self) -> Option<&'a StatementPopulation> {
        self.population
    }

    /// The SQL that came with the counters, and the position of its record among the observations.
    pub fn shown(&self) -> Option<(usize, &'a ShownStatements)> {
        self.shown
    }

    /// Whether the read accounts for the work of all statements. It lists every one of them, or it compares itself with the
    /// read before and has the sum of the others.
    pub fn covers_all_work(&self) -> bool {
        let compared = self.population.is_some_and(|all| all.since.is_some());
        self.lists_all() || self.read_complete && self.coverage.complete_scope && compared
    }

    /// Whether a statement that isn't here wasn't on the server either.
    pub fn lists_all(&self) -> bool {
        self.read_complete
            && self.coverage.complete_scope
            && self.population.is_none_or(|all| all.statements as usize == self.points.len())
    }

    /// Where the record of a point is among the observations.
    pub fn record(&self, point: usize) -> Option<usize> {
        self.records.get(point).copied()
    }

    /// Retained comparisons check every original, without materializing unused work descriptions.
    pub fn validate_measurements(&self) -> Result<()> {
        self.points.iter().try_for_each(|point| point.totals().map(|_| ()))
    }

    pub fn coverage(&self) -> &'a StateSourceCoverage {
        self.coverage
    }

    pub fn context(&self) -> Option<&NativeReadContext> {
        self.context.as_deref()
    }

    pub fn read_complete(&self) -> bool {
        self.read_complete
    }
}

#[derive(Default)]
struct Roster<'a> {
    points: Vec<StatementPoint<'a>>,
    records: Vec<usize>,
    population: Option<&'a StatementPopulation>,
    shown: Option<(usize, &'a ShownStatements)>,
}

fn qualified_points<'a>(
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
    observations: impl ExactSizeIterator<Item = Option<CountedStatements<'a>>>,
) -> Result<Roster<'a>> {
    if !context.is_valid()
        || context.target.database().is_none()
        || coverage.complete_scope && !context.partition.is_qualified()
        || observations.len() > 0 && !matches!(coverage.state, SourceState::Collected | SourceState::Partial)
    {
        return Err(invalid_page());
    }
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until).ok_or_else(invalid_page)?;
    let mut keys = HashSet::new();
    let mut roster = Roster::default();
    for (record, observed) in observations.enumerate() {
        let points = match observed.ok_or_else(invalid_page)? {
            CountedStatements::Listed(points) => points,
            CountedStatements::All(all) => {
                if roster.population.replace(all).is_some()
                    || !bounds.contains(all.observed_at.as_str())
                    || !all.matches_partition(&context.partition, context.has_qualified_local_owner())
                {
                    return Err(invalid_page());
                }
                continue;
            }
            CountedStatements::Shown(shown) => {
                if roster.shown.replace((record, shown)).is_some() {
                    return Err(invalid_page());
                }
                continue;
            }
        };
        for point in points {
            if point.source.as_str() != coverage.source
                || !keys.insert(point.key.clone())
                || !bounds.contains(point.sample.observed_at.as_str())
                || !point.sample.matches_population(context)
            {
                return Err(invalid_page());
            }
            roster.points.push(point);
            roster.records.push(record);
        }
    }
    // The statements of a read are all compared with the same earlier one, or none is.
    let compared = roster.population.is_some_and(|all| all.since.is_some());
    if roster.points.iter().any(|point| point.earlier.is_some() != compared) {
        return Err(invalid_page());
    }
    if roster.shown.is_some_and(|(_, shown)| !shown.belong_to(roster.points.iter().map(StatementPoint::sample))) {
        return Err(invalid_page());
    }
    Ok(roster)
}

#[cfg(test)]
mod tests;
