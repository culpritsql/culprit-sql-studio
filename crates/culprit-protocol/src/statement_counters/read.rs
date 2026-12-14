//! A statement roster borrows its original observations. Population and clock checks precede any projection.

use std::{borrow::Cow, collections::HashSet};

use super::{StatementCounterSample, temporary_work::RecordedTotals};
use crate::{CollectionBudget, NativeReadContext, ObservedSample, invalid_page, valid_key};
use culprit_model::{
    MeasurementScope, Result, SourceState, StateSourceCoverage, reports::statement_outcomes::StatementOutcomeCounts,
    time::ObservationBounds, workload::StatementTemporaryWork,
};

/// A single admitted envelope. The query key, scope and sample always refer to the same point.
pub struct StatementPoint<'a> {
    source: &'a crate::ObservedSourceId,
    key: &'a str,
    sample: &'a StatementCounterSample,
}

impl<'a> StatementPoint<'a> {
    pub fn bind(
        observed: ObservedSample<'a>,
        scope: MeasurementScope,
        sample: &'a StatementCounterSample,
    ) -> Option<Self> {
        if !observed.is_valid() || scope != sample.scope || !sample.is_valid() || sample.key().ok()? != observed.key {
            return None;
        }
        Some(Self { source: observed.source, key: observed.key, sample })
    }

    pub fn source(&self) -> &'a crate::ObservedSourceId {
        self.source
    }

    pub fn key(&self) -> &'a str {
        self.key
    }

    pub fn sample(&self) -> &'a StatementCounterSample {
        self.sample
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

/// Native coverage describes the original population even if part of the archive could not be decoded.
pub struct StatementCounterRead<'a> {
    context: Option<Cow<'a, NativeReadContext>>,
    coverage: &'a StateSourceCoverage,
    points: Vec<StatementPoint<'a>>,
    read_complete: bool,
}

impl<'a> StatementCounterRead<'a> {
    pub fn admit(
        source: &str,
        context: Option<Cow<'a, NativeReadContext>>,
        coverage: &'a StateSourceCoverage,
        observations: impl ExactSizeIterator<Item = Option<StatementPoint<'a>>>,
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
        let points = match context.as_deref() {
            Some(native) => qualified_points(native, coverage, observations)?,
            None if observations.len() == 0
                && !coverage.complete_scope
                && matches!(
                    coverage.state,
                    SourceState::Partial | SourceState::Unavailable | SourceState::NotApplicable
                ) =>
            {
                Vec::new()
            }
            None => return Err(invalid_page()),
        };
        Ok(Self { context, coverage, points, read_complete })
    }

    pub fn points(&self) -> &[StatementPoint<'a>] {
        &self.points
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

fn qualified_points<'a>(
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
    observations: impl ExactSizeIterator<Item = Option<StatementPoint<'a>>>,
) -> Result<Vec<StatementPoint<'a>>> {
    if !context.is_valid()
        || context.target.database().is_none()
        || coverage.complete_scope && !context.partition.is_qualified()
        || observations.len() > 0 && !matches!(coverage.state, SourceState::Collected | SourceState::Partial)
    {
        return Err(invalid_page());
    }
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until).ok_or_else(invalid_page)?;
    let mut keys = HashSet::new();
    let mut points = Vec::with_capacity(observations.len());
    for point in observations {
        let point = point.ok_or_else(invalid_page)?;
        if point.source.as_str() != coverage.source
            || !keys.insert(point.key)
            || !bounds.contains(&point.sample.observed_at)
            || !point.sample.matches_population(context)
        {
            return Err(invalid_page());
        }
        points.push(point);
    }
    Ok(points)
}
