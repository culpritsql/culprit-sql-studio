//! A current DMV may contribute at most one point of its own to a multi-source capture.
//! Loss of a retained body never turns the declared native population into an empty read.
use crate::{
    authority::invalid,
    facts::{
        MssqlFact,
        snapshot::{FactIn, SnapshotSample},
    },
};
use culprit_model::{Result, SourceState, StateSourceCoverage};
use culprit_protocol::{
    DatasetFields, NativeReadContext, StateSnapshotDescription, captured_snapshot::OperationalSource,
    own_rows::HostRow, saved_report::OwnRead,
};

pub trait CurrentPoint: Sized {
    const SOURCE: &'static str;
    fn accepts_coverage(_context: Option<&NativeReadContext>, coverage: &StateSourceCoverage) -> bool {
        coverage.state != SourceState::Empty
    }

    fn select<Request, Source, Row>(fact: &MssqlFact<Request, Source, Row>) -> Option<&Self>;

    fn matches_read(&self, context: Option<&NativeReadContext>, coverage: &StateSourceCoverage) -> bool;

    fn coverage<D>(snapshot: &StateSnapshotDescription<DatasetFields<D>>) -> Option<&StateSourceCoverage> {
        if !matches!(snapshot.dataset, DatasetFields::Operational) {
            return None;
        }
        snapshot.sources.iter().find(|source| source.source == Self::SOURCE)
    }

    fn fits_source<Row>(&self, source: &impl OperationalSource<Row>) -> bool {
        let Some(coverage) = source.operational_header().and_then(Self::coverage) else { return false };
        source
            .operational_context()
            .is_ok_and(|context| Self::valid_population(Some(&context), coverage, Some(self), true))
    }

    /// The point in a read of several sources. The read determines whether its body may be absent.
    fn recorded<'row, Request: 'row, Source, Row>(
        source: &Source,
        rows: impl IntoIterator<Item = &'row Row>,
    ) -> Result<(StateSourceCoverage, Option<Self>)>
    where
        Self: Clone,
        Source: OperationalSource<Row> + 'row,
        Row: SnapshotSample<NativeFact = MssqlFact<Request, Source, Row>> + 'row,
    {
        let Some(coverage) = source.operational_header().and_then(Self::coverage) else { return invalid() };
        let rows = rows.into_iter().filter(|row| row.sample_identity().source.as_str() == Self::SOURCE);
        let points = rows.map(|row| row.native_fact().filter(|_| row.is_valid()).and_then(Self::select));
        Ok((coverage.clone(), at_most_one(points)?))
    }

    /// The point in a saved capture that its host has already checked, and how the read of its source ended. The report
    /// is about this source only.
    fn lent<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<(StateSourceCoverage, Option<Self>)>
    where
        Self: Clone,
    {
        let [coverage] = read.sources[..] else { return invalid() };
        let point = at_most_one(read.rows.iter().map(|row| row.own().ok().and_then(Self::select)))?;
        Ok((coverage.clone(), point))
    }

    fn valid_population(
        context: Option<&NativeReadContext>,
        coverage: &StateSourceCoverage,
        point: Option<&Self>,
        read_complete: bool,
    ) -> bool {
        let retained = u32::from(point.is_some());
        coverage.source == Self::SOURCE
            && coverage.is_valid()
            && Self::accepts_coverage(context, coverage)
            && coverage.records <= 1
            && retained <= coverage.records
            && (!read_complete || retained == coverage.records)
            && point.is_none_or(|point| point.matches_read(context, coverage))
    }
}

/// A second row, or one that isn't such a point, never takes the source's place.
fn at_most_one<'row, Point: Clone + 'row>(
    mut points: impl Iterator<Item = Option<&'row Point>>,
) -> Result<Option<Point>> {
    match (points.next(), points.next()) {
        (None, _) => Ok(None),
        (Some(Some(point)), None) => Ok(Some(point.clone())),
        _ => invalid(),
    }
}
