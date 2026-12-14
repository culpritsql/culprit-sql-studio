//! A current DMV may contribute at most one point of its own to a multi-source capture.
//! Loss of a retained body never turns the declared native population into an empty read.
use crate::{
    authority::invalid,
    facts::{MssqlFact, snapshot::SnapshotSample},
};
use culprit_model::{Result, SourceState, StateSourceCoverage};
use culprit_protocol::{
    DatasetFields, NativeReadContext, StateSnapshotDescription, captured_snapshot::OperationalSource,
};

pub trait CurrentPoint: Sized {
    const SOURCE: &'static str;
    fn accepts_coverage(_context: Option<&NativeReadContext>, coverage: &StateSourceCoverage) -> bool {
        coverage.state != SourceState::Empty
    }

    fn select<Request, Source, Row, Session>(fact: &MssqlFact<Request, Source, Row, Session>) -> Option<&Self>;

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

    /// Ignore sibling measurements, but never let a duplicate or a row from another family
    /// take the selected source's place. The read determines whether its body may be absent.
    fn recorded<'row, Request: 'row, Source, Row, Session: 'row>(
        source: &Source,
        rows: impl IntoIterator<Item = &'row Row>,
    ) -> Result<(StateSourceCoverage, Option<Self>)>
    where
        Self: Clone,
        Source: OperationalSource<Row> + 'row,
        Row: SnapshotSample<NativeFact = MssqlFact<Request, Source, Row, Session>> + 'row,
    {
        let Some(coverage) = source.operational_header().and_then(Self::coverage) else { return invalid() };
        let mut selected = rows.into_iter().filter(|row| row.sample_identity().source.as_str() == Self::SOURCE);
        let Some(row) = selected.next() else { return Ok((coverage.clone(), None)) };
        if selected.next().is_some() || !row.is_valid() {
            return invalid();
        }
        let Some(point) = row.native_fact().and_then(Self::select) else { return invalid() };
        Ok((coverage.clone(), Some(point.clone())))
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
