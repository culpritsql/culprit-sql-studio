//! A current DMV may contribute at most one point of its own to a multi-source capture.
//! Loss of a retained body never turns the declared native population into an empty read.
use crate::facts::MssqlFact;
use culprit_model::{SourceState, StateSourceCoverage};
use culprit_protocol::NativeReadContext;

pub trait CurrentPoint: Sized {
    const SOURCE: &'static str;
    fn accepts_coverage(_context: Option<&NativeReadContext>, coverage: &StateSourceCoverage) -> bool {
        coverage.state != SourceState::Empty
    }

    fn select<Request, Source, Row, Session>(fact: &MssqlFact<Request, Source, Row, Session>) -> Option<&Self>;

    fn matches_read(&self, context: Option<&NativeReadContext>, coverage: &StateSourceCoverage) -> bool;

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
