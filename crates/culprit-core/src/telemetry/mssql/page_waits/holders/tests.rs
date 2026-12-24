use super::{PageTaskHolderFocus, PageTaskHolderObservation};
use crate::facts::mssql::bind_activity_point;
use culprit_mssql::test_support::page_waits as fixtures;
use culprit_protocol::NativeReadContext;
mod planning;
mod resources;
mod source;

pub(crate) fn fixture() -> (PageTaskHolderFocus, NativeReadContext, PageTaskHolderObservation) {
    let (focus, context, observation) = fixtures::holder();
    let focus = PageTaskHolderFocus {
        participant: super::super::tests::bind_participant(focus.participant),
        page: focus.page,
        address: focus.address,
        task: focus.task,
        target: focus.target,
        original_observed_until: focus.original_observed_until,
    };
    (focus, context, observation.map_requests(bind_activity_point))
}
