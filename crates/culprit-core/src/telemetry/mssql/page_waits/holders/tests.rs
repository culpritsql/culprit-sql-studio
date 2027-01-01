use super::super::tests::{bind_participant, bind_point};
use super::{PageTaskHolderFocus, PageTaskHolderObservation};
use culprit_mssql::activity::MssqlActivityPoint;
use culprit_mssql::request_work::page_waits::holders::NativeHolderObservation;
use culprit_mssql::test_support::page_waits as fixtures;
use culprit_protocol::NativeReadContext;
mod planning;
mod resources;
mod source;

type Fixture = (PageTaskHolderFocus, NativeReadContext, PageTaskHolderObservation);

pub(crate) fn fixture() -> Fixture {
    bound(fixtures::holder())
}

/// The poll of a whole server saw the wait.
fn fixture_of_a_server() -> Fixture {
    bound(fixtures::holder_of_a_server())
}

/// The page is in tempdb, which belongs to no database.
fn fixture_in_tempdb() -> Fixture {
    bound(fixtures::holder_in_tempdb())
}

fn bound(
    (focus, context, observation): (
        culprit_mssql::request_work::page_waits::focus::holders::PageTaskHolderFocus<MssqlActivityPoint>,
        NativeReadContext,
        NativeHolderObservation,
    ),
) -> Fixture {
    let focus = PageTaskHolderFocus {
        participant: bind_participant(focus.participant),
        page: focus.page,
        address: focus.address,
        task: focus.task,
        target: focus.target,
        original_observed_until: focus.original_observed_until,
    };
    (focus, context, observation.map_requests(bind_point))
}
