use super::*;
use crate::read::ReadResult;
use crate::resources::test_support::FakeRead;
use crate::value::Rec;
use culprit_mssql_knowledge::activity::reads::held::blocking::fixture::reader;
use culprit_protocol::SourceShutdown;

pub(crate) fn unconfirmed_reader(
    replies: Vec<ReadResult<Vec<Rec>>>,
    budget: CollectionBudget,
) -> ActivityReader<FakeRead> {
    let mut owner = reader(replies, budget);
    owner.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
    owner
}

#[test]
fn actual_native_focused_capture_future_has_bounded_inline_storage() {
    fn storage<A, F: std::future::Future>(_: impl FnOnce(A) -> F) -> usize {
        std::mem::size_of::<F>()
    }
    let bytes = storage(
        |(reader, lookup): (&'static mut ActivityReader<crate::read::ReadSession>, &'static BlockingLookup)| {
            reader.capture_focused_blocking_with_profile(lookup, None)
        },
    );
    assert!(bytes <= 64 * 1024, "actual NativeRead-specialized focused capture storage: {bytes}");
}
