use super::*;
use crate::resources::test_support::FakeRead;
use culprit_mssql_knowledge::activity::reads::held::fixture::{details, metadata};
use culprit_mssql_knowledge::activity::reads::held::memory::fixture::reader;
use culprit_protocol::SourceShutdown;

pub(crate) fn set_shutdown(reader: &mut ActivityReader<FakeRead>, shutdown: SourceShutdown) {
    reader.fixture_session_mut().shutdown = shutdown;
}
pub(crate) fn closed(reader: &ActivityReader<FakeRead>) -> u32 {
    reader.session().closed
}
