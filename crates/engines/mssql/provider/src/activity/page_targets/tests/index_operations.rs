use super::*;
use culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::{POINT, page_wait, reader, replies};

pub(crate) fn paused_point_reader() -> ActivityReader<FakeRead> {
    let mut native = reader(replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]));
    native = native.map_fixture_session(|session| session.pause_on_query(POINT + 1));
    native.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
    native
}
