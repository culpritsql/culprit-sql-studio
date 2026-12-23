use crate::local_source::Context;
use crate::replication::reads::authority::{LOCAL_STATE_COLUMNS, Layout, read, scope};
use crate::row::{NativeRow, Val, replace};
use crate::session::SqlServerSession;
use crate::session::scripted::FakeRead;
use culprit_protocol::SourceShutdown;

pub fn metadata(at: &str, local: bool) -> NativeRow {
    replace(
        &crate::replication::reads::selection::fixture::metadata("Hyperscale", at),
        &[("local_state_columns", Val::Int(if local { LOCAL_STATE_COLUMNS } else { 0 }))],
    )
}

pub async fn layout(owner: &Context) -> Layout {
    let mut reader = FakeRead::new(vec![Ok(vec![metadata("2020-01-01T06:00:01Z", true)])]);
    let scope = scope(owner).unwrap();
    let layout = read(&mut reader, owner, &scope).await.unwrap().unwrap();
    assert_eq!(reader.queries(), 1);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    layout
}
