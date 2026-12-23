use crate::activity::reads::held::database_context::fixture::row;
use crate::instance::fixture::azure_metadata as platform;
use crate::local_source::Context;
use crate::row::{NativeRow, Val};
use crate::session::SqlServerSession;
use crate::session::scripted::FakeRead;
use culprit_protocol::SourceShutdown;

pub const LOCAL: &str = "91487244-730d-4b83-8e49-d482241c7288";

pub fn metadata(edition: &str, at: &str) -> NativeRow {
    NativeRow::of(&[
        ("selected_database_id", Val::Int(7)),
        ("observer_replica_id", Val::Text(LOCAL.into())),
        ("database_edition", Val::Text(edition.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text(at.into())),
        ("supported_columns", Val::Int(8)),
        ("local_state_columns", Val::Int(0)),
    ])
}

pub async fn owner() -> Context {
    let mut io = FakeRead::new(vec![Ok(vec![platform()]), Ok(vec![row(5)])]);
    let result = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
    assert_eq!(io.queries(), 2);
    assert_eq!(io.close().await, SourceShutdown::Quiescent);
    result
}
