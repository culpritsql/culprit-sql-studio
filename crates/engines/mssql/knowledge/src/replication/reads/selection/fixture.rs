use crate::activity::reads::held::database_context::fixture::row;
use crate::instance::fixture::azure_metadata as platform;
use crate::local_source::Context;
use crate::replication::reads::selection::Part;
use crate::row::invalid_data;
use crate::row::{NativeRow, Val};
use crate::session::SqlServerSession;
use crate::session::scripted::FakeRead;
use culprit_model::Result;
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

pub async fn read(
    reader: &mut impl SqlServerSession,
    owner: &Context,
    limit: usize,
) -> Result<(Part, Option<crate::replication::reads::authority::Witness>)> {
    let scope = crate::replication::reads::authority::scope(owner).ok();
    let (parts, witness) = crate::replication::reads::authority::selected(reader, owner, scope.as_ref(), limit).await?;
    let first = parts.into_iter().next().ok_or_else(invalid_data)?;
    Ok((first, witness))
}

pub const REMOTE: &str = "11111111-1111-1111-1111-111111111111";

pub fn topology(role: u8) -> NativeRow {
    NativeRow::of(&[
        ("selected_database_id", Val::Int(7)),
        ("observer_replica_id", Val::Text(LOCAL.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("topology_present", Val::Int(1)),
        ("replica_id", Val::Text(REMOTE.into())),
        ("replica_server_name", Val::Text("logical-server.fixture.invalid".into())),
        ("replica_database_name", Val::Text("app".into())),
        ("is_local", Val::Int(0)),
        ("replica_role", Val::Int(i64::from(role))),
        ("native_role", Val::Text("NATIVE ROLE".into())),
        ("local_database_id", Val::Int(70)),
        ("parent_replica_id", if role == 1 { Val::Text(LOCAL.into()) } else { Val::Null }),
    ])
}
