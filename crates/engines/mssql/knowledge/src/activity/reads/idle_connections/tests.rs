use super::*;
use crate::row::Val;
use MssqlIdleSessionConnection::{Ambiguous, Missing, Observed, ScopeUnavailable, VisibilityUnavailable};

const ID: &str = "a8a44410-5033-4db1-9e90-79354ab31702";

fn read(scope: Val, visibility: Val, list: Option<&str>) -> Result<IdleConnections> {
    let list = list.map_or(Val::Null, |list| Val::Text(list.into()));
    IdleConnections::read(&NativeRow::of(&[(SCOPE, scope), (VISIBILITY, visibility), (LIST, list)]))
}

#[test]
fn a_session_has_the_one_connection_that_is_its_own() {
    let other = ID.replace("a8a4", "b8a4");
    let list = format!("51,{ID},2019-01-01T00:00:00;52,{ID},2019-01-01T00:00:00;52,{other},2019-01-01T00:00:01;");
    let connections = read(Val::Bool(true), Val::Bool(true), Some(&list)).unwrap();
    let observed =
        Observed { connection_id: ID.into(), connected_without_offset: "2019-01-01T00:00:00.0000000".into() };
    assert_eq!([51, 52, 53].map(|session| connections.of(session)), [Some(observed), Some(Ambiguous), Some(Missing)]);
}

#[test]
fn a_damaged_list_says_nothing_about_anybody() {
    let zero = "00000000-0000-0000-0000-000000000000";
    for damaged in ["51", &format!("51,{ID};"), "51,not-an-id,2019-01-01T00:00:00;", &format!("51,{ID},never;")] {
        assert_eq!(read(Val::Bool(true), Val::Bool(true), Some(damaged)).unwrap().of(51), None, "{damaged}");
    }
    let zero = format!("51,{zero},2019-01-01T00:00:00;");
    assert_eq!(read(Val::Bool(true), Val::Bool(true), Some(&zero)).unwrap(), IdleConnections::NotRead);
    assert_eq!(read(Val::Bool(true), Val::Bool(true), None).unwrap(), IdleConnections::NotRead);
}

#[test]
fn a_server_that_hides_the_connections_never_looks_as_if_there_were_none() {
    let hidden = |permitted| Some(VisibilityUnavailable { permitted });
    for (scope, visibility, expected) in [
        (Val::Bool(true), Val::Bool(false), hidden(Some(false))),
        (Val::Bool(true), Val::Null, hidden(None)),
        (Val::Bool(false), Val::Null, Some(ScopeUnavailable)),
        (Val::Null, Val::Null, Some(ScopeUnavailable)),
    ] {
        assert_eq!(read(scope, visibility, None).unwrap().of(51), expected);
    }
    for (scope, visibility, list) in [
        (Val::Bool(false), Val::Bool(true), None),
        (Val::Bool(false), Val::Null, Some("")),
        (Val::Bool(true), Val::Bool(false), Some("")),
    ] {
        assert!(read(scope, visibility, list).is_err());
    }
}

#[test]
fn only_a_poll_that_asks_for_the_connections_says_anything_about_them() {
    assert_eq!(IdleConnections::read(&NativeRow::default()).unwrap(), IdleConnections::NotRead);
    let boxed = declaration(IdentityDetail::Endpoint);
    assert!(boxed.contains("IF @idle_connection_scope=1 AND @idle_connection_visibility=1"));
    assert!(boxed.contains("c.most_recent_session_id=c.session_id AND c.parent_connection_id IS NULL"));
    let azure = declaration(IdentityDetail::AzureDatabase);
    assert!(azure.contains("@idle_connection_scope bit=0,@idle_connection_visibility bit=NULL"));
    assert!(!azure.contains("sys.dm_exec_connections"));
}
