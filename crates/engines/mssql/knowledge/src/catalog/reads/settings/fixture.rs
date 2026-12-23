use crate::row::{NativeRow, Val};
use crate::scan::areas::settings::collect_with;
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_model::{Coverage, DatabaseIdentity, Source, SourceState};
use culprit_protocol::CollectionTarget;

pub fn database() -> NativeRow {
    crate::catalog::reads::database_properties::fixture::row("2020-01-01T06:02:00Z")
}

pub fn target() -> CollectionTarget {
    DatabaseIdentity::server(crate::ID, "sample", "fixture.invalid", 1433, None).into()
}

pub fn scoped() -> NativeRow {
    NativeRow::of(&[
        ("name", Val::Text("MAXDOP".into())),
        ("value_text", Val::Text("9007199254740993".into())),
        ("secondary_value_text", Val::Null),
        ("is_value_default", Val::Bool(true)),
    ])
}

pub fn server() -> NativeRow {
    NativeRow::of(&[
        ("name", Val::Text("max degree of parallelism".into())),
        ("value", Val::Text("8".into())),
        ("value_in_use", Val::Text("0".into())),
    ])
}

pub fn options() -> NativeRow {
    crate::query_store::reads::options::fixture::row(true, true)
}

pub fn identity(major: Option<&str>, version: &str, edition: i64) -> NativeRow {
    NativeRow::of(&[
        ("major", major.map_or(Val::Null, |v| Val::Text(v.into()))),
        ("version", Val::Text(version.into())),
        ("engine_edition", Val::Int(edition)),
        ("database_name", Val::Text("sample".into())),
        ("can_view_database_state", Val::Int(1)),
        ("can_view_server_state", Val::Null),
        ("can_showplan", Val::Int(0)),
        ("can_view_definition", Val::Null),
        ("rds", Val::Int(0)),
        ("user_name", Val::Text("monitor".into())),
        ("login_name", Val::Text("monitor".into())),
    ])
}

pub async fn probe_coverage(
    major: Option<&str>,
    version: &str,
    edition: i64,
    options: Option<ReadResult<Vec<NativeRow>>>,
) -> (crate::probe::reads::Probe, Coverage) {
    let mut replies = vec![Ok(vec![identity(major, version, edition)]), Ok(vec![])];
    replies.extend(options);
    let expected_reads = replies.len();
    let mut native = FakeRead::new(replies);
    let probe = crate::probe::reads::run(&mut native).await.unwrap();
    assert_eq!(native.calls.len(), expected_reads);
    let mut coverage = Coverage::default();
    crate::scan::coverage::query_store_account(&mut coverage, &probe);
    let mut replies = vec![Ok(vec![database()]), Ok(vec![scoped()])];
    if !probe.is_azure_sql_database() {
        replies.push(Ok(vec![server()]));
    }
    let mut settings = FakeRead::new(replies);
    collect_with(
        &mut settings,
        target(),
        probe.is_azure_sql_database(),
        &probe.query_store,
        &mut coverage,
        "test grant",
    )
    .await;
    (probe, coverage)
}

pub fn assert_outcome(coverage: &Coverage, source: &Source, state: SourceState, reason: Option<&str>) {
    let outcomes = coverage.outcomes();
    let outcome = outcomes.iter().find(|row| row.source == source.name).unwrap();
    assert_eq!(outcome.state, state, "{}", source.name);
    assert_eq!(outcome.reason_text(), reason, "{}", source.name);
}
