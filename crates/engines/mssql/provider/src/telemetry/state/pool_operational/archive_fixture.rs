//! Native-shaped replies shared by pool state decoding and the sealed Workspace original.
use crate::read::ReadResult;
use crate::resources::test_support::replace;
use crate::value::{Rec, Val};
use culprit_model::{SharedResourceIdentity, SharedResourceKind};
use culprit_mssql_knowledge::resources::reads::history::pool::fixture::settings_member;
use culprit_protocol::CollectionSubject;
#[cfg(all(feature = "native-test-support", debug_assertions))]
use {crate::read::ReadSession, culprit_model::Result, culprit_protocol::CollectionBudget};
pub(super) const BEFORE: &str = "2020-01-01T06:00:00Z";
const AT: &str = "2020-01-01T06:00:01Z";
pub(super) const UNTIL: &str = "2020-01-01T06:00:02Z";
pub(super) const FINAL: &str = "2020-01-01T06:00:03Z";
const LOGICAL: &str = "11111111-1111-1111-1111-111111111111";
const PHYSICAL: &str = "22222222-2222-2222-2222-222222222222";
pub(super) fn extend(row: &Rec, fields: &[(&str, Val)]) -> Rec {
    let mut values =
        row.columns().map(|(key, value)| (key.to_owned(), value.clone())).collect::<std::collections::BTreeMap<_, _>>();
    values.extend(fields.iter().map(|(key, value)| (key.to_string(), value.clone())));
    Rec::of(&values.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>())
}
pub(super) fn member(at: &str) -> Rec {
    extend(
        &settings_member(at),
        &[
            ("selected_database_id", Val::Int(7)),
            ("database_id", Val::Int(7)),
            ("pool_engine_edition", Val::Int(5)),
            ("native_tier", Val::Text("General Purpose".into())),
            ("server_performance_state", Val::Int(1)),
            ("metadata_visibility", Val::Int(1)),
        ],
    )
}
pub(super) fn process() -> Rec {
    Rec::of(&[
        ("local_process_id", Val::Int(10)),
        ("local_started_ticks", Val::Int(100)),
        ("local_now_ticks", Val::Int(200)),
        ("local_started_without_offset", Val::Text("2019-12-31T23:00:00.000".into())),
        ("local_epoch_visible", Val::Bool(true)),
        ("replica_id", Val::Null),
    ])
}
fn roster() -> Vec<Rec> {
    vec![Rec::of(&[
        ("database_id", Val::Int(7)),
        ("database_name", Val::Text("fixture-db".into())),
        ("server_name", Val::Text("fixture-server".into())),
        ("logical_database_guid", Val::Text(LOGICAL.into())),
        ("physical_database_guid", Val::Text(PHYSICAL.into())),
        ("primary_group_id", Val::Int(3)),
    ])]
}
fn counter() -> Rec {
    extend(
        &culprit_mssql_knowledge::resources::reads::performance::fixture::instance_row(AT),
        &[
            ("engine_edition", Val::Int(5)),
            ("database_edition", Val::Text("General Purpose".into())),
            ("edition", Val::Int(5)),
            ("process_id", Val::Int(10)),
            ("started_at_ticks", Val::Int(100)),
            ("ms_ticks", Val::Int(200)),
            ("updateability", Val::Text("READ_WRITE".into())),
        ],
    )
}
pub(super) fn counters() -> Vec<Rec> {
    let base = counter();
    vec![
        base.clone(),
        replace(
            &base,
            &[
                ("native_object", Val::Text("SQLServer:General Statistics".into())),
                ("native_name", Val::Text("User Connections".into())),
                ("native_type", Val::Int(65_792)),
            ],
        ),
        replace(
            &base,
            &[
                ("native_object", Val::Text("SQLServer:Access Methods".into())),
                ("native_name", Val::Text("Page Splits/sec".into())),
                ("native_type", Val::Int(272_696_576)),
            ],
        ),
        replace(
            &base,
            &[
                ("native_object", Val::Text("SQLServer:Workload Group Stats".into())),
                ("native_name", Val::Text("Queued requests".into())),
                ("native_instance", Val::Text("native-user-workload".into())),
                ("native_type", Val::Int(65_792)),
                ("rg_group_id", Val::Int(3)),
                ("rg_pool_id", Val::Int(2)),
                ("rg_name", Val::Text("native-user-workload".into())),
                ("rg_statistics_started_without_offset", Val::Text("2019-12-31T23:00:00.000".into())),
            ],
        ),
    ]
}
pub(super) fn file() -> Rec {
    replace(
        &culprit_mssql_knowledge::resources::reads::storage_io::fixture::storage_io_row(),
        &[
            ("database_id", Val::Int(7)),
            ("database_name", Val::Text("fixture-db".into())),
            ("engine_edition", Val::Int(5)),
            ("database_edition", Val::Text("General Purpose".into())),
        ],
    )
}
pub(super) fn tempdb_row() -> Rec {
    Rec::of(&[
        ("observed_at", Val::Text(AT.into())),
        ("database_name", Val::Null),
        ("total", Val::Int(1_048_576)),
        ("used", Val::Int(327_680)),
        ("users", Val::Int(131_072)),
        ("internals", Val::Int(65_536)),
        ("versions", Val::Int(65_536)),
    ])
}
pub(super) fn pool_pressure() -> Rec {
    crate::resources::pool::test_support::pressure(AT)
}

pub(in crate::telemetry) fn replies() -> Vec<ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![member(BEFORE)]),
        Ok(vec![process()]),
        Ok(roster()),
        Ok(vec![pool_pressure()]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::memory_clerks::fixture::row()]),
        Ok(vec![pool_pressure()]),
        Ok(culprit_mssql_knowledge::resources::reads::schedulers::fixture::fixture_columns()),
        Ok(vec![culprit_mssql_knowledge::resources::reads::schedulers::fixture::schedulers_row()]),
        Ok(vec![pool_pressure()]),
        Ok(counters()),
        Ok(vec![pool_pressure()]),
        Ok(vec![file()]),
        Ok(vec![pool_pressure()]),
        Ok(vec![tempdb_row()]),
        Ok(vec![member(UNTIL)]),
        Ok(vec![process()]),
        Ok(roster()),
        Ok(vec![member(FINAL)]),
        Ok(vec![process()]),
        Ok(roster()),
    ]
}
pub(in crate::telemetry) fn pool_subject() -> CollectionSubject {
    CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_mssql_knowledge::ID,
            kind: SharedResourceKind::Pool,
            namespace: culprit_model::NativeIdentity::new("fixture-server")
                .qualified("kind", "azure-sql-logical-server"),
            native: culprit_model::NativeIdentity::new("fixture-pool"),
        },
    }
}

#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn pool_operational_fixture(
    total: u32,
    shutdown: culprit_protocol::SourceShutdown,
) -> Result<(CollectionSubject, CollectionBudget, crate::MssqlProvider)> {
    let subject = pool_subject();
    let budget = crate::capture_budgets::bounded(
        "mssql.pool-operational",
        &CollectionBudget { max_queries: total, ..Default::default() },
    );
    let queries = ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries;
    let mut reader =
        crate::resources::test_support::FakeRead::new(replies()).with_generation(1).with_query_limit(queries);
    reader.shutdown = shutdown;
    Ok((subject, budget, crate::read::scripted::with_reader("fixture.invalid", 1433, reader)?))
}
