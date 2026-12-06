//! Native-shaped replies shared by pool state decoding and the sealed Workspace original.
use super::*;
use crate::{
    read::ReadResult,
    resources::{
        pool::test_support::settings_member,
        test_support::{FakeRead, replace},
    },
    value::{Rec, Val},
};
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
        &crate::test_support::archive_rows::instance_row(AT),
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
        &crate::test_support::archive_rows::storage_io_row(),
        &[
            ("database_id", Val::Int(7)),
            ("database_name", Val::Text("fixture-db".into())),
            ("engine_edition", Val::Int(5)),
            ("database_edition", Val::Text("General Purpose".into())),
        ],
    )
}
fn tempdb_row() -> Rec {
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
    extend(
        &crate::resources::pool::test_support::row(AT),
        &[
            ("observed_at", Val::Text(AT.into())),
            ("avg_cpu_percent", Val::Float(10.0)),
            ("avg_instance_cpu_percent", Val::Float(10.0)),
            ("avg_data_io_percent", Val::Float(10.0)),
            ("avg_log_write_percent", Val::Float(10.0)),
        ],
    )
}

pub(super) fn replies() -> Vec<ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![member(BEFORE)]),
        Ok(vec![process()]),
        Ok(roster()),
        Ok(vec![pool_pressure()]),
        Ok(vec![crate::test_support::archive_rows::memory_clerks_row()]),
        Ok(vec![pool_pressure()]),
        Ok(crate::schedulers::fixture_columns()),
        Ok(vec![crate::test_support::archive_rows::schedulers_row()]),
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
pub(super) fn request(total: u32) -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine: culprit_core::engine_ids::MSSQL,
                kind: SharedResourceKind::Pool,
                namespace: NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server"),
                native: NativeIdentity::new("fixture-pool"),
            },
        },
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: bounded_budget(&CollectionBudget { max_queries: total, ..Default::default() }),
    }
}
pub(super) fn scripted_source(rows: Vec<ReadResult<Vec<Rec>>>, total: u32) -> StateSource<FakeRead> {
    let request = request(total);
    let queries = ReadSession::budget_after_setup(request.budget.clone()).unwrap().max_queries;
    StateSource::with_io(
        FakeRead::new(rows).with_generation(1).with_query_limit(queries),
        &request,
        "fixture.invalid".into(),
        1433,
    )
    .unwrap()
}

#[cfg(feature = "native-test-support")]
pub fn pool_operational_fixture(total: u32, shutdown: SourceShutdown) -> (CollectionRequest, Box<dyn TelemetrySource>) {
    let mut source = scripted_source(replies(), total);
    source.io.shutdown = shutdown;
    (source.request.clone(), Box::new(source))
}
