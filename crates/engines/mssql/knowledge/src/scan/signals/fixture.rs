use crate::query_store::compilation::capture::CompilationRead as CompilationInventory;
use crate::query_store::reads::reader::Reader;
use crate::row::{NativeRow, Val, replace};
use crate::scan::signals::{CompilationRead, QueryParticipant, read_compilations};
use crate::scan_workload::QueryStat;
use crate::session::SqlServerSession;
use crate::workload_advice::QueryStoreScope;
use culprit_model::resources::Signal;
use culprit_model::{Coverage, NativeQueryIdentity, WorkloadKind};
use std::collections::HashMap;

pub fn counters(ple: f64) -> HashMap<String, f64> {
    HashMap::from([
        ("Batch Requests/sec".to_string(), 7_200_000.0),
        ("SQL Compilations/sec".to_string(), 3_600_000.0),
        ("SQL Re-Compilations/sec".to_string(), 0.0),
        ("Page life expectancy".to_string(), ple),
    ])
}

pub fn native_counters(prefix: &str) -> Vec<NativeRow> {
    [
        ("SQL Statistics", "Batch Requests/sec", 2000, 272_696_576),
        ("SQL Statistics", "SQL Compilations/sec", 600, 272_696_576),
        ("SQL Statistics", "SQL Re-Compilations/sec", 100, 272_696_576),
        ("Buffer Manager", "Page life expectancy", 400, 65_792),
        ("General Statistics", "Logins/sec", 1000, 272_696_576),
        ("General Statistics", "Connection Reset/sec", 9000, 272_696_576),
    ]
    .into_iter()
    .map(|(family, name, value, native_type)| {
        replace(
            &crate::resources::reads::performance::fixture::performance_row(),
            &[
                ("native_object", Val::Text(format!("{prefix}:{family}"))),
                ("native_name", Val::Text(name.into())),
                ("native_type", Val::Int(native_type)),
                ("value", Val::Int(value)),
            ],
        )
    })
    .collect()
}

pub fn signal<'a>(signals: &'a [Signal], key: &str) -> &'a Signal {
    signals.iter().find(|s| s.key == key).expect(key)
}

pub struct ObservedCompilations {
    pub signals: Vec<Signal>,
    pub snapshot: Option<CompilationInventory>,
}

pub fn observed(read: CompilationRead, coverage: &mut Coverage) -> ObservedCompilations {
    let mut pressure = culprit_model::resources::Pressure::default();
    let snapshot = read.attach(&mut pressure, coverage);
    ObservedCompilations { signals: pressure.signals, snapshot }
}

pub async fn collect_query_compilations<R: SqlServerSession>(
    mut reader: Reader<R>,
    window_minutes: u32,
    participants: &mut [QueryParticipant<'_>],
    coverage: &mut Coverage,
) -> ObservedCompilations {
    let pending = read_compilations(&mut reader, participants).await;
    let shutdown = reader.close().await;
    observed(pending.finish(window_minutes, participants, shutdown, None), coverage)
}

pub fn query_without_costs() -> QueryStat {
    let mut query = crate::query_store::reads::workload::history::fixture::demo_workload().queries.remove(0);
    query.id = "3".into();
    query.costs = None;
    query
}

pub fn database_compilation_row() -> NativeRow {
    NativeRow::of(&[
        ("compiles", Val::Float(5.0)),
        ("compile_ms", Val::Float(6000.0)),
        ("first_compile", Val::Text("2020-01-01T06:00:00Z".into())),
        ("last_compile", Val::Text("2020-01-01T06:01:00Z".into())),
    ])
}

pub fn compilation_identities() -> HashMap<String, NativeQueryIdentity> {
    let identity =
        crate::query_store::identity::query_identity(&crate::query_store::reads::fixture::compilation_row()).unwrap();
    [(identity.query_id.clone(), identity)].into()
}

pub fn compilation_reader<R: SqlServerSession>(io: R) -> Reader<R> {
    Reader::with_test_layout(io, &crate::query_store::reads::window_sql::fixture::layout_row()).unwrap()
}

pub fn unpartitioned_participants<'a>(
    queries: &'a mut [QueryStat],
    identities: &'a HashMap<String, NativeQueryIdentity>,
) -> Vec<QueryParticipant<'a>> {
    queries
        .iter_mut()
        .map(|query| {
            let identity = identities.get(&query.id);
            QueryParticipant {
                query,
                identity,
                compilation_statement: None,
                kind: Some(WorkloadKind::IntervalHistory),
                runtime_scope: QueryStoreScope::Local,
            }
        })
        .collect()
}
