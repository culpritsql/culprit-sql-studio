//! Scripted scan observations use the same settlement and publication path as production.
use crate::query_store::Reader;
use crate::query_store::costs::Compilation;
use crate::read::NativeRead;
use crate::sources;
use culprit_model::resources::Signal;
use culprit_model::{Coverage, NativeQueryIdentity, WorkloadKind};
use culprit_mssql_knowledge::catalog::projection::ProjectedTable;
use culprit_mssql_knowledge::query_store::compilation::capture::CompilationRead as CompilationInventory;
use culprit_mssql_knowledge::scan::signals::{
    CompilationRead, QueryParticipant, attach_table_metadata, participant_hashes, read_compilations,
};
use culprit_mssql_knowledge::scan_workload::QueryStat;
use culprit_mssql_knowledge::workload_advice::QueryStoreScope;
use std::collections::HashMap;

struct ObservedCompilations {
    signals: Vec<Signal>,
    snapshot: Option<CompilationInventory>,
}

fn observed(read: CompilationRead, coverage: &mut Coverage) -> ObservedCompilations {
    let mut pressure = culprit_model::resources::Pressure::default();
    let snapshot = read.attach(&mut pressure, coverage);
    ObservedCompilations { signals: pressure.signals, snapshot }
}

async fn collect_query_compilations<R: NativeRead>(
    mut reader: Reader<R>,
    window_minutes: u32,
    participants: &mut [QueryParticipant<'_>],
    coverage: &mut Coverage,
) -> ObservedCompilations {
    let pending = read_compilations(&mut reader, participants).await;
    let shutdown = reader.close().await;
    observed(pending.finish(window_minutes, participants, shutdown, None), coverage)
}

use culprit_model::SignalScope;

pub(crate) use culprit_mssql_knowledge::resources::scan_pressure::signals::{
    compile_signals, connection_reuse_signals,
};

#[path = "signals/compilation_tests.rs"]
mod compilation_tests;

pub(crate) mod tests {
    use super::*;
    use crate::{
        resources::test_support::{FakeRead, replace},
        value::{Rec, Val},
    };

    pub(super) fn query_without_costs() -> QueryStat {
        let mut query = crate::workload::demo_workload().queries.remove(0);
        query.id = "3".into();
        query.costs = None;
        query
    }

    pub(crate) fn database_compilation_row() -> Rec {
        Rec::of(&[
            ("compiles", Val::Float(5.0)),
            ("compile_ms", Val::Float(6000.0)),
            ("first_compile", Val::Text("2020-01-01T06:00:00Z".into())),
            ("last_compile", Val::Text("2020-01-01T06:01:00Z".into())),
        ])
    }

    pub(super) fn compilation_identities() -> HashMap<String, NativeQueryIdentity> {
        let identity = crate::query_store::decode::query_identity(
            &culprit_mssql_knowledge::query_store::reads::fixture::compilation_row(),
        )
        .unwrap();
        [(identity.query_id.clone(), identity)].into()
    }

    pub(super) fn compilation_reader<R: NativeRead>(io: R) -> Reader<R> {
        Reader::with_test_layout(io, &crate::query_store::window_sql::tests::layout_row()).unwrap()
    }

    pub(super) fn unpartitioned_participants<'a>(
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

    #[tokio::test]
    async fn query_compilation_is_independent_and_never_survives_unconfirmed_native_shutdown() {
        for shutdown in [culprit_protocol::SourceShutdown::Quiescent, culprit_protocol::SourceShutdown::Unconfirmed] {
            let mut io = FakeRead::new(vec![
                Ok(vec![culprit_mssql_knowledge::query_store::reads::fixture::compilation_row()]),
                Ok(vec![database_compilation_row()]),
            ]);
            io.shutdown = shutdown;
            let mut queries = vec![query_without_costs()];
            let mut coverage = Coverage::default();
            let signals = collect_query_compilations(
                compilation_reader(io),
                60,
                &mut unpartitioned_participants(&mut queries, &compilation_identities()),
                &mut coverage,
            )
            .await;
            if shutdown == culprit_protocol::SourceShutdown::Unconfirmed {
                assert!(queries[0].costs.is_none(), "unsettled native work cannot publish fresh per-query evidence");
                assert!(signals.signals.is_empty());
                assert!(signals.snapshot.is_none());
                assert!(
                    coverage.outcomes().iter().all(|outcome| outcome.state == culprit_model::SourceState::Unavailable)
                );
            } else {
                let costs = queries[0].costs.as_ref().unwrap();
                assert!(costs.measurements.failed.is_none() && costs.measurements.aborted.is_none());
                assert_eq!(costs.compile_history.as_ref().unwrap().memory.unwrap().last_kb, Some(8192.0));
                assert_eq!(signals.signals.len(), 2);
                let captured = signals.snapshot.as_ref().unwrap();
                assert_eq!(captured.observations.len(), 1);
            }
        }
    }

    #[test]
    fn only_compiles_wholly_in_the_selected_period_are_compared_with_its_runs() {
        let c = Compilation::decode(&replace(
            &culprit_mssql_knowledge::query_store::reads::fixture::compilation_row(),
            &[
                ("count_compiles", Val::Int(1500)),
                ("avg_compile_duration", Val::Float(20_000.0)),
                ("compiling_s", Val::Int(3600)),
                ("query_initial_compile_at", Val::Text("2020-01-01T00:00:00Z".into())),
                ("last_compile", Val::Text("2020-01-01T01:00:00Z".into())),
            ],
        ))
        .unwrap();
        assert!(c.within_window(60));
        assert_eq!(c.total_ms(), 30_000.0);
        assert!(!c.within_window(30));
        assert!(!Compilation { seconds_since_first: -1, ..c }.within_window(60));
    }

    // On Azure SQL Database the login counters are the server process's, shared by the pool: never graded.
    #[test]
    fn same_read_pool_reuse_is_independent_of_unknown_lifetime_and_shared_counters_are_not_graded() {
        let shared = connection_reuse_signals(Some(3_600_000.0), Some(10.0), true);
        assert_eq!(shared[0].key, culprit_model::resources::signal_id::POOLED_REUSE);
        assert_eq!(shared[0].label, "Connections served from a pool (whole server)");
        assert_eq!(shared[0].status, culprit_model::resources::SignalStatus::Info);
        let own = connection_reuse_signals(Some(3_600_000.0), Some(10.0), false);
        assert_eq!(own[0].status, culprit_model::resources::SignalStatus::Info);
        assert!(shared.iter().chain(&own).all(|signal| signal.scope == SignalScope::Cumulative));
        assert!(
            shared.iter().chain(&own).all(|signal| signal.key != culprit_model::resources::signal_id::NEW_CONNECTIONS)
        );
        assert!(connection_reuse_signals(None, Some(10.0), false).is_empty());
        assert!(connection_reuse_signals(Some(1000.0), None, false).is_empty());
    }
    fn projected_table() -> ProjectedTable {
        crate::tables::decode(
            &culprit_mssql_knowledge::catalog::reads::tables::fixture::row(),
            &crate::tables::Layout::new(true),
        )
        .unwrap()
        .into_table_stat()
        .unwrap()
    }
    #[tokio::test]
    async fn failed_table_detail_reads_preserve_tables_and_report_partial_coverage() {
        use crate::{read::ReadError, resources::test_support::FakeRead};
        for failed_read in [1, 2] {
            let mut tables = vec![projected_table()];
            let table_count = tables.len();
            let mut replies = Vec::new();
            if failed_read == 2 {
                replies.push(Ok(vec![]));
            }
            replies.push(Err(ReadError::Stopped(culprit_protocol::CollectionStop::TimedOut)));
            let mut reader = FakeRead::new(replies);
            let mut coverage = Coverage::default();
            coverage.completed(&sources::TABLES, table_count);
            attach_table_metadata(&mut reader, &mut tables, &mut coverage).await;
            assert_eq!(tables.len(), table_count);
            assert_eq!(reader.calls.len(), failed_read);
            let outcomes = coverage.outcomes();
            let tables = outcomes.iter().find(|outcome| outcome.source == sources::TABLES.name).unwrap();
            assert_eq!(tables.state, culprit_model::SourceState::Partial);
            assert!(tables.reason.is_some());
        }
    }
    #[tokio::test]
    async fn trigger_metadata_uses_exact_native_names_and_preserves_colons() {
        use crate::resources::test_support::FakeRead;
        let mut upper = projected_table();
        upper.row.schema = "dbo".into();
        upper.row.name = "Items".into();
        upper.row.storage = None;
        let mut lower = upper.clone();
        lower.row.name = "items".into();
        let mut tables = vec![upper, lower];
        let mut reader = FakeRead::new(vec![
            Ok(vec![culprit_mssql_knowledge::catalog::reads::triggers::fixture::row()]),
            Ok(vec![]),
        ]);
        let mut coverage = Coverage::default();
        coverage.completed(&sources::TABLES, 2);
        attach_table_metadata(&mut reader, &mut tables, &mut coverage).await;
        assert!(tables[0].row.storage.is_none());
        assert_eq!(
            tables[1].row.storage.as_ref().unwrap().parsed_options().triggers().collect::<Vec<_>>(),
            [("tenant:audit", "IU")]
        );
        assert_eq!(reader.calls.len(), 2);
        assert_eq!(
            coverage.outcomes().iter().find(|source| source.source == sources::TRIGGERS.name).unwrap().state,
            culprit_model::SourceState::Collected
        );
    }
}
