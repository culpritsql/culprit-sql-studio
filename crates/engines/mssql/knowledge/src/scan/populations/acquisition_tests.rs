use super::*;
use crate::query_store::reads::fixture::{definition_row, summary_row};
use crate::query_store::reads::reader::Reader;
use crate::query_store::reads::replicas::fixture::row as replica;
use crate::query_store::reads::window_sql::fixture::{azure_row, layout_row, row as window_row};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::{FakeRead, refusal};
use crate::session::{ReadError, ReadResult, SqlServerSession};
use crate::{ID as MSSQL, sources};
use culprit_model::workload::RuntimePopulationMembership;
use culprit_model::{Counter, Coverage, DatabaseIdentity, Error, ErrorCode, SourceState};
use culprit_protocol::SourcePartition;

fn layout() -> NativeRow {
    replace(&layout_row(), &[("replicas", Val::Int(1)), ("waits", Val::Int(0))])
}
fn groups() -> Vec<NativeRow> {
    vec![replica(1, 1, None), replica(7, 2, Some("read-member"))]
}
fn window() -> NativeRow {
    replace(&window_row(), &[("wait_stats_capture_mode_desc", Val::Null)])
}
fn runtime(group: i64, duration: f64) -> NativeRow {
    replace(
        &summary_row(),
        &[("replica_group_id", Val::Int(group)), ("duration_us", Val::Float(duration)), ("is_forced", Val::Null)],
    )
}
fn lengths(definition: &NativeRow) -> NativeRow {
    NativeRow::of(
        &definition
            .columns()
            .filter(|(key, _)| matches!(*key, "id" | "source_bytes"))
            .map(|(key, value)| (key, value.clone()))
            .collect::<Vec<_>>(),
    )
}
fn options() -> SnapshotOptions {
    SnapshotOptions { top_queries: 1, plans: 0, ..Default::default() }.with_window_minutes(60).unwrap()
}
fn replies(final_window: ReadResult<Vec<NativeRow>>, final_catalog: Vec<NativeRow>) -> Vec<ReadResult<Vec<NativeRow>>> {
    let definition = definition_row("SELECT 1");
    vec![
        Ok(vec![layout()]),
        Ok(groups()),
        Ok(vec![window()]),
        Ok(vec![runtime(1, 4_000.0), runtime(7, 40_000.0)]),
        Ok(vec![]),
        Ok(vec![lengths(&definition)]),
        Ok(vec![definition]),
        Ok(vec![NativeRow::of(&[("minutes", Val::Int(60))])]),
        Ok(vec![]),
        Ok(vec![crate::query_store::reads::fixture::compilation_row()]),
        Ok(vec![crate::scan::signals::fixture::database_compilation_row()]),
        final_window,
        Ok(vec![layout()]),
        Ok(final_catalog),
    ]
}

fn azure_window() -> NativeRow {
    replace(&azure_row(), &[("wait_stats_capture_mode_desc", Val::Null)])
}

fn azure_replies(final_window: NativeRow) -> Vec<ReadResult<Vec<NativeRow>>> {
    let mut script = replies(Ok(vec![final_window]), groups());
    let azure_layout = replace(&layout(), &[("engine_edition", Val::Int(5))]);
    script[0] = Ok(vec![azure_layout.clone()]);
    script[2] = Ok(vec![azure_window()]);
    script[12] = Ok(vec![azure_layout]);
    script
}

#[tokio::test]
async fn compiler_policy_is_read_once_on_workload_owner_then_published_only_after_authority_and_quiet_close() {
    let sql = "SELECT id FROM dbo.orders WHERE id=987654321 OPTION (RECOMPILE)";
    let row = definition_row(sql);
    let mut columns = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    columns.extend([("engine_internal", Val::Int(0)), ("cloud_internal", Val::Int(0))]);
    let definition = NativeRow::of(&columns);
    for outcome in ["quiet", "changed", "cancelled", "unconfirmed"] {
        let final_window = if outcome == "changed" {
            replace(&window(), &[("database_name", Val::Text("another-db".into()))])
        } else {
            window()
        };
        let mut script = replies(Ok(vec![final_window]), groups());
        script[5] = Ok(vec![lengths(&definition)]);
        script[6] = Ok(vec![definition.clone()]);
        script[9] = if outcome == "cancelled" {
            Err(crate::session::ReadError::Stopped(CollectionStop::Cancelled))
        } else {
            Ok(vec![replace(
                &crate::query_store::reads::fixture::compilation_row(),
                &[
                    ("query_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
                    ("count_compiles", Val::Int(12)),
                    ("avg_compile_duration", Val::Float(500_000.0)),
                ],
            )])
        };
        let mut native = FakeRead::new(script);
        if outcome == "unconfirmed" {
            native.shutdown = SourceShutdown::Unconfirmed;
        }
        let mut reader = Reader::new(&mut native);
        let mut workloads = acquire(&mut reader, &options()).await;
        let shutdown = reader.close().await;
        let context = reader.compilation_context("captured-alias.invalid", 1433);
        workloads.finish_compilation(60, shutdown, context);
        let mut pressure = culprit_model::resources::Pressure::default();
        let mut coverage = Coverage::default();
        let compilation = workloads.take_compilation().attach(&mut pressure, &mut coverage);
        assert_eq!(native.closed, 1);
        assert_eq!(
            native.calls.len(),
            if outcome == "cancelled" {
                10
            } else if outcome == "changed" {
                12
            } else {
                14
            }
        );
        if outcome == "quiet" {
            let raw = compilation.unwrap();
            let native_context = raw.context.as_ref().unwrap();
            assert_eq!(native_context.partition, SourcePartition::Target);
            assert_eq!(native_context.observed_from, crate::row::text(&window(), "window_clock").unwrap());
            assert_eq!(native_context.observed_until, native_context.observed_from);
            assert!(
                native_context.target.database().unwrap().incarnation.is_none(),
                "boxed endpoint metadata cannot invent a logical incarnation"
            );
            assert_ne!(native_context.observed_from, raw.observed_from, "client acquisition clocks remain independent");
            let (_, fact) = raw.observations.into_iter().next().unwrap().into_parts();
            assert_eq!(fact.compilations, Counter::new(12));
            assert!(fact.statement.is_available());
            assert!(workloads.populations.iter().all(|(_, part)| {
                part.workload.as_ref().unwrap().queries[0].costs.as_ref().unwrap().compile_history.is_some()
            }));
        } else {
            assert!(compilation.is_none(), "{outcome}");
            assert!(workloads.participants().iter().all(|participant| {
                participant.query.costs.as_ref().is_none_or(|costs| costs.compile_history.is_none())
            }));
        }
    }
}

#[tokio::test]
async fn completed_query_store_identity_replaces_endpoint_only_snapshot_identity_for_every_exact_group() {
    let final_window = replace(&azure_window(), &[("window_clock", Val::Text("2020-01-01T07:01:00.0000002Z".into()))]);
    let mut reader = Reader::new(FakeRead::new(azure_replies(final_window)));
    let mut workloads = acquire(&mut reader, &options()).await;
    let shutdown = reader.close().await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    let context = reader.compilation_context("saved-alias.invalid", 1433);
    workloads.finish_compilation(60, shutdown, context.clone());
    let target_id =
        |id: &DatabaseIdentity| culprit_protocol::CollectionTarget::from(id.clone()).telemetry_id().unwrap();
    let endpoint = DatabaseIdentity::server(MSSQL, "culprit_demo", "saved-alias.invalid", 1433, None);
    let identity = workloads.database_identity("culprit_demo", "saved-alias.invalid", 1433).unwrap();
    assert_ne!(target_id(&identity), target_id(&endpoint));
    assert_eq!(identity.incarnation.as_deref(), Some("logical-database-guid"));
    let alias = workloads.database_identity("culprit_demo", "another-alias.invalid", 1433).unwrap();
    assert_eq!(target_id(&identity), target_id(&alias));
    assert!(workloads.database_identity("another-database", "saved-alias.invalid", 1433).is_err());
    let mut pressure = culprit_model::resources::Pressure::default();
    let mut coverage = Coverage::default();
    let raw = workloads.take_compilation().attach(&mut pressure, &mut coverage).unwrap();
    assert_eq!(raw.context, context);
    let context = raw.context.clone().unwrap();
    assert_eq!(context.observed_from, crate::row::text(&azure_window(), "window_clock").unwrap());
    assert_eq!(context.observed_until, "2020-01-01T07:01:00.0000002Z");
    assert_eq!(context.target.database().unwrap().incarnation.as_deref(), Some("logical-database-guid"));
    assert_eq!(context.partition, SourcePartition::Target);
    let expected_identity = crate::query_store::identity::query_identity(&summary_row()).unwrap();
    for (_, part) in &workloads.populations {
        let query = &part.workload.as_ref().unwrap().queries[0];
        assert_eq!(query.native_identity.as_ref(), Some(&expected_identity));
    }
    assert_eq!(reader.queries(), 14, "logical identity brackets the same two compiler reads within the held owner");
}

#[tokio::test]
async fn changed_database_physical_incarnation_or_role_withholds_every_group_before_publication_or_fallback() {
    for (field, value) in [
        ("database_name", "another-database"),
        ("incarnation", "recreated-logical-database"),
        ("physical_incarnation", "moved-physical-database"),
        ("updateability", "READ_ONLY"),
    ] {
        let changed = replace(&azure_window(), &[(field, Val::Text(value.into()))]);
        let mut reader = Reader::new(FakeRead::new(azure_replies(changed)));
        let workloads = acquire(&mut reader, &options()).await;
        assert!(workloads.requested.workload.is_none());
        assert!(workloads.populations.iter().all(|(_, part)| part.workload.is_none() && part.database.is_none()));
        assert!(!workloads.allows_cache_fallback());
        assert_eq!(CollectionStop::from_error(reader.retirement_reason().unwrap()), CollectionStop::SourceChanged);
        assert_eq!(
            reader.queries(),
            12,
            "{field}: no catalog, borrowed result or fresh source follows the failed identity check"
        );
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn completed_unknown_azure_identity_keeps_history_but_cannot_promote_an_endpoint_namespace() {
    let unknown = replace(
        &azure_window(),
        &[("native_identity_rows", Val::Int(0)), ("incarnation", Val::Null), ("physical_incarnation", Val::Null)],
    );
    let mut script = azure_replies(unknown.clone());
    script[2] = Ok(vec![unknown]);
    let mut reader = Reader::new(FakeRead::new(script));
    let workloads = acquire(&mut reader, &options()).await;
    assert!(workloads.populations.iter().all(|(_, part)| part.workload.is_some()));
    assert!(!workloads.allows_cache_fallback());
    let identity = workloads.database_identity("culprit_demo", "saved-alias.invalid", 1433).unwrap();
    assert!(identity.incarnation.is_none());
    assert_eq!(identity, DatabaseIdentity::server(MSSQL, "culprit_demo", "saved-alias.invalid", 1433, None));
    assert_eq!(reader.queries(), 14);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn every_group_uses_its_own_runtime_with_one_shared_definition_and_final_native_authority_check() {
    let mut reader = Reader::new(FakeRead::new(replies(Ok(vec![window()]), groups())));
    let workloads = acquire(&mut reader, &options()).await;
    assert!(workloads.requested.workload.is_none(), "a multi-group default never becomes a pooled workload");
    assert!(!workloads.allows_cache_fallback(), "unselected overview is not a reason to start another native source");
    assert_eq!(workloads.populations.len(), 2);
    assert_eq!(workloads.populations[0].1.workload.as_ref().unwrap().total_time_ms, 4.0);
    assert_eq!(workloads.populations[1].1.workload.as_ref().unwrap().total_time_ms, 40.0);
    for (population, part) in &workloads.populations {
        let workload = part.workload.as_ref().unwrap();
        assert_eq!(workload.population.as_ref(), Some(population));
        assert_eq!(workload.queries[0].text, "SELECT 1");
        assert_eq!(workload.window_end.as_deref(), Some("2020-01-01T07:00:00Z"));
        assert_eq!(workload.window_hours, Some(1.0));
    }
    assert_eq!(reader.queries(), 14, "all groups share the original datasets and one compilation acquisition");
    assert!(reader.is_population_batch());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// SQL Server 2025 lists four groups for every database. A scan must not ask a user to choose one of three empty ones.
#[tokio::test]
async fn a_scan_shows_the_workload_of_the_only_group_that_wrote() {
    let listed = || (1..=4).map(|id| replica(id, id, None)).collect::<Vec<_>>();
    let mut script = replies(Ok(vec![window()]), listed());
    script[1] = Ok(listed());
    script[3] = Ok(vec![runtime(1, 4_000.0)]);
    let mut reader = Reader::new(FakeRead::new(script));
    let workloads = acquire(&mut reader, &options()).await;
    let workload = workloads.requested.workload.as_ref().expect("the primary's workload");
    assert_eq!((workload.population.as_ref().unwrap().id.as_str(), workload.total_time_ms), ("1", 4.0));
    let catalog = workloads.catalog.as_ref().unwrap();
    assert!(catalog.has_complete_membership() && !catalog.requires_selection);
    assert_eq!(workloads.populations.len(), 1);
    assert_eq!(reader.queries(), 14);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn empty_or_partial_readable_groups_do_not_start_an_unrelated_native_cache_read() {
    let mut script = replies(Ok(vec![window()]), groups());
    script[3] = Ok(Vec::new());
    let _ = script.drain(5..7); // No selected query definitions exist in this native empty population.
    let _ = script.drain(7..9); // No query participants require compilation history.
    let mut reader = Reader::new(FakeRead::new(script));
    let workloads = acquire(&mut reader, &options()).await;
    assert!(workloads.populations.iter().all(|(_, part)| {
        part.workload.as_ref().is_some_and(|workload| workload.queries.is_empty())
            && part
                .outcome
                .outcomes()
                .iter()
                .any(|source| source.source == sources::QUERY_STORE.name && source.state == SourceState::Empty)
    }));
    assert!(!workloads.allows_cache_fallback(), "a measured empty history is still a completed source read");
    assert_eq!(reader.queries(), 10, "only the shared Query Store datasets and real final checks ran");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);

    let mut reader = Reader::new(FakeRead::new(replies(Ok(vec![window()]), groups())));
    let mut workloads = acquire(&mut reader, &options()).await;
    let error = Error::new(ErrorCode::PermissionDenied, "fixture native detail denied");
    workloads.populations[0].1.outcome.partial(&sources::QUERY_STORE, error.message_source());
    workloads.populations[1].1 = failed_part(&error, workloads.catalog.clone());
    assert!(workloads.populations[0].1.workload.is_some());
    assert!(workloads.populations[1].1.workload.is_none());
    assert!(!workloads.allows_cache_fallback(), "one useful partial group prevents redundant default cache work");
    assert_eq!(reader.queries(), 14);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cache_fallback_remains_available_when_all_groups_have_a_nonterminal_native_read_failure() {
    let mut reader = Reader::new(FakeRead::new(vec![
        Ok(vec![layout()]),
        Ok(groups()),
        Ok(vec![window()]),
        Err(refusal(ErrorCode::PermissionDenied, 300)),
        Ok(vec![window()]),
        Ok(vec![layout()]),
        Ok(groups()),
    ]));
    let workloads = acquire(&mut reader, &options()).await;
    assert!(workloads.requested.workload.is_none());
    assert!(workloads.populations.iter().all(|(_, part)| part.workload.is_none()));
    assert!(!workloads.stop_followup);
    assert!(workloads.allows_cache_fallback(), "real source failure can still use the existing independent fallback");
    assert_eq!(reader.queries(), 7, "the failed dataset is not retried once per group");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// SQL Server 2025 lists four groups for every database. If their rows can't be read, a user without a secondary has nothing to
/// choose and needs the reason. With an availability group, one of its groups can still be readable.
#[tokio::test]
async fn an_unreadable_history_gives_its_reason_instead_of_a_choice_when_there_is_no_secondary() {
    let too_slow = CollectionStop::TimedOut.message().render();
    let refused = || refusal(ErrorCode::PermissionDenied, 300);
    let too_late = || ReadError::Stopped(CollectionStop::TimedOut);
    let listed = || (1..=4).map(|id| replica(id, id, None)).collect::<Vec<_>>();
    for (no_secondary, expected) in [(1, &["1"][..]), (0, &["1", "2", "3", "4"][..])] {
        for (failure, reason) in [(refused(), "VIEW DATABASE PERFORMANCE STATE"), (too_late(), &too_slow)] {
            let layout = || replace(&layout(), &[("no_secondary", Val::Int(no_secondary))]);
            let end = [Ok(vec![window()]), Ok(vec![layout()]), Ok(listed())];
            let start = [Ok(vec![layout()]), Ok(listed()), Ok(vec![window()]), Err(failure)];
            let mut reader = Reader::new(FakeRead::new(start.into_iter().chain(end).collect()));
            let workloads = acquire(&mut reader, &options()).await;
            assert!(workloads.requested.workload.is_none());
            let catalog = workloads.requested.catalog.as_ref().unwrap();
            let groups: Vec<_> = catalog.populations.iter().map(|group| group.identity.id.as_str()).collect();
            assert_eq!((groups.as_slice(), catalog.requires_selection), (expected, no_secondary == 0));
            if no_secondary == 1 {
                let outcomes = workloads.requested.outcome.outcomes();
                let source = outcomes.iter().find(|source| source.source == sources::QUERY_STORE.name).unwrap();
                let said = source.reason_text().unwrap();
                assert!(said.contains(reason), "{said}");
            }
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn any_final_catalog_change_withholds_all_provisional_populations_and_forbids_a_fresh_cache_reader() {
    let mut reader = Reader::new(FakeRead::new(replies(Ok(vec![window()]), vec![replica(1, 1, None)])));
    let workloads = acquire(&mut reader, &options()).await;
    assert_eq!(workloads.catalog.as_ref().unwrap().populations.len(), 2, "original alternatives remain inspectable");
    assert!(workloads.populations.iter().all(|(_, part)| part.workload.is_none()));
    assert!(!workloads.allows_cache_fallback());
    assert!(
        workloads
            .requested
            .outcome
            .outcomes()
            .iter()
            .any(|source| { source.source == sources::QUERY_STORE.name && source.state == SourceState::Unavailable })
    );
    assert_eq!(CollectionStop::from_error(reader.retirement_reason().unwrap()), CollectionStop::SourceChanged);
    assert!(!reader.is_population_batch(), "provisional datasets/definitions are released on native authority loss");
    assert_eq!(reader.queries(), 14);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn empty_duplicate_or_malformed_final_authority_keeps_its_original_failure_and_forbids_fallback() {
    for (rows, expected) in [
        (vec![], crate::row::invalid_data()),
        (vec![window(), window()], CollectionStop::RowLimit.error()),
        (
            vec![replace(&window(), &[("window_clock", Val::Text("not-a-native-clock".into()))])],
            crate::row::invalid_data(),
        ),
    ] {
        let mut reader = Reader::new(FakeRead::new(replies(Ok(rows), groups())));
        let mut workloads = acquire(&mut reader, &options()).await;
        assert!(workloads.stop_followup);
        assert!(!workloads.allows_cache_fallback(), "a failed final proof cannot start an independent cache read");
        assert!(!workloads.has_pending_compilation());
        assert!(workloads.requested.workload.is_none());
        assert!(workloads.populations.iter().all(|(_, part)| part.workload.is_none() && part.database.is_none()));
        for part in std::iter::once(&workloads.requested).chain(workloads.populations.iter().map(|(_, part)| part)) {
            let outcomes = part.outcome.outcomes();
            let source = outcomes.iter().find(|source| source.source == sources::QUERY_STORE.name).unwrap();
            assert_eq!(source.state, SourceState::Unavailable);
            assert_eq!(source.reason_text(), Some(expected.message.as_str()));
        }
        let mut pressure = culprit_model::resources::Pressure::default();
        let mut coverage = Coverage::default();
        let compilation = workloads.take_compilation().attach(&mut pressure, &mut coverage);
        assert!(compilation.is_none());
        let outcomes = coverage.outcomes();
        let compiler = outcomes.iter().find(|source| source.source == sources::QUERY_COMPILATION.name).unwrap();
        assert_eq!(compiler.state, SourceState::Unavailable);
        assert_eq!(compiler.reason_text(), Some(expected.message.as_str()));
        assert_eq!(reader.queries(), 12, "no catalog or fresh native source follows the failed final proof");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_whole_batch_row_cap_keeps_its_original_reason_and_cannot_restart_as_a_plan_cache_fallback() {
    let mut script = vec![Ok(vec![layout_row()])];
    script.extend((0..10).map(|_| Ok(vec![NativeRow::of(&[]); 10_000])));
    let mut reader = Reader::new(FakeRead::new(script));
    reader.prepare_population_batch(1, 60).await.unwrap();
    for _ in 0..9 {
        reader.read_rows("SELECT /* culprit */ bounded test rows").await.unwrap();
    }
    let error = reader.read_rows("SELECT /* culprit */ bounded test rows").await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
    let workloads = acquire(&mut reader, &options()).await;
    assert!(!workloads.allows_cache_fallback(), "the retired owner forbids a new native budget/session");
    assert!(workloads.stop_followup);
    let source = workloads
        .requested
        .outcome
        .outcomes()
        .into_iter()
        .find(|source| source.source == sources::QUERY_STORE.name)
        .unwrap();
    assert_eq!(source.state, SourceState::Unavailable);
    assert_eq!(source.reason_text(), Some(error.message.as_str()));
    assert_eq!(reader.queries(), 11, "no discovery or fallback SQL follows the cumulative stop");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn failed_final_native_verification_preserves_unconfirmed_closure_without_any_later_native_work() {
    let mut native = FakeRead::new(replies(
        Err(crate::session::ReadError::Stopped(CollectionStop::CancellationUnconfirmed)),
        groups(),
    ));
    native.shutdown = SourceShutdown::Unconfirmed;
    let mut reader = Reader::new(native);
    let workloads = acquire(&mut reader, &options()).await;
    assert!(workloads.populations.iter().all(|(_, part)| part.workload.is_none()));
    assert!(!workloads.allows_cache_fallback());
    assert_eq!(reader.queries(), 12, "no layout/catalog SQL follows the failed owner check");
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
}

#[tokio::test]
async fn successful_empty_catalog_retains_independent_observed_workloads_through_final_source_verification() {
    let mut script = replies(Ok(vec![window()]), vec![]);
    script[1] = Ok(vec![]);
    let mut reader = Reader::new(FakeRead::new(script));
    let workloads = acquire(&mut reader, &options()).await;
    assert_eq!(workloads.populations.len(), 2);
    assert!(!workloads.catalog.as_ref().unwrap().has_complete_membership());
    assert!(matches!(
        workloads.catalog.as_ref().unwrap().membership,
        RuntimePopulationMembership::ObservedWindow { .. }
    ));
    assert_eq!(workloads.populations[0].1.workload.as_ref().unwrap().total_time_ms, 4.0);
    assert_eq!(workloads.populations[1].1.workload.as_ref().unwrap().total_time_ms, 40.0);
    for (population, part) in &workloads.populations {
        let workload = part.workload.as_ref().unwrap();
        let catalog = workload.population_catalog.as_ref().unwrap();
        assert!(catalog.contains(population));
        assert!(!catalog.has_complete_membership());
        assert!(catalog.membership.matches_window(workload.window_start.as_deref(), workload.window_end.as_deref()));
    }
    assert!(workloads.requested.workload.is_none());
    assert!(!workloads.allows_cache_fallback());
    assert_eq!(reader.queries(), 14, "the same summary and existing final batch checks are reused");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn empty_catalog_without_observed_rows_never_starts_fresh_cache_or_claims_healthy_empty() {
    let mut reader = Reader::new(FakeRead::new(vec![Ok(vec![layout()]), Ok(vec![]), Ok(vec![window()]), Ok(vec![])]));
    let workloads = acquire(&mut reader, &options()).await;
    assert!(workloads.requested.workload.is_none());
    assert!(workloads.populations.is_empty());
    assert!(workloads.catalog.is_none());
    assert!(!workloads.allows_cache_fallback());
    let outcome = workloads.requested.outcome.outcomes();
    assert_eq!(
        outcome.iter().find(|row| row.source == sources::QUERY_STORE.name).unwrap().state,
        SourceState::Unavailable
    );
    assert_eq!(reader.queries(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
