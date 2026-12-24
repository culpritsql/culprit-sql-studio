//! The host schedules independent reads on separate pooled sessions.
//! The pool must still confirm shutdown before the readings can leave the driver.
use crate::{MssqlProvider, execution, probe, query_store, read::ReadSession};
use culprit_model::{Result, snapshot_options::SnapshotOptions};
use culprit_mssql_knowledge::scan::{MssqlAcquisition, acquisition::ScanRequest};

#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::scan::coverage::{
    index_usage_unreadable, plan_cache_unreadable, query_store_account, server_state_unreadable, unparsed_plans,
};
#[cfg(test)]
use culprit_mssql_knowledge::{
    catalog::reads::{database_properties::collect_posture, indexes::lifetime::usage_counted_since},
    scan::{
        catalog::{collect_index_usage_lifetime, restrict_catalog_scope},
        fixtures::{WorkloadPart, collect_workload},
        resources::resource_part,
    },
};

pub(crate) struct Scan<'a>(pub(crate) &'a MssqlProvider);

impl culprit_mssql_knowledge::scan::ScanSessions for Scan<'_> {
    type Session = ReadSession;
    fn open(&self, budget: culprit_protocol::CollectionBudget) -> Self::Session {
        ReadSession::new(self.0.pool.clone(), budget)
    }
    fn query_store(&self) -> query_store::reader::Reader<Self::Session> {
        query_store::reader::open(self.0.pool.clone())
    }
    fn operations(&self) -> Self::Session {
        self.open(execution::operations_budget())
    }
    fn resource_history(&self) -> Self::Session {
        self.open(execution::resource_history_budget())
    }
    fn resource_counters(&self) -> Self::Session {
        self.open(execution::resource_counter_budget())
    }
    fn endpoint(&self) -> (&str, u16) {
        (&self.0.endpoint_host, self.0.endpoint_port)
    }
    fn observation_identity(&self) -> Result<culprit_model::CaptureIdentity> {
        culprit_admission::observation_identity()
    }
}

pub(super) async fn acquire(
    provider: &MssqlProvider,
    connection: &str,
    options: &SnapshotOptions,
    automatic: bool,
) -> Result<MssqlAcquisition> {
    let request = ScanRequest::start(connection, provider.environment, provider.pool.engine(), options, automatic)?;
    let probe = provider.pool.observe(|c| Box::pin(probe::run(c))).await?;
    let sessions = Scan(provider);
    let scan = request.bind(&sessions, probe);
    let (workloads, schema, server, resources) =
        tokio::join!(scan.workloads(), scan.schema(), scan.server(), scan.resources(),);
    provider.pool.ensure_available()?;
    let result = scan.finish(workloads?, schema?, server?, resources?).await;
    provider.pool.ensure_available()?;
    result
}

#[cfg(test)]
mod tests {

    #[tokio::test]
    async fn readable_probe_collects_settings_and_reads_query_store_workload_to_completion() {
        use crate::query_store::window_sql::tests::{layout_row, row as window_row};
        use crate::resources::test_support::{FakeRead, replace};
        use crate::{query_store::Reader, sources, value::Val};
        use culprit_model::{SourceState, snapshot_options::SnapshotOptions};
        use culprit_mssql_knowledge::catalog::reads::settings::fixture::{assert_outcome, options, probe_coverage};

        let options_row = replace(
            &options(),
            &[("actual_state", Val::Int(2)), ("actual_state_desc", Val::Text("READ_WRITE".into()))],
        );
        let (probe, mut coverage) = probe_coverage(Some("13"), "13.0", 3, Some(Ok(vec![options_row]))).await;
        assert_outcome(&coverage, &sources::QUERY_STORE_SETTINGS, SourceState::Collected, None);
        assert!(coverage.outcomes().iter().all(|row| row.source != sources::QUERY_STORE.name));

        let layout = replace(&layout_row(), &[("waits", Val::Int(0))]);
        let window = replace(
            &window_row(),
            &[("database_name", Val::Text(probe.database.clone())), ("wait_stats_capture_mode_desc", Val::Null)],
        );
        let mut native = FakeRead::new(vec![
            Ok(vec![layout]),
            Ok(vec![window.clone()]),
            Ok(vec![]),       // Runtime statistics.
            Ok(vec![]),       // Missing-index askers.
            Ok(vec![]),       // Timeline interval layout.
            Ok(vec![]),       // Timeline points.
            Ok(vec![window]), // Final window verification.
        ]);
        let provider = crate::MssqlProvider {
            endpoint_host: "fixture.invalid".into(),
            endpoint_port: 1,
            environment: culprit_model::Environment::Development,
            pool: std::sync::Arc::new(crate::conn::Pool::new(
                crate::test_support::config(1, &probe.database, "unused", "culprit"),
                None,
            )),
        };
        let options = SnapshotOptions::default().with_window_minutes(60).unwrap();
        let (part, _) = super::collect_workload(&super::Scan(&provider), &probe, &options, || Reader::new(&mut native))
            .await
            .unwrap();
        assert_eq!(native.closed, 1);
        coverage.merge(part.outcome);
        assert_outcome(&coverage, &sources::QUERY_STORE, SourceState::Empty, None);
        assert_outcome(&coverage, &sources::QUERY_STORE_SETTINGS, SourceState::Collected, None);
    }

    fn cache_result(coverage: culprit_model::Coverage, plan_errors: usize) -> crate::workload::WorkloadResult {
        let mut workload = culprit_mssql_knowledge::query_store::reads::workload::history::fixture::demo_workload();
        workload.kind = Some(culprit_model::WorkloadKind::PlanCache);
        assert!(!workload.queries.is_empty(), "the regression must preserve a real populated workload");
        crate::workload::WorkloadResult {
            database: None,
            workload,
            query_identities: Default::default(),
            compilation_statements: Default::default(),
            waits: vec![],
            plans_parsed: 1,
            plan_errors,
            coverage,
        }
    }

    #[test]
    fn partial_cache_binding_or_statistics_coverage_survives_normal_scan_admission_with_valid_runtime() {
        // A missing/changed binding and the bounded proof ceiling use the same native payload-coverage outcome.
        // Admission must preserve that state regardless of how many valid runtime rows were decoded.
        for reason in [
            culprit_model::message!("provider.mssql.plan_cache.partial_payloads"),
            culprit_model::message!("provider.mssql.plan_cache.partial_statistics"),
        ] {
            let mut source = culprit_model::Coverage::default();
            source.partial(&crate::sources::PLAN_CACHE, reason.clone());
            let result = cache_result(source, 2);
            let expected_time = result.workload.total_time_ms;
            let expected_executions = result.workload.total_executions;
            let expected_queries = result.workload.queries.len();
            let mut part = super::WorkloadPart::default();
            let result = part.outcome.read(&crate::sources::PLAN_CACHE, Ok(result)).unwrap();
            part.accept(&crate::sources::PLAN_CACHE, culprit_model::Capability::PlanCache, result);
            let workload = part.workload.as_ref().unwrap();
            assert_eq!(workload.total_time_ms, expected_time);
            assert_eq!(workload.total_executions, expected_executions);
            assert_eq!(workload.queries.len(), expected_queries);
            let outcomes = part.outcome.outcomes();
            let source = outcomes.iter().find(|source| source.source == crate::sources::PLAN_CACHE.name).unwrap();
            assert_eq!(source.state, culprit_model::SourceState::Partial);
            assert_eq!(source.reason.as_ref().and_then(culprit_model::LocalizedText::source), Some(&reason));
            assert!(part.outcome.has(culprit_model::Capability::PlanCache));
            assert!(
                part.outcome.has(culprit_model::Capability::QueryPlans),
                "available plans remain useful without claiming complete coverage"
            );
            let (_, _, notes) = part.outcome.finish();
            assert!(notes.iter().any(
                |note| note.collector == crate::sources::PLAN_CACHE.name && note.message.source() == Some(&reason)
            ));
            assert!(
                notes
                    .iter()
                    .any(|note| note.collector == "plans" && note.message.source() == Some(&super::unparsed_plans(2)))
            );
        }
    }

    #[test]
    fn fully_collected_workload_results_keep_success_and_do_not_invent_missing_plan_notes() {
        for (source, capability) in [
            (&crate::sources::PLAN_CACHE, culprit_model::Capability::PlanCache),
            (&crate::sources::QUERY_STORE, culprit_model::Capability::IntervalHistory),
        ] {
            let mut part = super::WorkloadPart::default();
            let result = part.outcome.read(source, Ok(cache_result(Default::default(), 0))).unwrap();
            part.accept(source, capability, result);
            assert_eq!(part.outcome.outcomes()[0].state, culprit_model::SourceState::Collected);
            assert!(part.outcome.has(capability));
            assert!(part.outcome.finish().2.is_empty());
        }
    }

    #[test]
    fn limited_catalog_visibility_cannot_turn_empty_sources_into_proven_absence_or_hide_a_failure() {
        let mut coverage = culprit_model::Coverage::default();
        for source in crate::sources::SCHEMA {
            coverage.read(source, Ok(()));
            coverage.completed(source, 0);
        }
        coverage.source_failed(&crate::sources::INDEXES, &culprit_mssql_knowledge::catalog::visibility::unavailable());
        let failed_reason = coverage
            .outcomes()
            .into_iter()
            .find(|outcome| outcome.source == crate::sources::INDEXES.name)
            .unwrap()
            .reason;
        super::restrict_catalog_scope(&mut coverage, super::probe::permission_unknown("VIEW DEFINITION"));
        for outcome in coverage.outcomes() {
            assert_eq!(outcome.state, culprit_model::SourceState::Partial, "{}", outcome.source);
            if outcome.source == crate::sources::INDEXES.name {
                assert_eq!(outcome.reason, failed_reason, "limited visibility cannot replace a recorded failure");
            } else {
                assert_eq!(
                    outcome.reason.as_ref().and_then(culprit_model::LocalizedText::source),
                    Some(&super::probe::permission_unknown("VIEW DEFINITION"))
                );
            }
        }
    }

    #[tokio::test]
    async fn scan_counter_lifetime_selects_the_original_catalog_name_without_an_extra_read_or_denial_fallback() {
        use crate::{
            resources::test_support::FakeRead,
            value::{Rec, Val},
        };
        let mut probe = crate::probe::tests::probe(crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE, false);
        probe.started_at = Some("2020-01-01T04:00:00Z".into());
        let original = Rec::of(&[("auto_close", Val::Int(0)), ("created", Val::Text("2020-01-01T06:00:00Z".into()))]);
        let mut native = FakeRead::new(vec![Ok(vec![original.clone()])]);
        assert_eq!(
            super::usage_counted_since(&mut native, probe.started_at.as_deref(), chrono::Utc::now)
                .await
                .unwrap()
                .as_deref(),
            Some("2020-01-01T06:00:00Z")
        );
        assert_eq!(native.calls.len(), 1);
        assert!(native.calls[0].sql.starts_with(culprit_mssql_knowledge::database_identity::catalog::BINDING));
        assert!(native.calls[0].sql.contains("FROM sys.databases WHERE name=@culprit_catalog_current_name"));
        assert!(!native.calls[0].sql.contains("database_id = DB_ID()"));
        use crate::resources::test_support::replace;
        let server_start = Some("2021-01-01T00:00:00Z");
        let denied = culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, "fixture denied");
        for (started_at, reply, unknown) in [
            (server_start, Ok(vec![original.clone()]), false),
            (None, Ok(vec![original.clone()]), true),
            (Some("invalid"), Ok(vec![original.clone()]), true),
            (server_start, Ok(vec![replace(&original, &[("auto_close", Val::Null)])]), true),
            (server_start, Ok(vec![replace(&original, &[("auto_close", Val::Int(2))])]), true),
            (server_start, Err(denied.into()), true),
        ] {
            probe.started_at = started_at.map(str::to_owned);
            let mut native = FakeRead::new(vec![reply]);
            let mut coverage = culprit_model::Coverage::default();
            coverage.completed(&crate::sources::INDEXES, 1);
            let mut catalog =
                FakeRead::new(vec![Ok(vec![culprit_mssql_knowledge::catalog::reads::indexes::fixture::row()])]);
            let mut indexes = crate::indexes::application(&mut catalog, true).await.unwrap().table_indexes;
            let index = &mut indexes[0];
            let reads = index.row.reads;
            let writes = index.row.writes;
            super::collect_index_usage_lifetime(&mut native, &probe, std::slice::from_mut(index), &mut coverage).await;
            assert_eq!((index.row.reads, index.row.writes), (reads, writes));
            // Without a known start, the counters prove nothing about the time before this scan.
            assert_eq!(index.row.counters_since.is_some(), unknown);
            assert_eq!(coverage.outcomes()[0].state, culprit_model::SourceState::Collected);
            let notes = coverage.finish().2;
            assert_eq!(notes.len(), usize::from(unknown));
            if unknown {
                assert_eq!(
                    notes[0].message.source(),
                    Some(&culprit_model::message!("provider.mssql.index_usage.lifetime_unknown"))
                );
            }
            assert_eq!(native.calls.len(), 1);
        }
    }

    #[tokio::test]
    async fn database_posture_requires_one_visible_nonnegative_session_count() {
        use crate::{
            resources::test_support::FakeRead,
            value::{Rec, Val},
        };
        let mut probe = crate::probe::tests::probe(3, false);
        let row = |value| Rec::of(&[("unencrypted_sessions", value)]);
        let zero = row(Val::Int(0));
        for (rows, expected) in [
            (vec![zero.clone()], Some(0)),
            (vec![], None),
            (vec![zero.clone(), zero.clone()], None),
            (vec![row(Val::Int(-1))], None),
            (vec![row(Val::Null)], None),
        ] {
            let mut reader = FakeRead::new(vec![Ok(rows)]);
            let mut coverage = culprit_model::Coverage::default();
            let observed = super::collect_posture(&mut reader, &probe, None, &mut coverage).await;
            assert_eq!(observed.and_then(|posture| posture.unencrypted_sessions), expected);
            let source = culprit_mssql_knowledge::sources::UNENCRYPTED_SESSIONS.name;
            let outcomes = coverage.outcomes();
            let [outcome] = &outcomes[..] else { panic!("one read, one outcome: {outcomes:?}") };
            assert!(
                outcome.source == source
                    && (outcome.state == culprit_model::SourceState::Collected) == expected.is_some()
            );
            assert_eq!(reader.calls.len(), 1);
        }
        probe.can_view_database_state = Some(false);
        let mut reader = FakeRead::new(vec![]);
        let mut coverage = culprit_model::Coverage::default();
        assert!(super::collect_posture(&mut reader, &probe, None, &mut coverage).await.is_none());
        assert!(reader.calls.is_empty() && coverage.outcomes().is_empty());
    }

    #[tokio::test]
    async fn a_shared_resource_read_populates_both_snapshot_consumers_and_coverage() {
        use crate::resources;
        use crate::resources::test_support::FakeRead;
        use culprit_mssql_knowledge::resources::reads::history::fixture::row;
        let mut io = FakeRead::new(vec![Ok(vec![row("2020-01-01T06:00:15Z")])]);
        let samples = resources::retained(&mut io).await.map_err(crate::read::ReadError::into_error).unwrap();
        let part = super::resource_part(Ok(samples), true, "GRANT VIEW DATABASE STATE TO [monitor];");
        assert_eq!(part.samples.len(), 1);
        assert_eq!(part.samples[0].value(crate::resources::Metric::Memory), None);
        assert_eq!(part.signals.len(), 1);
        assert_eq!(part.signals[0].key, culprit_model::resources::signal_id::DATA_IO);
        assert!(part.outcome.has(culprit_model::Capability::ResourceUsage));
        let outcomes = part.outcome.outcomes();
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.iter().all(|outcome| outcome.state == culprit_model::SourceState::Collected));
        assert_eq!(io.calls.len(), 1);
    }
    #[test]
    fn failed_resource_reads_lock_only_resource_capabilities_and_retain_the_exact_grant() {
        let grant = "GRANT VIEW DATABASE STATE TO [monitor];";
        let part = super::resource_part(
            Err(culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, "fixture denied")),
            true,
            grant,
        );
        assert!(part.samples.is_empty());
        assert!(part.signals.is_empty());
        assert!(part.outcome.outcomes().iter().all(|outcome| outcome.state == culprit_model::SourceState::Unavailable));
        let (have, missing, notes) = part.outcome.finish();
        assert!(have.is_empty());
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].capability, culprit_model::Capability::ResourceUsage);
        assert_eq!(missing[0].fix.as_ref().map(culprit_model::LocalizedText::text), Some(grant));
        assert_eq!(notes.len(), 2);
    }
}

#[cfg(test)]
mod native_tests;
