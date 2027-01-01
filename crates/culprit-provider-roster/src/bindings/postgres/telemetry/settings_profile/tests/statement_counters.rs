//! The counter route reuses its sibling Settings test's SAME held streaming reader and guard.

use super::*;
use culprit_model::{
    CaptureIdentity,
    coverage::UnreadAnswer,
    error::{ErrorCode, SourceRefusal},
    error_detail::CollectionStop,
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::{MeasurementValue, RuntimeMetricKey},
    time::canonical_time,
    workload::StatementOrigin,
};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, RecipePurpose, SourcePartition, SourceShutdown, StatementCounterSample,
    TelemetryRange, TelemetryStream, query_definitions::seen::SeenStatement,
};

const POINT: &str = "2026-11-15T10:00:00.015001Z";
const ENTRY: &str = "2026-11-13T05:00:00.000001Z";
const EXTREMA: &str = "2026-11-15T09:00:00.000002Z";

fn counter_request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::StatementCounters),
        budget: Read::Page(PageRead::StatementCounters).bounded(&CollectionBudget::default()),
    }
}
fn metadata_row(writable: bool, at: &str, max: Option<&str>) -> Row {
    metadata_of("18", "1.12", writable, at, max)
}
fn metadata_of(major: &str, extension: &str, writable: bool, at: &str, max: Option<&str>) -> Row {
    let columns = culprit_postgres_provider::native_test_support::inspection::guarded_columns(extension).unwrap();
    let columns = serde_json::to_string(&columns).unwrap();
    test_support::row(&[
        ("build", Some(&format!("PostgreSQL {major}.0"))),
        ("database_oid", Some("16384")),
        ("database", Some("shop")),
        ("version", Some(&format!("{major}0000"))),
        ("block_bytes", Some("8192")),
        ("standby", Some(if writable { "f" } else { "t" })),
        ("started_at", Some(START)),
        ("observed_at", Some(at)),
        ("full_visibility", Some("t")),
        ("replay_pause_requested_access", Some("f")),
        ("replay_pause_state_access", Some("f")),
        ("pgss_schema", Some("public")),
        ("pgss_columns", Some(&columns)),
        ("pgss_info", Some("t")),
        ("pgss_version", Some(extension)),
        ("pgss_max_entries", max),
    ])
}
fn point(user: &str, toplevel: bool) -> Row {
    point_at(POINT, user, toplevel, "9007199254740993")
}
fn point_at(time: &str, user: &str, toplevel: bool, calls: &str) -> Row {
    test_support::row(&[
        ("userid", Some(user)),
        ("dbid", Some("16384")),
        ("queryid", Some("-9223372036854775808")),
        ("toplevel", Some(if toplevel { "t" } else { "f" })),
        ("observed_at", Some(time)),
        ("all_reset", Some(ENTRY)),
        ("removals", Some("3")),
        ("stats_since", Some(ENTRY)),
        ("minmax_stats_since", Some(EXTREMA)),
        ("calls", Some(calls)),
        ("rows", Some("0")),
        ("total_exec_time", Some("3.5")),
        ("mean_exec_time", Some("0.5")),
        ("min_exec_time", Some("0.1")),
        ("max_exec_time", Some("1")),
        ("stddev_exec_time", Some("0.2")),
        ("plans", Some("0")),
        ("temp_blks_read", Some("0")),
        ("temp_blks_written", Some("7")),
    ])
}
async fn counter_reader(
    request: &CollectionRequest,
    writable: bool,
) -> (PostgresSnapshotReader<ScriptedSession>, Arc<AtomicBool>) {
    let (mut reader, active) = reader(request, writable).await;
    reader.select_fixture(PageRead::StatementCounters, Some(reader.fixture_io().profile.clone()));
    reader.fixture_io_mut().original.replies = [
        Ok(vec![metadata_row(writable, FROM, Some("5000"))]),
        Ok(vec![test_support::member_at("127.0.0.1", INITIAL_MEMBER)]),
        Ok(vec![point("10", true), point("11", false)]),
        Ok(vec![metadata_row(writable, FINAL_METADATA, Some("5000"))]),
        Ok(vec![test_support::member_at("127.0.0.1", UNTIL)]),
    ]
    .into();
    (reader, active)
}
fn block(record: &TelemetryRecord) -> &[StatementCounterSample] {
    let TelemetryRecord::Operational(culprit_core::Observation {
        body: culprit_core::ObservationBody::StatementCounterBlock(block),
        ..
    }) = record
    else {
        panic!("native counter points only")
    };
    &block.samples
}
#[tokio::test]
async fn same_held_counter_reader_uses_six_charges_exact_native_entries_and_no_text_or_page_dispatch() {
    let roster = culprit_postgres_provider::native_test_support::inspection::roster();
    for writable in [true, false] {
        let request = counter_request();
        let (reader, _) = counter_reader(&request, writable).await;
        let mut source = bound_source(reader, &request).unwrap();
        let original = source.describe().await.unwrap();
        assert!(matches!(original.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
        assert!(original.target.database().unwrap().incarnation.is_none());
        let rows = read_stream(&mut source, TelemetryStream::OperationalSamples).await.unwrap();
        assert_eq!(source.query_count(), 4, "only setup/metadata/member/body before final witnesses");
        assert_eq!(rows.len(), 2, "both statements share a record, and one has the sums of all");
        let [first, second] = block(&rows[0]) else { panic!("two statements") };
        let (first, second) = (first.clone(), second.clone());
        let completed = original.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(source.query_count(), 6);
        let questions = &culprit_postgres_provider::reads::DECLARED_READS.questions;
        let searched = crate::searched::is_searched_for_incidents(questions, "postgres.statement-counters", &completed);
        assert_eq!(searched, Some(true), "a counter that jumps opens an incident");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.reader().fixture_io().original.calls.len(), 5);
        assert_eq!(
            source
                .reader()
                .fixture_io()
                .original
                .calls
                .iter()
                .filter(|sql| sql.contains("\"public\".\"pg_stat_statements\"(false)"))
                .count(),
            1
        );
        assert!(
            source
                .reader()
                .fixture_io()
                .original
                .calls
                .iter()
                .all(|sql| !sql.contains("\"public\".\"pg_stat_statements\"(true)")
                    && !sql.contains("octet_length(s.query)"))
        );
        let native = completed.observation.snapshot_acquisition_context().unwrap();
        assert_eq!(native.partition, completed.partition);
        assert_eq!(native.database_writable, Some(writable));
        assert_eq!(first.reset, culprit_model::time::ResetMarker::At(canonical_time(ENTRY).unwrap()));
        assert_eq!(
            first.distributions[0].extrema_reset,
            culprit_model::time::ResetMarker::At(canonical_time(EXTREMA).unwrap())
        );
        assert_ne!(first.identity, second.identity, "users and nesting are independent populations");
        assert!(first.totals.iter().any(|metric| metric.key == RuntimeMetricKey::Executions
            && metric.total == MeasurementValue::count(9_007_199_254_740_993)));
        let capture = CaptureIdentity { observation_id: "native-guarded-counters".into(), revision: None };
        let mut observations = Vec::new();
        for row in rows {
            let exported =
                ExportedRecord::new_in(&completed, &capture, row, roster.require(&completed.target.engine()).unwrap())
                    .unwrap();
            let replayed: ExportedRecord = serde_json::from_slice(&serde_json::to_vec(&exported).unwrap()).unwrap();
            assert_eq!(exported, replayed);
            let TelemetryRecord::Operational(observation) = replayed.record else { panic!() };
            observations.push(observation);
        }
        let counters =
            culprit_core::telemetry::SourceObservation::statement_counter_snapshot(&completed, observations).unwrap();
        assert!(counters.is_valid());
        assert_eq!(counters.context.as_deref(), Some(native));
        let read = counters.read(true).unwrap();
        let read: Vec<_> = read.points().iter().map(|point| point.sample().clone()).collect();
        assert_eq!(read, [first, second]);
    }
}
/// Knows the SQL of the one top-level statement, or nothing because the disk is full.
struct Sessions {
    is_broken: bool,
}

#[async_trait::async_trait]
impl culprit_protocol::query_definitions::seen::SeenStatements for Sessions {
    async fn known(&self, _: &CollectionTarget, ids: &[String]) -> Result<Vec<Option<SeenStatement>>> {
        assert_eq!(ids, ["-9223372036854775808"], "a nested statement has no place");
        if self.is_broken {
            return Err(Error::invalid("the disk is full"));
        }
        let grammar = culprit_postgres_portable::PROFILE.grammar();
        Ok(vec![Some(SeenStatement {
            query_id: ids[0].clone(),
            user_id: "10".into(),
            seen_at: culprit_model::UtcInstant::parse(FROM).unwrap(),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: None,
            sql: DefinitionPayload::sql_with_grammar("SELECT total FROM orders WHERE customer = 'Berta'", grammar),
        })])
    }
    async fn keep(&self, _: &CollectionTarget, _: Vec<SeenStatement>) -> Result<()> {
        panic!("a read of the counters only asks what the polls have learned")
    }
}

/// The server isn't asked for the texts, and a read is as good as before if nobody can say them.
#[tokio::test]
async fn the_sql_that_sessions_have_shown_arrives_as_the_last_record_of_a_read_and_costs_no_question() {
    let roster = culprit_postgres_provider::native_test_support::inspection::roster();
    for is_broken in [false, true] {
        let request = counter_request();
        let (reader, _) = counter_reader(&request, true).await;
        let reader = reader.with_seen_statements(Some(Arc::new(Sessions { is_broken })));
        let mut source = bound_source(reader, &request).unwrap();
        let original = source.describe().await.unwrap();
        let rows = read_stream(&mut source, TelemetryStream::OperationalSamples).await.unwrap();
        assert_eq!(rows.len(), if is_broken { 2 } else { 3 });
        let completed = original.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert_eq!(source.query_count(), 6);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        let capture = CaptureIdentity { observation_id: "counters-with-their-sql".into(), revision: None };
        let engine = roster.require(&completed.target.engine()).unwrap();
        let rows = rows.into_iter().map(|row| {
            let exported = ExportedRecord::new_in(&completed, &capture, row, engine).unwrap();
            match exported.record {
                TelemetryRecord::Operational(row) => row,
                other => panic!("{other:?}"),
            }
        });
        let read = culprit_core::telemetry::SourceObservation::statement_counter_snapshot(&completed, rows.collect());
        let read = read.unwrap();
        let read = read.read(true).unwrap();
        assert_eq!(read.points().len(), 2);
        assert_eq!(read.shown().is_none(), is_broken);
        let not_stored = UnreadAnswer::Stopped(CollectionStop::StorageFailed);
        assert_eq!(read.coverage().unread_texts, is_broken.then_some(not_stored), "the report says why");
        if let Some((record, shown)) = read.shown() {
            let [one] = &shown.definitions[..] else { panic!("{shown:?}") };
            assert_eq!((record, &one.identity), (2, &read.points()[0].sample().identity));
            let sql = one.sql.whole_text().unwrap();
            assert!(sql.contains("FROM orders") && !sql.contains("Berta"), "{sql}");
        }
    }
}

/// Every release that the read is approved for arrives under the built-in policy, also those that don't say since when
/// they count an entry.
#[tokio::test]
async fn every_approved_release_gives_its_counters_and_an_older_one_no_start_of_an_entry() {
    for (major, extension) in
        [("14", "1.9"), ("15", "1.10"), ("16", "1.10"), ("17", "1.11"), ("18", "1.12"), ("19", "1.13"), ("20", "1.14")]
    {
        let request = counter_request();
        let (mut reader, _) = counter_reader(&request, true).await;
        let profile = builtin_profile("postgres.statement-counters", &request);
        reader.fixture_io_mut().profile = profile.clone();
        reader.select_fixture(PageRead::StatementCounters, Some(profile));
        let replies = &mut reader.fixture_io_mut().original.replies;
        for (at, time) in [(0, FROM), (3, FINAL_METADATA)] {
            replies[at] = Ok(vec![metadata_of(major, extension, true, time, Some("5000"))]);
        }
        let starts = !matches!(major, "14" | "15" | "16");
        if !starts {
            let point = point("10", true);
            let names = ["userid", "dbid", "queryid", "toplevel", "observed_at", "calls", "rows", "total_exec_time"];
            replies[2] = Ok(vec![Row::from_fields(names.map(|name| (name.to_owned(), point.text(name))))]);
        }
        let mut source = bound_source(reader, &request).unwrap();
        source.describe().await.unwrap();
        let rows = read_stream(&mut source, TelemetryStream::OperationalSamples).await.unwrap();
        let sample = &block(&rows[0])[0];
        assert_eq!(sample.identity.qualifiers.contains_key("stats_since"), starts, "{major}");
        assert_eq!(sample.reset == culprit_model::time::ResetMarker::Unknown, !starts, "{major}");
        let sql = &source.reader().fixture_io().original.calls[2];
        assert_eq!(sql.contains("s.stats_since"), starts, "{major}: {sql}");
        source.finish().await.unwrap();
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_release_without_complete_counters_is_named_before_anything_is_read_from_it() {
    let request = counter_request();
    let (mut reader, _) = counter_reader(&request, true).await;
    let profile = builtin_profile("postgres.statement-counters", &request);
    reader.fixture_io_mut().profile = profile.clone();
    reader.select_fixture(PageRead::StatementCounters, Some(profile));
    reader.fixture_io_mut().original.replies[0] = Ok(vec![metadata_of("13", "1.9", true, FROM, Some("5000"))]);
    let mut source = bound_source(reader, &request).unwrap();
    let refused = source.describe().await.unwrap_err();
    let approved = ["14", "15", "16", "17", "18", "19"].map(|major| format!("PostgreSQL {major}"));
    let refusal = SourceRefusal::unapproved_release("PostgreSQL 13", &approved.each_ref().map(String::as_str));
    assert_eq!(refused.diagnostic().unwrap().refusal, Some(refusal));
    assert!(refused.message.contains("PostgreSQL 13"), "{}", refused.message);
    assert_eq!(source.reader().fixture_io().original.calls.len(), 1, "it asks only for the release");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn native_entry_bound_not_a_small_database_limit_controls_admission_before_the_srf() {
    for maximum in [None, Some("0"), Some("100001"), Some("2147483647")] {
        let mut request = counter_request();
        request.budget.max_snapshot_rows = 1;
        let (mut reader, _) = counter_reader(&request, true).await;
        reader.fixture_io_mut().original.replies[0] = Ok(vec![metadata_row(true, FROM, maximum)]);
        let mut source = bound_source(reader, &request).unwrap();
        assert_eq!(source.describe().await.unwrap_err().code, ErrorCode::Unsupported);
        assert_eq!(source.query_count(), 2, "setup and original metadata only");
        assert!(
            source
                .reader()
                .fixture_io()
                .original
                .calls
                .iter()
                .all(|sql| !sql.contains("\"public\".\"pg_stat_statements\"(false)"))
        );
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn missing_visibility_or_extension_catalog_never_admits_native_counter_work() {
    for case in ["visibility", "catalog"] {
        let request = counter_request();
        let (mut reader, _) = counter_reader(&request, true).await;
        if case == "catalog" {
            reader.fixture_io_mut().original.replies[0] =
                Ok(vec![test_support::metadata_at(180006, "f", START, true, FROM)]);
        } else {
            // The actual missing-permission metadata row also has no extension catalog.
            reader.fixture_io_mut().original.replies[0] =
                Ok(vec![test_support::metadata_at(180006, "f", START, false, FROM)]);
        }
        let mut source = bound_source(reader, &request).unwrap();
        assert_eq!(
            source.describe().await.unwrap_err().code,
            if case == "visibility" { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported }
        );
        assert_eq!(source.query_count(), 2);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn caller_five_cannot_complete_the_new_counter_population_or_refill() {
    let mut request = counter_request();
    request.budget.max_queries = 5;
    let (reader, _) = counter_reader(&request, true).await;
    let mut source = bound_source(reader, &request).unwrap();
    source.describe().await.unwrap();
    assert_eq!(read_stream(&mut source, TelemetryStream::OperationalSamples).await.unwrap().len(), 2);
    assert_eq!(CollectionStop::from_error(&source.finish().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 5);
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

/// The reads of one provider follow one another. Each compares itself with the last one that was complete.
#[tokio::test]
async fn a_read_lists_what_has_run_since_the_last_complete_one_and_names_both_times() {
    use culprit_protocol::{EarlierTotals, StatementPopulation};
    let last = culprit_postgres_host::native::capture::LastStatements::default();
    let read = async |second: u32, calls: [&str; 2], completes: bool| {
        let request = counter_request();
        let (mut reader, _) = counter_reader(&request, true).await;
        let time = format!("2026-11-15T10:00:00.01500{second}Z");
        let rows = [("10", true, calls[0]), ("11", false, calls[1])];
        let rows = rows.map(|(user, toplevel, calls)| point_at(&time, user, toplevel, calls));
        let replies = &mut reader.fixture_io_mut().original.replies;
        replies[2] = Ok(rows.into());
        if !completes {
            replies[4] = Ok(vec![test_support::member_at("127.0.0.2", UNTIL)]);
        }
        let mut source = bound_source(reader.following(&last), &request).unwrap();
        source.describe().await.unwrap();
        let records = read_stream(&mut source, TelemetryStream::OperationalSamples).await.unwrap();
        assert_eq!(source.finish().await.is_ok(), completes);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        let (mut listed, mut all) = (vec![], None::<StatementPopulation>);
        for record in records {
            let TelemetryRecord::Operational(row) = record else { panic!() };
            match row.body {
                culprit_core::ObservationBody::StatementCounterBlock(block) => {
                    let earlier = block.earlier.unwrap_or_default().into_iter().map(|earlier| match earlier {
                        EarlierTotals::Counted { totals, .. } => totals[0].total.clone(),
                        other => panic!("{other:?}"),
                    });
                    let now = block.samples.into_iter().map(|sample| sample.totals[0].total.clone());
                    listed.extend(earlier.chain(now));
                }
                culprit_core::ObservationBody::StatementPopulation(population) => all = Some(*population),
                other => panic!("{other:?}"),
            }
        }
        (listed, all.unwrap())
    };
    let counts = |values: &[u64]| values.iter().copied().map(MeasurementValue::count).collect::<Vec<_>>();
    let (listed, all) = read(1, ["5", "7"], true).await;
    assert_eq!((listed, all.since), (counts(&[5, 7]), None));
    assert_eq!(all.removals.map(|removals| removals.get()), Some(3));

    let (listed, all) = read(2, ["5", "8"], false).await;
    assert_eq!((listed, all.since.unwrap().unchanged), (counts(&[7, 8]), 1));

    let (listed, all) = read(3, ["5", "9"], true).await;
    assert_eq!(listed, counts(&[7, 9]), "the read in between never got to its end");
    assert_eq!(all.since.unwrap().observed_at.as_str(), "2026-11-15T10:00:00.015001Z");
}

/// A server can keep more statements than a read lists. Then the most expensive ones arrive, with the sums of all.
#[tokio::test]
async fn a_server_with_more_statements_than_a_read_lists_gives_the_most_expensive_ones_and_the_sums_of_all() {
    for (statements, chosen) in [("20048", true), ("5001", true), ("5000", false)] {
        let request = counter_request();
        let (mut reader, _) = counter_reader(&request, true).await;
        let replies = &mut reader.fixture_io_mut().original.replies;
        for (at, time) in [(0, FROM), (3, FINAL_METADATA)] {
            replies[at] = Ok(vec![metadata_row(true, time, Some("50000"))]);
        }
        replies.insert(
            2,
            Ok(vec![test_support::row(&[
                ("statements", Some(statements)),
                ("w0", Some("0.25")),
                ("w1", Some("40")),
                ("w2", Some("0")),
                ("w3", Some("8192")),
                ("w4", None),
                ("calls", Some("18014398509481986")),
                ("total_exec_time", Some("14")),
            ])]),
        );
        let mut source = bound_source(reader, &request).unwrap();
        let original = source.describe().await.unwrap();
        let rows = read_stream(&mut source, TelemetryStream::OperationalSamples).await.unwrap();
        assert_eq!(rows.len(), 2);
        let completed = original.completed(source.finish().await.unwrap()).unwrap().unwrap();
        assert!(completed.observation.covers_request());
        assert_eq!(source.query_count(), 7, "the survey is one more query");
        let calls = &source.reader().fixture_io().original.calls;
        assert_eq!(calls[3].contains("s.total_exec_time+s.total_plan_time)::float8>0.25::float8"), chosen);
        assert_eq!(calls[3].ends_with("LIMIT 5000"), chosen, "{}", calls[3]);
        let rows = rows.into_iter().map(|row| match row {
            TelemetryRecord::Operational(row) => row,
            other => panic!("{other:?}"),
        });
        let read = culprit_core::telemetry::SourceObservation::statement_counter_snapshot(&completed, rows.collect());
        let read = read.unwrap();
        let read = read.read(true).unwrap();
        assert_eq!((read.points().len(), read.lists_all()), (2, !chosen));
        let all = read.population().unwrap();
        assert_eq!(all.statements, if chosen { statements.parse().unwrap() } else { 2 });
        assert_eq!(all.totals[0].total, MeasurementValue::count(18_014_398_509_481_986));
        assert_eq!(all.totals.len() == 2, chosen, "a server that lists all of them needs no survey for the sums");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn counter_context_changes_and_retirement_withdraw_the_same_held_population_without_replacement() {
    for case in ["max", "member", "role", "transport", "retire", "late"] {
        let request = counter_request();
        let (mut reader, active) = counter_reader(&request, true).await;
        match case {
            "max" => {
                reader.fixture_io_mut().original.replies[3] = Ok(vec![metadata_row(true, FINAL_METADATA, Some("5001"))])
            }
            "member" => {
                reader.fixture_io_mut().original.replies[4] = Ok(vec![test_support::member_at("127.0.0.2", UNTIL)])
            }
            "role" => {
                reader.fixture_io_mut().original.replies[3] =
                    Ok(vec![metadata_row(false, FINAL_METADATA, Some("5000"))])
            }
            "transport" => reader.fixture_io_mut().change_after = Some(3),
            "retire" => reader.fixture_io_mut().retire_after = Some(3),
            "late" => reader.fixture_io_mut().late_failure = true,
            _ => unreachable!(),
        }
        let mut source = bound_source(reader, &request).unwrap();
        source.describe().await.unwrap();
        if matches!(case, "transport" | "retire" | "late") {
            assert!(read_stream(&mut source, TelemetryStream::OperationalSamples).await.is_err(), "{case}");
            assert_eq!(source.query_count(), 4);
        } else {
            read_stream(&mut source, TelemetryStream::OperationalSamples).await.unwrap();
            assert!(source.finish().await.is_err(), "{case}");
        }
        assert!(source.finish().await.is_err());
        active.store(true, Ordering::Release);
        if matches!(case, "transport" | "retire") {
            assert!(source.reader().fixture_io().profile.ensure_active().is_err());
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert!(source.reader().fixture_io().original.calls.len() <= 5);
    }
}
#[tokio::test]
async fn completed_empty_counter_capture_is_a_point_roster_not_a_healthy_workload_interval() {
    let request = counter_request();
    let (mut reader, _) = counter_reader(&request, true).await;
    reader.fixture_io_mut().original.replies[2] = Ok(vec![]);
    let mut source = bound_source(reader, &request).unwrap();
    let original = source.describe().await.unwrap();
    assert!(read_stream(&mut source, TelemetryStream::OperationalSamples).await.unwrap().is_empty());
    let completed = original.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let snapshot = completed.observation.snapshot().unwrap();
    assert_eq!(snapshot.records, 0);
    assert_eq!(completed.observation.range().unwrap(), TelemetryRange::Current);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[test]
fn counter_recipe_bounds_intersect_every_caller_limit_and_never_make_definitions_or_cost_ready() {
    let upper = CollectionBudget::upper_limits();
    let bounded = Read::Page(PageRead::StatementCounters).bounded(&upper);
    bounded.validate().unwrap();
    assert_eq!((bounded.max_queries, bounded.max_snapshot_rows), (7, 5000));
    for mut budget in [
        upper.clone(),
        CollectionBudget { max_queries: 5, ..upper.clone() },
        CollectionBudget { max_snapshot_rows: 1, ..upper.clone() },
        CollectionBudget {
            page_bytes: 1024,
            total_bytes: 1024,
            max_sql_bytes: 1024,
            max_plan_bytes: 1024,
            ..upper.clone()
        },
    ] {
        budget.page_rows = budget.page_rows.min(budget.max_snapshot_rows);
        let actual = Read::Page(PageRead::StatementCounters).bounded(&budget);
        actual.validate().unwrap();
        assert_eq!(actual, actual.intersection(&budget));
    }
    let recipes = crate::postgres::recipes::declarations();
    let counters = recipes.iter().find(|recipe| recipe.id == "postgres.statement-counters").unwrap();
    assert_eq!(counters.version, 5);
    assert!(counters.is_approved_baseline());
    let definitions = recipes.iter().find(|recipe| recipe.id == "postgres.statement-definitions").unwrap();
    assert_eq!(
        (definitions.purpose, &definitions.admission),
        (RecipePurpose::Investigation, &RecipeAdmission::Unqualified)
    );
}

#[tokio::test]
async fn a_server_with_5000_statements_delivers_every_one_of_them_in_pages_that_fit() {
    let roster = culprit_postgres_provider::native_test_support::inspection::roster();
    let mut request = counter_request();
    request.budget.page_bytes = 64 * 1024;
    let (mut reader, _) = counter_reader(&request, true).await;
    let rows = (1..=5_000).map(|user| point_at(POINT, &user.to_string(), true, "9007199254"));
    reader.fixture_io_mut().original.replies[2] = Ok(rows.collect());
    let mut source = bound_source(reader, &request).unwrap();
    let original = source.describe().await.unwrap();
    let capture = CaptureIdentity { observation_id: "expanded-native-counter-page".into(), revision: None };
    let mut cursor = None;
    let mut emitted = 0usize;
    let mut pages = 0usize;
    let (mut statements, mut total_bytes) = (0usize, 0usize);
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap()
        else {
            panic!()
        };
        assert!(!records.is_empty());
        let bytes = records
            .iter()
            .map(|row| {
                serde_json::to_vec(
                    &ExportedRecord::new_in(
                        &original,
                        &capture,
                        row.clone(),
                        roster.require(&original.target.engine()).unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap()
                .len()
                    + 1
            })
            .sum::<usize>();
        assert!(bytes <= request.budget.page_bytes as usize, "the real exported envelope fits the page");
        emitted += records.len();
        if next_cursor.is_none() {
            assert!(matches!(records.last(), Some(TelemetryRecord::Operational(all))
                if matches!(&all.body, culprit_core::ObservationBody::StatementPopulation(all) if all.statements == 5_000)));
        }
        let listed = records.len() - usize::from(next_cursor.is_none());
        statements += records[..listed].iter().map(|record| block(record).len()).sum::<usize>();
        total_bytes += bytes;
        pages += 1;
        assert_eq!(source.query_count(), 4, "splitting records cannot dispatch or refill native work");
        if let Some(next) = &next_cursor {
            assert_eq!(next, &emitted.to_string());
        }
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert!(pages > 10, "a batch of 500 statements takes more than one page of this size");
    assert_eq!((statements, emitted), (5_000, 51), "the last record has the sums of all");
    assert!(total_bytes < 2 * 1024 * 1024, "{total_bytes} bytes for 5,000 statements");
    let completed = original.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(completed.observation.snapshot().unwrap().records, 51);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn retirement_between_buffered_record_pages_withholds_remaining_rows_and_final_dispatches() {
    let mut request = counter_request();
    request.budget.page_bytes = 64 * 1024;
    let (mut reader, active) = counter_reader(&request, true).await;
    reader.fixture_io_mut().original.replies[2] = Ok((1..=500).map(|user| point(&user.to_string(), true)).collect());
    let mut source = bound_source(reader, &request).unwrap();
    source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor: Some(cursor) } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    assert!(!records.is_empty() && records.len() < 5);
    assert_eq!(cursor, records.len().to_string());
    active.store(false, Ordering::Release);
    assert_eq!(
        CollectionStop::from_error(
            &source.read_page(TelemetryStream::OperationalSamples, Some(&cursor)).await.unwrap_err()
        ),
        CollectionStop::SourceChanged
    );
    active.store(true, Ordering::Release);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.reader().fixture_io().original.calls.len(), 3);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(source.reader().fixture_io().original.closed);
}

#[tokio::test]
async fn explicit_definitions_reader_binds_the_same_held_owner_and_native_entry_identity_while_staying_unqualified() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::StatementDefinitions),
        budget: Read::Page(PageRead::StatementDefinitions).bounded(&CollectionBudget::default()),
    };
    let (mut reader, _) = reader(&request, true).await;
    reader.select_fixture(PageRead::StatementDefinitions, None);
    let sql = "SELECT total_cents FROM public.orders WHERE customer_id = 9264";
    reader.fixture_io_mut().original.replies = [
        Ok(vec![metadata_row(true, FROM, Some("5000"))]),
        Ok(vec![test_support::member_at("127.0.0.1", INITIAL_MEMBER)]),
        Ok(vec![
            test_support::row(&[
                ("userid", Some("10")),
                ("dbid", Some("16384")),
                ("queryid", Some("-9223372036854775808")),
                ("toplevel", Some("t")),
                ("observed_at", Some(POINT)),
                ("stats_since", Some(ENTRY)),
                ("minmax_stats_since", Some(EXTREMA)),
                ("query", Some(sql)),
                ("source_text_bytes", Some(&sql.len().to_string())),
            ]),
            test_support::row(&[
                ("userid", Some("11")),
                ("dbid", Some("16384")),
                ("queryid", Some("-9223372036854775808")),
                ("toplevel", Some("f")),
                ("observed_at", Some(POINT)),
                ("stats_since", Some(ENTRY)),
                ("minmax_stats_since", Some(EXTREMA)),
                ("query", Some("<insufficient privilege>")),
                ("source_text_bytes", Some("24")),
            ]),
        ]),
        Ok(vec![metadata_row(true, FINAL_METADATA, Some("5000"))]),
        Ok(vec![test_support::member_at("127.0.0.1", UNTIL)]),
    ]
    .into();
    let mut source = bound_source(reader, &request).unwrap();
    let original = source.describe().await.unwrap();
    assert!(matches!(original.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
    let rows = read_stream(&mut source, TelemetryStream::ObjectDefinitions).await.unwrap();
    assert_eq!(rows.len(), 2);
    let completed = original.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let context = completed.observation.snapshot_acquisition_context().unwrap();
    assert!(context.has_qualified_local_owner());
    assert_eq!(context.database_writable, Some(true));
    let TelemetryRecord::ObjectDefinition(first) = &rows[0] else { panic!() };
    let ObjectDefinitionFact::Statement(first_def) = &first.fact else { panic!() };
    assert_eq!(first_def.origin, StatementOrigin::Application);
    assert!(first_def.sql.is_available());
    assert!(!serde_json::to_string(&first_def.sql).unwrap().contains("9264"));
    let TelemetryRecord::ObjectDefinition(second) = &rows[1] else { panic!() };
    let ObjectDefinitionFact::Statement(second_def) = &second.fact else { panic!() };
    assert_eq!(second_def.origin, StatementOrigin::Unknown);
    assert_eq!(second_def.sql, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted });
    assert_ne!(first_def.identity, second_def.identity);
}
