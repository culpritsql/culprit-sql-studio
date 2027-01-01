//! Scripted boxed/Managed Instance replies exercise the same reader, decoder, cursor and completion owner.
//! These are adapter controls, not native Managed Instance compatibility or cost acceptance.
use super::*;
use crate::query_store::catalog_sql as sql;
use crate::read::{ReadError, ReadResult};
use culprit_model::{
    ErrorCode,
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::{MeasurementValue, RuntimeMetricUnit},
    workload::RuntimePopulationMembership,
};
use culprit_mssql_knowledge::query_store::definitions::StoredDefinition;
use culprit_mssql_knowledge::query_store::reads::history::fixture::options;
use culprit_mssql_knowledge::query_store::reads::history::fixture::{authority, native_platform};
use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;
use culprit_protocol::runtime_population::MAX_QUERY_HISTORY_DIMENSION_VALUES;
mod versions;

fn description(edition: i64, partitioned: bool) -> Vec<ReadResult<Vec<Rec>>> {
    description_with_last_plan(edition, partitioned, 4)
}

fn description_with_last_plan(edition: i64, partitioned: bool, last_plan: i64) -> Vec<ReadResult<Vec<Rec>>> {
    let mut metadata = description_rows();
    metadata[3] = Ok(vec![options(edition, partitioned)]);
    metadata[5] = Ok(vec![]);
    metadata[6] = Ok(vec![Rec::of(&[("plan_id", Val::Int(last_plan))])]);
    let mut rows = vec![
        Ok(vec![native_platform(edition)]),
        Ok(vec![crate::instance::test_support::epoch(100)]),
        Ok(vec![authority(edition)]),
        Ok(vec![instance_pressure_row()]),
    ];
    rows.extend(metadata.drain(3..).enumerate().filter_map(|(index, row)| (partitioned || index != 2).then_some(row)));
    rows
}
fn closing(edition: i64, partitioned: bool) -> Vec<ReadResult<Vec<Rec>>> {
    let mut rows = description(edition, partitioned);
    let mut closing = vec![Ok(vec![instance_pressure_row()])];
    closing.extend(rows.drain(4..));
    closing.extend([
        Ok(vec![native_platform(edition)]),
        Ok(vec![crate::instance::test_support::epoch(100)]),
        Ok(vec![replace(&authority(edition), &[("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))])]),
    ]);
    closing
}
pub(super) fn query_definition() -> Rec {
    culprit_mssql_knowledge::query_store::reads::fixture::definition_row("SELECT retained_value FROM dbo.owned_table")
}
pub(super) fn plan_definition() -> Rec {
    let row = culprit_mssql_knowledge::query_store::reads::fixture::summary_row();
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("id", Val::Int(4)),
        ("engine_version", Val::Text("16.0".into())),
        ("compatibility_level", Val::Int(160)),
        ("source_bytes", Val::Null),
        ("payload", Val::Null),
        ("encrypted", Val::Bool(false)),
        ("restricted", Val::Bool(false)),
    ]);
    Rec::of(&fields)
}
pub(super) fn lengths(row: &Rec) -> Rec {
    Rec::of(
        &row.columns()
            .filter(|(name, _)| matches!(*name, "id" | "source_bytes"))
            .map(|(name, value)| (name, value.clone()))
            .collect::<Vec<_>>(),
    )
}
fn complete_replies(edition: i64, partitioned: bool, runtime: Vec<Rec>, waits: Vec<Rec>) -> Vec<ReadResult<Vec<Rec>>> {
    let has_definitions = !runtime.is_empty() || !waits.is_empty();
    let mut rows = description(edition, partitioned);
    rows.extend([Ok(vec![instance_pressure_row()]), Ok(runtime), Ok(vec![instance_pressure_row()]), Ok(waits)]);
    for definition in [query_definition(), plan_definition()] {
        rows.push(Ok(vec![instance_pressure_row()]));
        if has_definitions {
            rows.extend([Ok(vec![lengths(&definition)]), Ok(vec![definition])]);
        }
    }
    rows.extend(closing(edition, partitioned));
    rows
}
async fn drain(reader: &mut HistoryReader<FakeRead>) -> Vec<HistoryRow> {
    let mut all = vec![];
    for stream in [
        TelemetryStream::QueryRuntime,
        TelemetryStream::QueryWaits,
        TelemetryStream::QueryDefinitions,
        TelemetryStream::PlanDefinitions,
    ] {
        let HistoryPage::Page { records, next_cursor: None } = reader.read_page(stream, None).await.unwrap() else {
            panic!("one complete controlled native page")
        };
        all.extend(records);
    }
    all
}

#[tokio::test]
async fn boxed_history_keeps_original_data_ids_and_exact_native_rows_when_unknown_membership_completes() {
    for edition in [3, 8] {
        let native_runtime = [7, 9].map(|group| {
            replace(&identified_runtime(group, 1_000 + group), &[("count_executions", Val::Int(9_007_199_254_740_993))])
        });
        let replies = complete_replies(
            edition,
            true,
            native_runtime.to_vec(),
            [7, 9].map(|group| identified_wait(group, group)).to_vec(),
        );
        let mut reader =
            history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                .unwrap();
        let original = reader.observe().await.unwrap();
        assert_eq!(reader.query_count(), 8);
        assert!(original.owner.target.database().unwrap().incarnation.is_none());
        assert!(original.owner.has_qualified_local_owner());
        assert!(original.population_catalog.is_none());
        let records = drain(&mut reader).await;
        let HistoryRow::Fragment { measurement: QueryStoreFragment::QueryRuntime(runtime), .. } = &records[0] else {
            panic!()
        };
        assert_eq!(runtime.executions, culprit_model::Counter::new(9_007_199_254_740_993));
        let completed = reader.recheck().await.unwrap().complete_membership().unwrap().unwrap();
        assert_eq!(
            reader.query_count(),
            26,
            "one held authority/metadata owner plus existing body and pressure phases"
        );
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert!(matches!(
            completed.population_catalog.as_ref().unwrap().membership,
            RuntimePopulationMembership::ObservedWindow { .. }
        ));
        assert_eq!(completed.dimensions()["replica_group_id"], ["7", "9"]);
        assert!(!completed.population_catalog.as_ref().unwrap().has_complete_membership());
        assert!(
            completed
                .population_catalog
                .as_ref()
                .unwrap()
                .populations
                .iter()
                .all(|row| !row.native_properties.contains_key("role_history"))
        );
        assert_eq!(reader.read.session().closed, 1);
        assert_eq!(reader.read.session().calls.iter().filter(|call| call.sql == sql::REPLICAS).count(), 2);
    }
}

#[tokio::test]
async fn empty_catalog_and_empty_runtime_remain_unknown_while_positive_column_absence_is_unpartitioned() {
    for edition in [3, 8] {
        for partitioned in [true, false] {
            let mut reader = history_reader(
                FakeRead::new(complete_replies(edition, partitioned, vec![], vec![])),
                CollectionBudget::default(),
                "fixture.invalid".into(),
                1433,
            )
            .unwrap();
            reader.observe().await.unwrap();
            assert!(drain(&mut reader).await.is_empty());
            let completed = reader.recheck().await.unwrap().complete_membership().unwrap().unwrap();
            assert_eq!(reader.query_count(), if partitioned { 22 } else { 20 });
            if partitioned {
                assert!(completed.population_catalog.is_none());
            } else {
                let catalog = completed.population_catalog.as_ref().unwrap();
                assert!(!catalog.partitioned);
                assert!(catalog.has_complete_membership());
                assert!(reader.read.session().calls.iter().all(|call| call.sql != sql::REPLICAS));
                let raw = &reader.read.session().calls[8].sql;
                assert!(raw.contains("CAST(NULL AS bigint) AS replica_group_id"));
                assert!(!raw.contains("r.replica_group_id"));
            }
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn missing_native_dimension_or_invalid_original_body_cannot_add_membership() {
    for edition in [3, 8] {
        for changes in [
            vec![("replica_group_id", Val::Null)],
            vec![("first_execution_at", Val::Text("invalid-native-time".into()))],
        ] {
            let mut rows = description(edition, true);
            rows.extend([
                Ok(vec![instance_pressure_row()]),
                Ok(vec![replace(&identified_runtime(7, 1_000), &changes)]),
            ]);
            let mut reader =
                history_reader(FakeRead::new(rows), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                    .unwrap();
            let original = reader.observe().await.unwrap();
            let result = reader.read_page(TelemetryStream::QueryRuntime, None).await;
            assert!(result.is_err() || matches!(result, Ok(HistoryPage::Stopped(_))));
            assert!(!reader.read.has_observed_runtime_groups());
            assert!(original.population_catalog.is_none());
            assert_eq!(reader.query_count(), 10);
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn waits_cannot_invent_a_group_not_observed_in_the_complete_runtime_body() {
    for edition in [3, 8] {
        let mut reader = history_reader(
            FakeRead::new(complete_replies(
                edition,
                true,
                vec![identified_runtime(7, 1_000)],
                vec![identified_wait(9, 1)],
            )),
            CollectionBudget::default(),
            "fixture.invalid".into(),
            1433,
        )
        .unwrap();
        let original = reader.observe().await.unwrap();
        drain(&mut reader).await;
        assert!(reader.recheck().await.unwrap().complete_membership().unwrap().is_none());
        assert!(original.population_catalog.is_none());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn one_size_probe_can_feed_multiple_plan_pages_and_each_payload_must_still_match() {
    for changed in [false, true] {
        let earlier = |row: &Rec| replace(row, &[("plan_id", Val::Int(3)), ("definition_plan_id", Val::Int(3))]);
        let first = replace(&earlier(&plan_definition()), &[("id", Val::Int(3))]);
        let last = plan_definition();
        let mut replies = description(3, true);
        replies.extend([
            Ok(vec![instance_pressure_row()]),
            Ok(vec![earlier(&identified_runtime(7, 1000)), identified_runtime(7, 1200)]),
            Ok(vec![instance_pressure_row()]),
            Ok(vec![lengths(&first), lengths(&last)]),
            Ok(vec![first]),
            Ok(vec![instance_pressure_row()]),
            Ok(vec![if changed { replace(&last, &[("source_bytes", Val::Int(400))]) } else { last }]),
        ]);
        // The metadata reserve alone permits just one plan per page.
        let budget = CollectionBudget { page_bytes: 7000, ..Default::default() };
        let mut reader = history_reader(FakeRead::new(replies), budget, "fixture.invalid".into(), 1433).unwrap();
        reader.observe().await.unwrap();
        reader.read_page(TelemetryStream::QueryRuntime, None).await.unwrap();
        let stream = TelemetryStream::PlanDefinitions;
        let HistoryPage::Page { records, next_cursor: Some(cursor) } = reader.read_page(stream, None).await.unwrap()
        else {
            panic!("expected a second bounded page")
        };
        assert_eq!(records.len(), 1);
        let result = reader.read_page(stream, Some(&cursor)).await;
        if changed {
            assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::SourceChanged);
        } else {
            assert!(matches!(result, Ok(HistoryPage::Page { records, next_cursor: None }) if records.len()==1));
        }
        let (lengths, _) = sql::definitions::Kind::Plan.lengths(&[3, 4]).unwrap();
        assert_eq!(reader.read.session().calls.iter().filter(|call| call.sql == lengths).count(), 1);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// What a LEFT JOIN has for a number whose row is gone.
pub(super) fn removed(row: &Rec) -> Rec {
    Rec::of(
        &row.columns()
            .map(|(name, value)| (name, if name == "id" { value.clone() } else { Val::Null }))
            .collect::<Vec<_>>(),
    )
}

/// Query Store removes old plans at any time, also between two pages. The hour keeps the work of such a plan and says
/// whose it was. Only the text is missing.
#[tokio::test]
async fn a_plan_that_query_store_removes_during_the_read_is_missing_by_name_and_the_hour_stays() {
    const FOUND_BY_A_JOIN: [&str; 8] = [
        "definition_plan_id",
        "query_id",
        "context_settings_id",
        "object_id",
        "query_hash",
        "plan_hash",
        "query_initial_compile_at",
        "plan_initial_compile_at",
    ];
    for was_there_for_the_sizes in [true, false] {
        let mut replies = description(3, true);
        let wait = replace(&identified_wait(7, 7), &FOUND_BY_A_JOIN.map(|name| (name, Val::Null)));
        for rows in [identified_runtime(7, 1_000), wait] {
            replies.extend([Ok(vec![instance_pressure_row()]), Ok(vec![rows])]);
        }
        let with_size = replace(&plan_definition(), &[("source_bytes", Val::Int(400))]);
        for definition in [query_definition(), with_size] {
            let gone = removed(&definition);
            let sizes = lengths(if was_there_for_the_sizes { &definition } else { &gone });
            replies.extend([Ok(vec![instance_pressure_row()]), Ok(vec![sizes]), Ok(vec![gone])]);
        }
        replies.extend(closing(3, true));
        let mut reader =
            history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                .unwrap();
        reader.observe().await.unwrap();
        let records = drain(&mut reader).await;
        let [
            HistoryRow::Fragment { referent: ReferencedPlan::Identified(known), .. },
            HistoryRow::Fragment { referent: ReferencedPlan::Identified(waited), .. },
            HistoryRow::Definition(StoredDefinition::Query(query)),
            HistoryRow::Definition(StoredDefinition::Plan(plan)),
        ] = records.as_slice()
        else {
            panic!("the counters, the waits, the query and the plan")
        };
        assert_eq!((waited, &query.identity, &plan.identity), (known, &known.query, known.as_ref()));
        let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        assert_eq!((&query.sql, &plan.plan), (&missing, &missing));
        assert!(plan.compiled_with.is_none() && !query.context_available);
        reader.recheck().await.unwrap();
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn sparse_query_store_pages_seek_to_the_first_unfinished_plan_and_keep_each_row_once() {
    let fragment = |plan, duration| {
        replace(
            &identified_runtime(7, duration),
            &[("plan_id", Val::Int(plan)), ("definition_plan_id", Val::Int(plan))],
        )
    };
    let failed = replace(&fragment(7, 1200), &[("execution_type", Val::Int(4))]);
    let first = || vec![fragment(7, 1000), failed.clone(), fragment(9_000_000, 900)];
    let mut replies = description(3, true);
    *replies.last_mut().unwrap() = Ok(vec![Rec::of(&[("plan_id", Val::Int(9_000_000))])]);
    for fragments in [first(), vec![fragment(9_000_000, 900)]] {
        replies.extend([Ok(vec![instance_pressure_row()]), Ok(fragments)]);
    }
    let budget = CollectionBudget { page_rows: 2, ..Default::default() };
    let mut reader = history_reader(FakeRead::new(replies), budget, "fixture.invalid".into(), 1433).unwrap();
    reader.observe().await.unwrap();
    let mut cursor = None;
    let mut plans = Vec::new();
    loop {
        let HistoryPage::Page { records, next_cursor } =
            reader.read_page(TelemetryStream::QueryRuntime, cursor.as_deref()).await.unwrap()
        else {
            panic!("sparse plan identifiers must not consume the page budget")
        };
        for row in records {
            let HistoryRow::Fragment { referent: ReferencedPlan::Identified(plan), .. } = row else { panic!() };
            plans.push(plan.plan_id.clone());
        }
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(plans, ["7", "7", "9000000"]);
    assert_eq!(reader.read.session().calls.iter().filter(|call| call.sql.contains("WITH culprit_runtime")).count(), 2);
    let call = reader.read.session().calls.last().unwrap();
    assert!(matches!(call.parameters[2], crate::read::Parameter::Integer(9_000_000)));
    assert!(call.sql.find("TOP (@P1)").unwrap() < call.sql.find("JOIN sys.query_store_plan").unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn overflow_pages_do_not_turn_a_truncated_all_group_prefix_into_membership() {
    for edition in [3, 8] {
        let mut rows = description(edition, true);
        rows.extend([
            Ok(vec![instance_pressure_row()]),
            Ok(vec![identified_runtime(7, 1_000), identified_runtime(9, 1_001)]),
            Ok(vec![instance_pressure_row()]),
            Err(ReadError::Stopped(CollectionStop::TimedOut)),
        ]);
        let budget = CollectionBudget { page_rows: 1, ..Default::default() };
        let mut reader = history_reader(FakeRead::new(rows), budget, "fixture.invalid".into(), 1433).unwrap();
        let original = reader.observe().await.unwrap();
        let HistoryPage::Page { records, next_cursor: Some(cursor) } =
            reader.read_page(TelemetryStream::QueryRuntime, None).await.unwrap()
        else {
            panic!("bounded plan-range continuation")
        };
        assert_eq!(records.len(), 1);
        assert!(!reader.read.has_observed_runtime_groups());
        let error = reader.read_page(TelemetryStream::QueryRuntime, Some(&cursor)).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
        let next = &reader.read.session().calls[11];
        assert!(next.sql.contains("r.replica_group_id>=@P5"));
        assert_eq!(next.parameters[4], crate::read::Parameter::Integer(9));
        assert!(original.population_catalog.is_none());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn final_native_owner_or_schema_change_withholds_the_same_original_capture() {
    for edition in [3, 8] {
        for change in ["process", "recovery", "updateability", "capability"] {
            let mut replies = complete_replies(edition, true, vec![], vec![]);
            let end = replies.len();
            match change {
                "process" => replies[end - 2] = Ok(vec![crate::instance::test_support::epoch(101)]),
                "recovery" | "updateability" => {
                    let Ok(rows) = &mut replies[end - 1] else { panic!() };
                    rows[0] = replace(
                        &rows[0],
                        &[(
                            if change == "recovery" { "recovery_fork_guid" } else { "updateability" },
                            Val::Text(if change == "recovery" { "other-fork" } else { "READ_ONLY" }.into()),
                        )],
                    );
                }
                "capability" => {
                    let Ok(rows) = &mut replies[end - 7] else { panic!() };
                    rows[0] = replace(&rows[0], &[("replicas", Val::Int(0))]);
                    assert!(replies.remove(end - 5).is_ok(), "the original final replica catalog was readable");
                }
                _ => unreachable!(),
            }
            let mut reader =
                history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                    .unwrap();
            let original = reader.observe().await.unwrap();
            drain(&mut reader).await;
            let result = reader.recheck().await;
            if change == "capability" {
                let recheck = result.unwrap();
                assert_ne!(recheck.metadata.settings.layout.partitioned, original.settings.layout.partitioned);
            } else {
                assert!(result.is_err(), "{change}");
            }
            assert!(original.population_catalog.is_none());
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn a_native_group_roster_larger_than_the_existing_header_bound_withholds_completion_without_trimming() {
    for edition in [3, 8] {
        let mut rows = description(edition, true);
        rows.extend([
            Ok(vec![instance_pressure_row()]),
            Ok((0..=MAX_QUERY_HISTORY_DIMENSION_VALUES as i64)
                .map(|group| identified_runtime(group, 1000 + group))
                .collect()),
        ]);
        let mut reader =
            history_reader(FakeRead::new(rows), CollectionBudget::default(), "fixture.invalid".into(), 1433).unwrap();
        let original = reader.observe().await.unwrap();
        assert!(matches!(
            reader.read_page(TelemetryStream::QueryRuntime, None).await.unwrap(),
            HistoryPage::Stopped(CollectionStop::RowLimit)
        ));
        assert!(original.population_catalog.is_none());
        assert_eq!(reader.query_count(), 10);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn positive_native_unpartitioned_rows_keep_no_synthetic_group_and_own_the_same_definition_namespace() {
    for edition in [3, 8] {
        let runtime = replace(&identified_runtime(7, 1000), &[("replica_group_id", Val::Null)]);
        let wait = replace(&identified_wait(7, 37), &[("replica_group_id", Val::Null)]);
        let mut reader = history_reader(
            FakeRead::new(complete_replies(edition, false, vec![runtime], vec![wait])),
            CollectionBudget::default(),
            "fixture.invalid".into(),
            1433,
        )
        .unwrap();
        reader.observe().await.unwrap();
        let records = drain(&mut reader).await;
        let HistoryRow::Fragment { measurement: QueryStoreFragment::QueryRuntime(row), referent: row_ref } =
            &records[0]
        else {
            panic!()
        };
        assert!(!row.key.native.qualifiers.contains_key("replica_group_id"));
        assert_eq!(row.metric(&RuntimeMetricKey::Duration).unwrap().unit, RuntimeMetricUnit::Microseconds);
        let HistoryRow::Fragment { measurement: QueryStoreFragment::QueryWaits(wait), referent: wait_ref } =
            &records[1]
        else {
            panic!()
        };
        assert!(!wait.key.native.qualifiers.contains_key("replica_group_id"));
        let (ReferencedPlan::Identified(wait_id), ReferencedPlan::Identified(row_id)) = (wait_ref, row_ref) else {
            panic!("identified plan reference")
        };
        assert_eq!(wait_id, row_id);
        assert_eq!(wait.key.cohort, row.key.cohort);
        assert_eq!(wait.category, "3");
        assert_eq!(wait.unit, RuntimeMetricUnit::Milliseconds);
        assert_eq!(wait.total, Some(MeasurementValue::count(37)));
        assert!(wait.last.is_none() && wait.standard_deviation.is_none());
        let completed = reader.recheck().await.unwrap().complete_membership().unwrap().unwrap();
        assert!(!completed.population_catalog.as_ref().unwrap().partitioned);
        assert_eq!(reader.query_count(), 24);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_login_that_sees_no_definitions_gets_the_history_with_the_numbers_of_the_procedures() {
    for (edition, visible) in [3, 8].into_iter().flat_map(|edition| [Val::Int(0), Val::Null].map(|no| (edition, no))) {
        let mut replies =
            complete_replies(edition, true, vec![identified_runtime(7, 1_000)], vec![identified_wait(7, 7)]);
        for row in replies.iter_mut().filter_map(|reply| reply.as_mut().ok()).flatten() {
            for (name, value) in [("metadata_visibility", visible.clone()), ("object_id", Val::Int(12))] {
                if row.columns().any(|(column, _)| column == name) {
                    *row = replace(row, &[(name, value)]);
                }
            }
        }
        let mut reader =
            history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                .unwrap();
        let original = reader.observe().await.unwrap();
        assert!(!original.settings.object_names);
        let records = drain(&mut reader).await;
        let [
            HistoryRow::Fragment { .. },
            HistoryRow::Fragment { .. },
            HistoryRow::Definition(StoredDefinition::Query(query)),
            HistoryRow::Definition(StoredDefinition::Plan(_)),
        ] = records.as_slice()
        else {
            panic!("the counters, the waits, the query and the plan")
        };
        assert!(query.sql.is_available());
        assert_eq!(query.context["object_lookup"], "SELECT OBJECT_NAME(12)".into());
        assert!(!query.context.contains_key("object_name"));
        let completed = reader.recheck().await.unwrap().complete_membership().unwrap().unwrap();
        assert_eq!(completed.settings.native_properties()["object_names_visible"], "false");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn an_unknown_required_native_layout_stops_before_interval_or_body_work() {
    for edition in [3, 8] {
        let mut replies = description(edition, true);
        let Ok(rows) = &mut replies[4] else { panic!() };
        rows[0] = replace(&rows[0], &[("replicas", Val::Null)]);
        let mut reader =
            history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                .unwrap();
        assert!(reader.observe().await.is_err());
        assert_eq!(reader.query_count(), 5);
        assert!(
            reader
                .read
                .session()
                .calls
                .iter()
                .all(|call| !call.sql.contains("FROM sys.query_store_runtime_stats_interval"))
        );
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

fn with_read_mode(mut replies: Vec<ReadResult<Vec<Rec>>>, mode: &str) -> Vec<ReadResult<Vec<Rec>>> {
    for rows in replies.iter_mut().filter_map(|reply| reply.as_mut().ok()) {
        for row in rows {
            if row.columns().any(|(name, _)| name == "updateability") {
                *row = replace(row, &[("updateability", Val::Text("READ_ONLY".into()))]);
            }
            if row.columns().any(|(name, _)| name == "actual_state_desc") {
                *row = replace(row, &[("actual_state_desc", Val::Text(mode.into()))]);
            }
        }
    }
    replies
}

#[tokio::test]
async fn readonly_local_profiles_preserve_historical_populations_without_claiming_the_current_member_executed_them() {
    for edition in [3, 8] {
        for (mode, capture) in [("READ_ONLY", "false"), ("READ_CAPTURE_SECONDARY", "true")] {
            let replies = with_read_mode(
                complete_replies(edition, true, vec![identified_runtime(7, 1000)], vec![identified_wait(7, 37)]),
                mode,
            );
            let mut reader =
                history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                    .unwrap();
            let original = reader.observe().await.unwrap();
            let properties = original.settings.native_properties();
            assert_eq!(properties["actual_state"], mode);
            assert_eq!(properties["local_capture_permitted"], capture);
            assert_eq!(original.owner.database_writable, Some(false));
            assert!(original.population_catalog.is_none());
            let records = drain(&mut reader).await;
            assert_eq!(records.len(), 4);
            let completed = reader.recheck().await.unwrap().complete_membership().unwrap().unwrap();
            assert_eq!(completed.owner.target, original.owner.target);
            assert!(completed.owner.target.database().unwrap().incarnation.is_none());
            assert_eq!(completed.owner.database_writable, Some(false));
            assert!(!completed.population_catalog.as_ref().unwrap().has_complete_membership());
            assert_eq!(completed.dimensions()["replica_group_id"], ["7"]);
            assert_eq!(reader.query_count(), 26);
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
            assert_eq!(reader.read.session().closed, 1);
        }
    }
}

#[tokio::test]
async fn a_secondary_capture_mode_without_the_native_population_column_is_refused_before_body_reads() {
    for edition in [3, 8] {
        let replies = with_read_mode(description(edition, false), "READ_CAPTURE_SECONDARY");
        let mut reader =
            history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                .unwrap();
        assert_eq!(reader.observe().await.err().unwrap().code, ErrorCode::Unsupported);
        assert_eq!(reader.query_count(), 6);
        assert!(reader.read.session().calls.iter().all(|call| !call.sql.contains("FROM culprit_runtime")));
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn missing_native_wait_catalog_remains_an_explicit_gap_without_a_wait_or_replacement_dispatch() {
    for edition in [3, 8] {
        let mut replies = complete_replies(edition, false, vec![], vec![]);
        let Ok(settings) = &mut replies[4] else { panic!() };
        settings[0] = replace(&settings[0], &[("waits", Val::Int(0))]);
        let mut reader =
            history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                .unwrap();
        let original = reader.observe().await.unwrap();
        assert_eq!(original.settings.wait_capture, WaitCaptureState::Unavailable);
        assert!(matches!(
            reader.read_page(TelemetryStream::QueryRuntime, None).await.unwrap(),
            HistoryPage::Page { records, next_cursor: None } if records.is_empty()
        ));
        let before = reader.query_count();
        assert!(matches!(
            reader.read_page(TelemetryStream::QueryWaits, None).await.unwrap(),
            HistoryPage::Stopped(CollectionStop::SourceUnavailable)
        ));
        assert_eq!(reader.query_count(), before);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn the_same_total_caller_budget_reserves_setup_and_cannot_erase_the_required_final_owner_read() {
    for edition in [3, 8] {
        for total in [24, 25] {
            let budget = CollectionBudget { max_queries: total, ..Default::default() };
            let reader_budget = crate::read::ReadSession::budget_after_setup(budget.clone()).unwrap();
            assert_eq!(reader_budget.max_queries, total - 1);
            let runtime = replace(&identified_runtime(7, 1000), &[("replica_group_id", Val::Null)]);
            let wait = replace(&identified_wait(7, 37), &[("replica_group_id", Val::Null)]);
            let replies = complete_replies(edition, false, vec![runtime], vec![wait]);
            let io = FakeRead::new(replies).with_query_limit(reader_budget.max_queries);
            let mut reader = history_reader(io, budget, "fixture.invalid".into(), 1433).unwrap();
            reader.observe().await.unwrap();
            drain(&mut reader).await;
            let completion = reader.recheck().await;
            if total == 25 {
                assert!(completion.unwrap().complete_membership().unwrap().is_some());
                assert_eq!(reader.query_count(), 24);
            } else {
                assert_eq!(CollectionStop::from_error(&completion.err().unwrap()), CollectionStop::QueryLimit);
                assert_eq!(reader.query_count(), 23);
            }
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
            assert_eq!(reader.read.session().closed, 1);
        }
    }
}
