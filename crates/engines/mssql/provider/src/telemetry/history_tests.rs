//! Driver-side Query Store history reader tests (native metadata, SQL, bounds and retired futures).
use super::query_history::{HistoryReader, HistorySelection};
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_model::{
    Result,
    runtime_measurement::{RuntimeMetricKey, WaitMeasurement},
};
use culprit_mssql_knowledge::query_store::{
    definitions::ReferencedPlan,
    fragment::QueryStoreFragment,
    history::{HistoryPage, HistoryRow},
};
use culprit_mssql_knowledge::resources::reads::history::fixture::latest_row;
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown, TelemetryStream, wait_semantics::WaitCaptureState,
};
use culprit_read::NativeHistoryCapture;
mod boxed;
pub(super) mod declared;
mod page_server;

pub(super) fn history_reader<R: crate::read::NativeRead>(
    session: R,
    budget: CollectionBudget,
    host: String,
    port: u16,
) -> Result<HistoryReader<R>> {
    Ok(HistoryReader::with_io(
        session,
        HistorySelection::new("2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z", budget)?,
        host,
        port,
    ))
}

pub(super) fn pressure() -> Rec {
    replace(
        &latest_row("2020-01-01T06:01:59Z"),
        &[
            ("avg_cpu_percent", Val::Float(10.0)),
            ("avg_instance_cpu_percent", Val::Float(10.0)),
            ("max_worker_percent", Val::Float(10.0)),
            ("avg_data_io_percent", Val::Float(10.0)),
            ("avg_log_write_percent", Val::Float(10.0)),
        ],
    )
}
pub(super) fn native_platform(edition: i64) -> Rec {
    crate::instance::test_support::metadata_of(edition)
}
pub(super) fn authority(edition: i64) -> Rec {
    replace(
        &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(edition),
        &[
            ("database_name", Val::Text("fixture".into())),
            ("catalog_database_name", Val::Text("fixture".into())),
            ("incarnation", if edition == 5 { Val::Text("logical".into()) } else { Val::Null }),
            ("physical_incarnation", if edition == 5 { Val::Text("physical".into()) } else { Val::Null }),
        ],
    )
}
pub(crate) fn options(edition: i64, partitioned: bool) -> Rec {
    Rec::of(&[
        ("engine_edition", Val::Int(edition)),
        ("tempdb", Val::Int(1)),
        ("log_bytes", Val::Int(1)),
        ("replicas", Val::Int(i64::from(partitioned))),
        ("waits", Val::Int(1)),
        ("metadata_visibility", Val::Int(1)),
        ("actual_state_desc", Val::Text("READ_WRITE".into())),
        ("query_capture_mode_desc", Val::Text("AUTO".into())),
        ("variants", Val::Int(1)),
        ("page_server_read_availability", Val::Int(0)),
        ("wait_stats_capture_mode_desc", Val::Text("ON".into())),
    ])
}
pub(super) fn description_rows() -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![native_platform(5)]),
        Ok(vec![authority(5)]),
        Ok(vec![pressure()]),
        Ok(vec![options(5, true)]),
        Ok(vec![Rec::of(&[
            ("id", Val::Int(1)),
            ("starts", Val::Text("2020-01-01T06:00:00Z".into())),
            ("ends", Val::Text("2020-01-01T07:00:00Z".into())),
        ])]),
        Ok(vec![crate::query_store::replicas::tests::row(1, 1, None)]),
        Ok(vec![Rec::of(&[("plan_id", Val::Int(0))])]),
    ]
}
pub(super) fn closing_rows(availability: i64) -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    let mut rows = description_rows();
    let Ok(options) = &mut rows[3] else { panic!() };
    options[0] = replace(&options[0], &[("page_server_read_availability", Val::Int(availability))]);
    // Existing final pressure checkpoint is supplied by the caller; metadata precedes final held-owner recheck.
    let mut current = rows.drain(3..).collect::<Vec<_>>();
    current.push(Ok(vec![authority(5)]));
    current
}

#[tokio::test]
async fn readable_secondary_exports_exact_native_history_without_claiming_local_capture_when_read_only() {
    for (mode, permitted) in [("READ_CAPTURE_SECONDARY", "true"), ("READ_ONLY", "false")] {
        let mut replies = description_rows();
        let Ok(options) = &mut replies[3] else { unreachable!() };
        options[0] = replace(&options[0], &[("actual_state_desc", Val::Text(mode.into()))]);
        let Ok(identity) = &mut replies[1] else { unreachable!() };
        identity[0] = replace(&identity[0], &[("updateability", Val::Text("READ_ONLY".into()))]);
        replies[5] = Ok(vec![crate::query_store::replicas::tests::row(7, 2, None)]);
        replies[6] = Ok(vec![Rec::of(&[("plan_id", Val::Int(4))])]);
        replies.extend([Ok(vec![pressure()]), Ok(vec![crate::query_store::tests::runtime_row(3000)])]);
        let mut reader =
            history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                .unwrap();
        assert_eq!(reader.query_count(), 0);
        let metadata = reader.observe().await.unwrap();
        let properties = metadata.settings.native_properties();
        assert_eq!(properties["actual_state"], mode);
        assert_eq!(properties["local_capture_permitted"], permitted);
        assert_eq!(metadata.dimensions()["replica_group_id"], ["7"]);
        let catalog = metadata.population_catalog.as_ref().unwrap();
        let groups: serde_json::Value =
            serde_json::from_str(&catalog.populations[0].native_properties["role_history"]).unwrap();
        assert_eq!(groups[0]["role_type"], 2);
        assert!(groups[0]["replica_name"].is_null());
        let HistoryPage::Page { records, next_cursor: None } =
            reader.read_page(TelemetryStream::QueryRuntime, None).await.unwrap()
        else {
            panic!("retained native history")
        };
        let HistoryRow::Fragment { measurement: QueryStoreFragment::QueryRuntime(runtime), .. } = &records[0] else {
            panic!("native runtime")
        };
        assert_eq!(runtime.key.native.qualifiers["replica_group_id"], "7");
        assert_eq!(runtime.key.native.qualifiers["execution_type"], "3");
        assert_eq!(runtime.executions, "1");
        assert_eq!(runtime.metric(&RuntimeMetricKey::Duration).unwrap().average, Some(3000.0));
        assert_eq!(reader.query_count(), 9, "same bounded description plus one pressure/page read");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

fn identified_runtime(group: i64, duration: i64) -> Rec {
    let runtime = crate::query_store::tests::runtime_row(duration);
    let metadata = crate::query_store::tests::summary_row();
    let mut fields = runtime.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    for (name, value) in metadata.columns() {
        if !fields.iter().any(|(key, _)| *key == name) {
            fields.push((name, value.clone()));
        }
    }
    replace(&Rec::of(&fields), &[("replica_group_id", Val::Int(group))])
}

fn identified_wait(group: i64, total: i64) -> Rec {
    let runtime = identified_runtime(group, 1_000);
    let mut fields = runtime.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("wait_category", Val::Int(3)),
        ("total_query_wait_time_ms", Val::Int(total)),
        ("avg_query_wait_time_ms", Val::Float(total as f64)),
        ("min_query_wait_time_ms", Val::Int(total)),
        ("max_query_wait_time_ms", Val::Int(total)),
        ("last_query_wait_time_ms", Val::Null),
        ("stdev_query_wait_time_ms", Val::Null),
        ("wait_category_desc", Val::Null),
        ("execution_type_desc", Val::Null),
    ]);
    replace(&Rec::of(&fields), &[("row_id", Val::Int(100 + group))])
}

#[tokio::test]
async fn native_group_binding_reuses_the_catalog_read_and_keeps_query_runtime_and_wait_populations_exact() {
    let mut replies = description_rows();
    replies[5] = Ok(vec![
        crate::query_store::replicas::tests::row(7, 1, Some("same-role-member")),
        crate::query_store::replicas::tests::row(1, 1, Some("same-role-member")),
    ]);
    replies[6] = Ok(vec![Rec::of(&[("plan_id", Val::Int(4))])]);
    replies.extend([
        Ok(vec![pressure()]),
        Ok(vec![identified_runtime(1, 1_000), identified_runtime(7, 3_000)]),
        Ok(vec![pressure()]),
        Ok(vec![identified_wait(1, 7), identified_wait(7, 90)]),
    ]);
    let mut reader =
        history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433).unwrap();
    let metadata = reader.observe().await.unwrap();
    assert_eq!(reader.query_count(), 7, "binding is computed from the existing native catalog observation");
    assert_eq!(metadata.replica_group_ids, ["1", "7"]);
    let HistoryPage::Page { records: runtime, next_cursor: None } =
        reader.read_page(TelemetryStream::QueryRuntime, None).await.unwrap()
    else {
        panic!("native runtime page")
    };
    let HistoryPage::Page { records: waits, next_cursor: None } =
        reader.read_page(TelemetryStream::QueryWaits, None).await.unwrap()
    else {
        panic!("native wait page")
    };
    for (index, (runtime, wait)) in runtime.iter().zip(&waits).enumerate() {
        let HistoryRow::Fragment { measurement: QueryStoreFragment::QueryRuntime(runtime), referent: r_ref } = runtime
        else {
            panic!("runtime")
        };
        let HistoryRow::Fragment { measurement: QueryStoreFragment::QueryWaits(wait), referent: w_ref } = wait else {
            panic!("wait")
        };
        let (ReferencedPlan::Identified(r_id), ReferencedPlan::Identified(w_id)) = (r_ref, w_ref) else {
            panic!("identified plan reference")
        };
        assert_eq!(r_id, w_id);
        assert_eq!(runtime.key.cohort, wait.key.cohort);
        assert_eq!(runtime.key.native.qualifiers["replica_group_id"], ["1", "7"][index]);
        assert_eq!(wait.key.native.qualifiers["replica_group_id"], ["1", "7"][index]);
        assert_eq!(runtime.metric(&RuntimeMetricKey::Duration).unwrap().average, Some([1_000.0, 3_000.0][index]));
        assert_eq!(wait.total.integer(), Some([7, 90][index]));
    }
    assert_eq!(reader.query_count(), 11, "description plus the existing two bounded pressure/page pairs");
    assert_eq!(
        reader.read.session().calls.iter().filter(|call| call.sql == crate::query_store::catalog_sql::REPLICAS).count(),
        1
    );
    assert_eq!(
        reader.read.session().calls[8].sql,
        crate::query_store::catalog_sql::runtime(
            crate::query_store::catalog_sql::HistoryStep::First,
            &metadata.settings.layout
        )
    );
    assert_eq!(
        reader.read.session().calls[10].sql,
        crate::query_store::catalog_sql::waits(
            crate::query_store::catalog_sql::HistoryStep::First,
            &metadata.settings.layout
        )
    );
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn retiring_query_description_or_native_page_preserves_unconfirmed_shutdown() {
    for pause_at in [1, 9] {
        let mut replies = description_rows();
        replies.push(Ok(vec![pressure()]));
        let mut io = FakeRead::new(replies).pause_on_query(pause_at);
        io.shutdown = SourceShutdown::Unconfirmed;
        let mut reader = history_reader(io, CollectionBudget::default(), "fixture.invalid".into(), 1433).unwrap();
        let timeout = std::time::Duration::from_millis(1);
        if pause_at == 1 {
            assert!(tokio::time::timeout(timeout, reader.observe()).await.is_err());
        } else {
            reader.observe().await.unwrap();
            assert!(
                tokio::time::timeout(timeout, reader.read_page(TelemetryStream::QueryRuntime, None)).await.is_err()
            );
        }
        assert_eq!(reader.query_count() as usize, pause_at);
        assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
    }
}

#[tokio::test]
async fn query_history_freezes_native_wait_semantics_without_an_additional_read() {
    for (native, capture) in [("ON", WaitCaptureState::Enabled), ("OFF", WaitCaptureState::Disabled)] {
        let mut replies = description_rows();
        let Ok(rows) = &mut replies[3] else { panic!("native settings") };
        rows[0] = replace(&rows[0], &[("wait_stats_capture_mode_desc", Val::Text(native.into()))]);
        if capture == WaitCaptureState::Disabled {
            replies.extend([
                Ok(vec![pressure()]),
                Ok(vec![Rec::of(&[
                    ("row_id", Val::Int(1)),
                    ("plan_id", Val::Int(0)),
                    ("replica_group_id", Val::Int(1)),
                    ("execution_type", Val::Int(0)),
                    ("wait_category", Val::Int(3)),
                    ("total_query_wait_time_ms", Val::Int(20)),
                    ("avg_query_wait_time_ms", Val::Float(20.0)),
                    ("min_query_wait_time_ms", Val::Int(20)),
                    ("max_query_wait_time_ms", Val::Int(20)),
                    ("last_query_wait_time_ms", Val::Null),
                    ("stdev_query_wait_time_ms", Val::Null),
                    ("wait_category_desc", Val::Null),
                    ("execution_type_desc", Val::Null),
                ])]),
            ]);
        }
        let mut reader =
            history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                .unwrap();
        let metadata = reader.observe().await.unwrap();
        assert_eq!(metadata.settings.wait_capture, capture);
        assert_eq!(reader.query_count(), 7, "metadata must reuse the existing settings read");
        if capture == WaitCaptureState::Disabled {
            let HistoryPage::Page { records, next_cursor: None } =
                reader.read_page(TelemetryStream::QueryWaits, None).await.unwrap()
            else {
                panic!("bounded retained native waits")
            };
            assert!(matches!(
                &records[0],
                HistoryRow::Fragment {
                    measurement: QueryStoreFragment::QueryWaits(WaitMeasurement { category, total, .. }),
                    ..
                } if category == "3" && total.integer() == Some(20)
            ));
            assert_eq!(reader.query_count(), 9, "one pressure read and one bounded retained-history page");
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn unrecognized_or_timed_out_wait_settings_cannot_become_disabled_or_read_further() {
    for timeout in [false, true] {
        let mut replies = description_rows();
        if timeout {
            replies[3] = Err(crate::read::ReadError::Stopped(CollectionStop::TimedOut));
        } else {
            let Ok(rows) = &mut replies[3] else { panic!("native settings") };
            rows[0] = replace(&rows[0], &[("wait_stats_capture_mode_desc", Val::Text("UNKNOWN".into()))]);
        }
        let mut reader =
            history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433)
                .unwrap();
        let error = reader.observe().await.err().unwrap();
        if timeout {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
        }
        assert_eq!(reader.query_count(), 4, "no interval/page query after failed settings");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_wait_capture_change_is_reported_by_recheck_even_for_empty_native_streams() {
    let mut replies = description_rows();
    replies.extend([
        Ok(vec![pressure()]),
        Ok(vec![]),
        Ok(vec![pressure()]),
        Ok(vec![]),
        Ok(vec![pressure()]),
        Ok(vec![pressure()]),
        Ok(vec![pressure()]),
    ]);
    let mut closing = closing_rows(0);
    let Ok(settings) = &mut closing[0] else { panic!("native settings") };
    settings[0] = replace(&settings[0], &[("wait_stats_capture_mode_desc", Val::Text("OFF".into()))]);
    replies.extend(closing);
    let mut reader =
        history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433).unwrap();
    let initial = reader.observe().await.unwrap();
    assert_eq!(initial.settings.wait_capture, WaitCaptureState::Enabled);
    for stream in [
        TelemetryStream::QueryRuntime,
        TelemetryStream::QueryWaits,
        TelemetryStream::QueryDefinitions,
        TelemetryStream::PlanDefinitions,
    ] {
        let page = reader.read_page(stream, None).await.unwrap();
        assert!(matches!(page, HistoryPage::Page { records, next_cursor: None } if records.is_empty()));
    }
    let recheck = reader.recheck().await.unwrap();
    assert_eq!(recheck.metadata.settings.wait_capture, WaitCaptureState::Disabled);
    assert_eq!(reader.query_count(), 19);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn failed_history_retry_retires_authority_before_serving_more_pages() {
    let mut replies = description_rows();
    replies.push(Err(crate::read::ReadError::Stopped(CollectionStop::TimedOut)));
    let mut reader =
        history_reader(FakeRead::new(replies), CollectionBudget::default(), "fixture.invalid".into(), 1433).unwrap();
    reader.observe().await.unwrap();
    let error = reader.observe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    let attempts = reader.query_count();
    assert!(reader.read_page(TelemetryStream::QueryRuntime, None).await.is_err());
    assert!(reader.recheck().await.is_err());
    assert_eq!(reader.query_count(), attempts, "stale metadata cannot authorize another read");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
