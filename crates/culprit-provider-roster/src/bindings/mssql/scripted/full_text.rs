use super::*;
use culprit_model::ErrorCode;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::{catalog::reads::full_text_populations::FullTextPopulations, operations::full_text_populations};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown};
use scripted::full_text as rows;
fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: crate::mssql::selections::about::<FullTextPopulations>(rows::selection()),
        budget: CollectionBudget::default(),
    }
}
fn replies() -> Replies {
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
        Ok(vec![instance_pressure()]),
        Ok(vec![rows::row()]),
        Ok(vec![NativeRow::of(&[
            ("observed_at", Val::Text("2020-01-01T06:00:00.6Z".into())),
            ("metadata_visibility", Val::Int(1)),
        ])]),
        Ok(vec![replace(&rows::row(), &[("observed_at", Val::Text("2020-01-01T06:00:00.8Z".into()))])]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:01Z")]),
    ]
}
#[tokio::test]
async fn selected_original_rows_finish_on_the_same_native_owner_and_close_once() {
    for writable in [true, false] {
        let mut data = replies();
        if !writable {
            for index in [2, 9] {
                let at = if index == 2 { "2020-01-01T06:00:00Z" } else { "2020-01-01T06:00:01Z" };
                data[index] = Ok(vec![replace(&authority(at), &[("updateability", Val::Text("READ_ONLY".into()))])]);
            }
        }
        let (mut source, closed) = super::source(data, &request(), Some(1));
        let description = source.describe().await.unwrap();
        let output = drain(source.as_mut()).await;
        assert_eq!(output.len(), 1);
        let TelemetryRecord::Operational(row) = &output[0] else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::mssql::MssqlFact::MssqlFullTextPopulation(point),
        )) = &row.body
        else {
            panic!()
        };
        assert!(full_text_populations::point_fits_source(point, &description));
        assert_eq!(point.status, Some(5));
        assert_eq!(point.context.database_writable, Some(writable));
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 10);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(closed.close_count(), 1);
    }
}
#[tokio::test]
async fn native_empty_denied_unsupported_and_capped_rosters_keep_their_own_coverage_and_finish() {
    for case in ["empty", "denied", "unsupported", "capped"] {
        let mut data = replies();
        let mut request = request();
        request.budget.max_snapshot_rows = 1;
        let mut first = rows::row();
        data[4] = Ok(match case {
            "capped" => vec![first.clone(), first],
            _ => {
                first = rows::empty_row();
                if case == "denied" {
                    first = replace(&first, &[("can_read_state", Val::Int(0))]);
                }
                if case == "unsupported" {
                    first = replace(&first, &[("layout_available", Val::Int(0))]);
                }
                vec![first]
            }
        });
        let (mut source, closed) = super::source(data, &request, Some(1));
        let description = source.describe().await.unwrap();
        let captured = drain(source.as_mut()).await;
        let coverage = &description.observation.snapshot().unwrap().sources[0];
        assert_eq!(captured.len(), usize::from(case == "capped"));
        if case == "capped" {
            assert_eq!(coverage.state, culprit_model::coverage::SourceState::Partial);
            assert_eq!(coverage.stopped, Some(CollectionStop::RowLimit));
        }
        if case == "denied" {
            assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
        }
        if case == "unsupported" {
            assert_eq!(coverage.error_code, Some(ErrorCode::Unsupported));
        }
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified, "{case}");
        assert_eq!(source.query_count(), 10);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(closed.close_count(), 1);
    }
}
#[tokio::test]
async fn unknown_native_role_or_connection_never_dispatches_a_runtime_population_read() {
    for case in ["unknown-role", "unknown-generation"] {
        let mut data = replies();
        if case == "unknown-role" {
            data[2] = Ok(vec![replace(&authority("2020-01-01T06:00:00Z"), &[("updateability", Val::Null)])]);
        }
        let (mut source, closed) =
            super::source(data, &request(), if case == "unknown-generation" { None } else { Some(1) });
        assert!(source.describe().await.is_err(), "{case}");
        assert!(source.query_count() <= 3);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(closed.close_count(), 1);
    }
}
#[tokio::test]
async fn changed_target_process_role_or_regressing_final_clock_cannot_publish_a_verified_original() {
    for case in ["target", "process", "role", "visibility", "clock"] {
        let mut data = replies();
        match case {
            "target" => {
                data[6] = Ok(vec![replace(
                    &rows::row(),
                    &[("catalog_id", Val::Int(999)), ("observed_at", Val::Text("2020-01-01T06:00:00.8Z".into()))],
                )])
            }
            "process" => data[8] = Ok(vec![instance_epoch(200)]),
            "role" => {
                data[9] = Ok(vec![replace(
                    &authority("2020-01-01T06:00:01Z"),
                    &[("updateability", Val::Text("READ_ONLY".into()))],
                )])
            }
            "visibility" => {
                data[9] = Ok(vec![replace(&authority("2020-01-01T06:00:01Z"), &[("database_wide", Val::Int(0))])])
            }
            "clock" => {
                data[6] = Ok(vec![replace(&rows::row(), &[("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))])])
            }
            _ => unreachable!(),
        }
        let (mut source, closed) = super::source(data, &request(), Some(1));
        source.describe().await.unwrap();
        assert_eq!(drain(source.as_mut()).await.len(), 1);
        assert!(!source.finish().await.is_ok_and(|completion| completion.is_verified()), "{case}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(closed.close_count(), 1);
    }
}
#[tokio::test]
async fn cancellation_keeps_the_same_reader_for_close_and_never_reopens_or_heals_the_capture() {
    let (mut source, closed) = super::source(replies(), &request(), Some(1));
    closed.pause_on_query(5);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(5), source.describe()).await.is_err());
    let count = source.query_count();
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), count);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(closed.close_count(), 1);
}

#[tokio::test]
async fn a_tighter_caller_cannot_fund_a_native_dispatch_with_the_reserved_setup_allowance() {
    for total in [6, 10, 11] {
        let mut requested = request();
        requested.budget.max_queries = total;
        let (mut source, closed) = super::source(replies(), &requested, Some(1));
        let described = source.describe().await;
        if total == 6 {
            assert_eq!(CollectionStop::from_error(&described.unwrap_err()), CollectionStop::QueryLimit);
        } else {
            described.unwrap();
            assert_eq!(drain(source.as_mut()).await.len(), 1);
            let completion = source.finish().await;
            if total == 11 {
                assert_eq!(completion.unwrap(), SourceCompletion::Verified);
            } else {
                assert_eq!(CollectionStop::from_error(&completion.unwrap_err()), CollectionStop::QueryLimit);
            }
        }
        let dispatched = source.query_count();
        assert_eq!(dispatched + SESSION_SETUP_QUERIES, total);
        if total < 11 {
            assert!(!source.finish().await.is_ok_and(|completion| completion.is_verified()));
            assert_eq!(source.query_count(), dispatched, "a refused source cannot restart work or renew setup");
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(closed.close_count(), 1);
    }
}
