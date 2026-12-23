//! Pool allocation reuses the existing native tempdb reader under the same held and rechecked pool owner.
use super::*;
use crate::operations::native::{self, Kind};
use crate::resources::test_support::refusal;
use culprit_model::Counter;
use culprit_mssql_knowledge::{
    operations::storage::OperationalRows,
    resources::space::{OperationalSpace, StoragePopulation},
};

fn allocation(frame: &OperationalFrame) -> &OperationalSpace {
    let batch = frame.batches.iter().find(|batch| batch.source == crate::sources::TEMP_CAPACITY.name).unwrap();
    let OperationalPopulation::Storage(rows) = &batch.population else { panic!() };
    let OperationalRows::Spaces(spaces) = rows.as_ref() else { panic!() };
    &spaces[0].space
}
#[tokio::test]
async fn pool_allocation_reuses_the_exact_native_sql_and_decoder_without_selected_database_attribution() {
    let mut source = scripted_source(replies(), 22);
    let frame = source.observe().await.unwrap();
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 21);
    let space = allocation(&frame);
    assert_eq!(space.population, StoragePopulation::SharedTempdbDataFiles);
    assert_eq!(space.scope, FileScope::Server);
    assert_eq!(space.kind, FileKind::Temp);
    assert!(space.database.is_none() && space.native_name.is_none());
    assert_eq!(space.total_bytes, Some(Counter::new(1_048_576)));
    assert_eq!(space.used_bytes, Some(Counter::new(327_680)));
    assert_eq!(space.parts.len(), 3);
    let mut native = FakeRead::new(vec![Ok(vec![tempdb_row()])]);
    let OperationalRows::Spaces(expected) = native::read(&mut native, Kind::Temp, 10).await.unwrap() else { panic!() };
    assert_eq!(space, &expected[0].space);
    let calls = source
        .trace
        .calls()
        .into_iter()
        .filter(|call| call.sql.contains("tempdb.sys.dm_db_file_space_usage"))
        .collect::<Vec<_>>();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].sql, native.calls[0].sql);
    assert!(calls[0].parameters.is_empty());
    assert!(calls[0].sql.contains("CAST(NULL AS nvarchar(128)) AS database_name"));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn native_null_allocations_remain_unknown_and_known_zero_remains_a_distinct_collected_point() {
    for value in [Val::Null, Val::Int(0)] {
        let mut data = replies();
        data[14] = Ok(vec![replace(
            &tempdb_row(),
            &[
                ("total", value.clone()),
                ("used", value.clone()),
                ("users", value.clone()),
                ("internals", value.clone()),
                ("versions", value.clone()),
            ],
        )]);
        let mut source = scripted_source(data, 22);
        let frame = source.observe().await.unwrap();
        assert!(source.verify().await.unwrap());
        let space = allocation(&frame);
        let expected = if matches!(value, Val::Null) { None } else { Some(Counter::new(0)) };
        assert_eq!(space.total_bytes, expected);
        assert_eq!(space.used_bytes, expected);
        assert!(space.parts.iter().all(|part| part.bytes == expected));
        let coverage = frame.sources.iter().find(|source| source.source == crate::sources::TEMP_CAPACITY.name).unwrap();
        assert_eq!(coverage.state, SourceState::Collected);
        assert_eq!(coverage.records, 1);
        assert!(coverage.complete_scope);
        let _ = source.close().await;
    }
}
#[tokio::test]
async fn unavailable_tempdb_does_not_become_zero_and_malformed_or_mislabelled_rows_do_not_publish() {
    let mut data = replies();
    data[14] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut source = scripted_source(data, 22);
    let frame = source.observe().await.unwrap();
    let coverage = frame.sources.iter().find(|source| source.source == crate::sources::TEMP_CAPACITY.name).unwrap();
    assert_eq!(coverage.state, SourceState::Unavailable);
    assert_eq!(coverage.records, 0);
    assert!(!coverage.complete_scope);
    assert!(!frame.batches.iter().any(|batch| batch.source == crate::sources::TEMP_CAPACITY.name));
    assert!(source.verify().await.unwrap());
    let _ = source.close().await;
    for rows in [vec![], vec![replace(&tempdb_row(), &[("used", Val::Float(1.0))])]] {
        let mut data = replies();
        data[14] = Ok(rows);
        let mut source = scripted_source(data, 22);
        let frame = source.observe().await.unwrap();
        let coverage = frame.sources.iter().find(|source| source.source == crate::sources::TEMP_CAPACITY.name).unwrap();
        assert_eq!(coverage.state, SourceState::Unavailable);
        assert_eq!(coverage.stopped, Some(CollectionStop::InvalidPage));
        assert_eq!(coverage.records, 0);
        assert!(!coverage.complete_scope);
        assert!(frame.sources.iter().any(|source| source.state == SourceState::Collected));
        assert!(source.verify().await.unwrap());
        let _ = source.close().await;
    }
    for (mislabelled_database, row) in [
        (true, replace(&tempdb_row(), &[("database_name", Val::Text("fixture-db".into()))])),
        (false, replace(&tempdb_row(), &[("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))])),
    ] {
        let mut data = replies();
        data[14] = Ok(vec![row]);
        let mut source = scripted_source(data, 22);
        let frame = source.observe().await.unwrap();
        let spaces = frame
            .batches
            .iter()
            .find(|batch| batch.source == crate::sources::TEMP_CAPACITY.name)
            .and_then(|batch| match &batch.population {
                OperationalPopulation::Storage(storage) => match storage.as_ref() {
                    OperationalRows::Spaces(spaces) => Some(spaces),
                    _ => None,
                },
                _ => None,
            })
            .unwrap();
        assert_eq!(spaces.len(), 1);
        if mislabelled_database {
            assert_eq!(spaces[0].space.database.as_deref(), Some("fixture-db"));
        } else {
            let bounds =
                culprit_model::ObservationBounds::new(&frame.context.observed_from, &frame.context.observed_until)
                    .unwrap();
            assert!(!bounds.contains(&spaces[0].space.observed_at));
        }
        let _ = source.close().await;
    }
}
#[tokio::test]
async fn tempdb_pressure_cancellation_and_reader_retirement_stop_before_final_owner_dispatch() {
    let mut data = replies();
    data[13] = Ok(vec![replace(&pool_pressure(), &[("avg_cpu_percent", Val::Float(95.0))])]);
    let mut source = scripted_source(data, 22);
    assert!(source.observe().await.is_err());
    assert_eq!(source.query_count(), 14);
    assert!(!source.trace.calls().iter().any(|call| call.sql.contains("tempdb.sys.dm_db_file_space_usage")));
    let _ = source.close().await;
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::ByteLimit,
    ] {
        let mut data = replies();
        data[14] = Err(crate::read::ReadError::Stopped(stop));
        let mut source = scripted_source(data, 22);
        let error = source.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(source.query_count(), 15);
        assert!(source.verify().await.is_err());
        let _ = source.close().await;
    }
    let mut data = replies();
    data[14] = Err(Error::new(ErrorCode::PermissionDenied, "scripted retiring tempdb read").into());
    let mut source = scripted_source(data, 22);
    source.trace.change_generation_at(15);
    let error = source.observe().await.err().unwrap();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(source.query_count(), 15);
    assert!(source.verify().await.is_err());
    let _ = source.close().await;
}
