use super::*;
use crate::row::{NativeRow, Val};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use crate::sql_parameter::SqlParameter;
use culprit_model::UtcInstant;
use culprit_protocol::collector_fleet::IntervalDiscoveryRequest;
use culprit_protocol::{CollectionBudget, CollectionRequestFields, CollectionStop, CollectionSubject, SelectionFields};

fn row(id: i64, from: &str, until: &str) -> NativeRow {
    NativeRow::of(&[("id", Val::Int(id)), ("starts", Val::Text(from.into())), ("ends", Val::Text(until.into()))])
}
#[tokio::test]
async fn capture_and_discovery_decode_identical_native_boundaries_without_approximating_them() {
    let from = "2026-11-10T06:00:00.1234567+00:00";
    let until = "2026-11-10T07:00:00.7654321+00:00";
    let request = CollectionRequestFields {
        subject: CollectionSubject::Database,
        selection: SelectionFields::<(), ()>::QueryHistory {
            from: UtcInstant::parse(from).unwrap(),
            until: UtcInstant::parse(until).unwrap(),
        },
        budget: CollectionBudget::default(),
    };
    let older = |has_older| {
        let asked = row(17, from, until);
        let more = [("has_older", Val::Int(has_older))];
        NativeRow::of(&asked.columns().map(|(name, value)| (name, value.clone())).chain(more).collect::<Vec<_>>())
    };
    let mut exact_io = FakeRead::new(vec![Ok(vec![older(1)]), Ok(vec![older(0)]), Ok(vec![row(17, from, until)])]);
    let (expected, recording) = exact(&mut exact_io, request.selection.bounds().unwrap()).await.unwrap();
    assert_eq!(exact_io.calls[0].parameters[1], SqlParameter::Text("2026-11-10T06:00:00.1234567Z".into()));
    assert_eq!(exact_io.calls[0].parameters[2], SqlParameter::Text("2026-11-10T07:00:00.7654321Z".into()));
    assert_eq!(recording, IntervalRecording::Throughout);
    // Query Store was cleared or switched on in this hour, and gives it the borders of a whole one.
    let first = exact(&mut exact_io, request.selection.bounds().unwrap()).await.unwrap();
    assert_eq!(first, (expected.clone(), IntervalRecording::MaybePartly { because: PartlyRecorded::NothingOlder }));
    assert!(exact(&mut exact_io, request.selection.bounds().unwrap()).await.is_err(), "it has to say so");
    let discovery = IntervalDiscoveryRequest {
        from: from.into(),
        until: until.into(),
        limit: 1,
        cursor: None,
        budget: CollectionBudget::default(),
    };
    let mut page_io = FakeRead::new(vec![Ok(vec![row(17, from, until)])]);
    assert_eq!(page(&mut page_io, &discovery, "2026-11-10T08:00:00Z", None).await.unwrap(), vec![expected]);
    assert!(!page_io.calls[0].sql.contains("2026-11-10"));
    assert_eq!(page_io.calls[0].limit, 2);
}
#[tokio::test]
async fn native_tick_discovery_uses_the_floor_and_refuses_inexact_identities() {
    let request = IntervalDiscoveryRequest {
        from: "2026-11-10T08:30:00.000000099+02:00".into(),
        until: "2026-11-10T08:00:00.000000199Z".into(),
        limit: 2,
        cursor: None,
        budget: CollectionBudget::default(),
    };
    let at = "2026-11-10T08:00:00.000000299Z";
    let mut io = FakeRead::new(vec![Ok(vec![])]);
    let mut after = Position { end: "2026-11-10T09:00:00.123456700+02:00".into(), id: 17 };
    assert!(page(&mut io, &request, at, Some(&after)).await.unwrap().is_empty());
    assert_eq!(
        io.calls[0].parameters,
        vec![
            SqlParameter::Integer(3),
            SqlParameter::Text("2026-11-10T06:30:00.0000000Z".into()),
            SqlParameter::Text("2026-11-10T08:00:00.0000001Z".into()),
            SqlParameter::Text("2026-11-10T08:00:00.0000002Z".into()),
            SqlParameter::Text("2026-11-10T07:00:00.1234567Z".into()),
            SqlParameter::Integer(17),
        ]
    );
    assert!(exact(&mut io, request.bounds().unwrap()).await.is_err());
    after.end = "2026-11-10T07:00:00.123456701Z".into();
    assert!(page(&mut io, &request, at, Some(&after)).await.is_err());
    assert_eq!(io.calls.len(), 1);
}

#[tokio::test]
async fn cursor_values_stay_bound_and_query_failures_are_never_retried_as_another_layout() {
    let request = IntervalDiscoveryRequest {
        from: "2026-11-10T06:00:00Z".into(),
        until: "2026-11-10T08:00:00Z".into(),
        limit: 2,
        cursor: None,
        budget: CollectionBudget::default(),
    };
    let position = Position { end: "2026-11-10T07:00:00Z".into(), id: 17 };
    let mut io = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::TimedOut))]);
    assert!(page(&mut io, &request, "2026-11-10T08:00:00Z", Some(&position)).await.is_err());
    assert_eq!(io.calls.len(), 1);
    assert!(io.calls[0].sql.contains("runtime_stats_interval_id>@P6"));
    assert!(!io.calls[0].sql.contains("2026-11-10"));
}
