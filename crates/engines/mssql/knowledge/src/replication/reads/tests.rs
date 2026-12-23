use super::fixture::{availability, geo, layout, observed};
use super::*;
use crate::row::{Val, replace};
use crate::scan::areas::replication::{record_application_result, record_local_role};
use crate::session::scripted::FakeRead;
use culprit_model::Counter;
use culprit_model::resources::{ReplicaCondition, ReplicaRole};

mod breadth;

#[tokio::test]
async fn native_ag_identity_direction_units_and_optional_layout_are_shared_with_the_app() {
    for lag in [0, 1] {
        let row =
            if lag == 0 { replace(&availability(), &[("secondary_lag_seconds", Val::Null)]) } else { availability() };
        let mut reader = FakeRead::new(vec![Ok(vec![layout(Val::Int(1), lag)]), Ok(vec![row])]);
        let facts = observed(read(&mut reader, 3, Selection::AvailabilityGroup, 100).await.unwrap());
        assert!(reader.calls[1].sql.contains("WHERE drs.database_id=DB_ID()"));
        assert!(reader.calls[1].sql.contains("LEFT JOIN sys.availability_replicas"));
        assert_eq!(reader.calls[1].sql.contains("drs.secondary_lag_seconds"), lag == 1);
        let OwnedSample::Availability(raw) = &facts[0] else { panic!("AG") };
        assert_eq!(raw.progress.log_send_queue_kb, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(raw.progress.log_send_rate_kb_per_second, None);
        assert_eq!(raw.progress.redo_rate_kb_per_second, Some(Counter::new(0)));
        let app = facts[0].scan_summary().unwrap();
        assert_eq!(app.role, ReplicaRole::Replica);
        assert_eq!(app.condition, ReplicaCondition::Stopped);
        assert_eq!(app.sync.as_deref(), Some("asynchronous commit"));
        assert_eq!(app.lag_bytes, Some(42.0 * 1024.0));
        assert_eq!(app.lag_seconds, if lag == 1 { Some(31.0) } else { None });
    }
}
#[tokio::test]
async fn unknown_roles_and_missing_metadata_are_retained_without_inventing_replica_direction() {
    let unknown = replace(
        &availability(),
        &[
            ("is_local", Val::Null),
            ("is_primary", Val::Null),
            ("native_name", Val::Null),
            ("mode", Val::Null),
            ("native_mode", Val::Null),
        ],
    );
    let local_primary = replace(
        &availability(),
        &[
            ("replica_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
            ("replica_catalog_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
            ("replica_state_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
            ("is_local", Val::Int(1)),
            ("is_primary", Val::Int(1)),
        ],
    );
    let mut reader = FakeRead::new(vec![Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![unknown, local_primary])]);
    let rows = observed(read(&mut reader, 3, Selection::AvailabilityGroup, 100).await.unwrap());
    assert_eq!(rows.len(), 2);
    assert!(!rows[0].direction_observed());
    assert!(rows[1].direction_observed());
    assert!(rows.iter().all(|row| row.scan_summary().is_none()));
}
#[tokio::test]
async fn disabled_ag_is_known_empty_but_failed_or_unknown_probes_are_never_empty_successes() {
    let mut disabled = FakeRead::new(vec![Ok(vec![layout(Val::Int(0), 0)])]);
    assert!(observed(read(&mut disabled, 3, Selection::AvailabilityGroup, 100).await.unwrap()).is_empty());
    assert_eq!(disabled.calls.len(), 1);
    for replies in [
        vec![Ok(vec![layout(Val::Null, 0)])],
        vec![Err(ReadError::Stopped(CollectionStop::TimedOut))],
        vec![Ok(vec![layout(Val::Int(1), 1)]), Err(ReadError::Stopped(CollectionStop::TimedOut))],
    ] {
        let count = replies.len();
        let mut reader = FakeRead::new(replies);
        assert!(read(&mut reader, 3, Selection::AvailabilityGroup, 100).await.is_err());
        assert_eq!(reader.calls.len(), count, "no schema/error fallback query");
    }
}
#[tokio::test]
async fn geo_direction_and_primary_only_lag_keep_their_native_meaning() {
    for role in [0, 1, 7] {
        let row = if role == 0 {
            geo()
        } else {
            replace(&geo(), &[("role", Val::Int(role)), ("lag_seconds", Val::Null), ("last_replication_at", Val::Null)])
        };
        let mut reader = FakeRead::new(vec![Ok(vec![row])]);
        let rows = observed(read(&mut reader, 5, Selection::GeoLinks, 100).await.unwrap());
        assert_eq!(reader.calls.len(), 1);
        assert!(reader.calls[0].sql.contains("CASE WHEN role=0 THEN replication_lag_sec END"));
        let OwnedSample::Geo(raw) = &rows[0] else { panic!("geo") };
        assert_eq!(raw.role, Some(role as u8));
        if role == 7 {
            assert!(rows[0].scan_summary().is_none());
            continue;
        }
        let app = rows[0].scan_summary().unwrap();
        assert_eq!(app.role, if role == 0 { ReplicaRole::Replica } else { ReplicaRole::ThisServer });
        assert_eq!(app.lag_seconds, if role == 0 { Some(3.0) } else { None });
        if role == 0 {
            assert_eq!(raw.last_replication_at.as_deref(), Some("2020-01-01T00:00:00.000000000Z"));
        }
    }
}
#[tokio::test]
async fn malformed_rows_duplicates_and_overflow_fail_instead_of_producing_a_clean_replication_state() {
    for (limit, rows) in [
        (0, vec![geo()]),
        (10, vec![geo(), geo()]),
        (10, vec![replace(&geo(), &[("link_id", Val::Text("not-a-guid".into()))])]),
        (10, vec![replace(&geo(), &[("role", Val::Int(1))])]),
        (10, vec![replace(&geo(), &[("lag_seconds", Val::Int(-1))])]),
        (10, vec![replace(&geo(), &[("last_replication_at", Val::Text("2020-01-01T00:00:00".into()))])]),
    ] {
        let mut reader = FakeRead::new(vec![Ok(rows)]);
        assert!(read(&mut reader, 5, Selection::GeoLinks, limit).await.is_err());
    }
    let overflow = replace(&availability(), &[("redo_queue_kb", Val::Int(i64::MAX))]);
    let fact = availability_replica(&overflow).unwrap();
    let OwnedSample::Availability(raw) = &fact else {
        panic!("availability replica");
    };
    assert_eq!(raw.progress.redo_queue_kb, Some(Counter::new(i64::MAX as u64)));
    assert_eq!(fact.scan_summary().unwrap().lag_bytes, None, "native KB overflow is not a display value");
}

#[test]
fn application_coverage_keeps_failed_reads_and_unknown_roles_distinct_from_known_empty_replication() {
    use culprit_model::SourceState;
    let mut coverage = Coverage::default();
    assert!(record_application_result(&mut coverage, Ok(vec![])).is_empty());
    assert_eq!(coverage.outcomes()[0].state, SourceState::Empty);
    let denied = culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, "fixture denied");
    assert!(record_application_result(&mut coverage, Err(denied)).is_empty());
    assert_eq!(coverage.outcomes()[0].state, SourceState::Partial);
    assert!(coverage.outcomes()[0].reason.is_some());
    let known = geo_link(&geo()).unwrap();
    assert_eq!(record_application_result(&mut coverage, Ok(vec![known])).len(), 1);
    assert_eq!(coverage.outcomes()[0].state, SourceState::Partial, "a later successful part cannot erase failure");
    let mut coverage = Coverage::default();
    let unknown = availability_replica(&replace(&availability(), &[("is_local", Val::Null)])).unwrap();
    assert!(record_application_result(&mut coverage, Ok(vec![unknown])).is_empty());
    assert_eq!(coverage.outcomes()[0].state, SourceState::Partial);
    assert!(coverage.outcomes()[0].reason.is_some());
}

#[tokio::test]
async fn local_secondary_scope_comes_from_shared_native_facts_without_another_settings_query() {
    let mut settings = Vec::new();
    let unknown = replace(
        &availability(),
        &[
            ("is_local", Val::Null),
            ("replica_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
            ("replica_catalog_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
            ("replica_state_id", Val::Text("22222222-2222-3333-4444-555555555555".into())),
        ],
    );
    let mut reader = FakeRead::new(vec![Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![unknown, availability()])]);
    let facts = observed(read(&mut reader, 3, Selection::AvailabilityGroup, 100).await.unwrap());
    record_local_role(&mut settings, &facts);
    assert!(settings.is_empty(), "remote replicas and unknown local roles do not establish this connection's role");
    let secondary = replace(&availability(), &[("is_local", Val::Int(1))]);
    let mut reader = FakeRead::new(vec![Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![secondary])]);
    let facts = observed(read(&mut reader, 3, Selection::AvailabilityGroup, 100).await.unwrap());
    record_local_role(&mut settings, &facts);
    record_local_role(&mut settings, &facts);
    assert_eq!(settings[0].value, "readable-secondary");
    assert_eq!(settings.iter().filter(|row| row.name == culprit_model::catalog::REPLICA_SETTING).count(), 1);
}
