pub mod recorded;

use crate::resources::reads::history::fixture::{instance_pressure_row, latest_row};
use crate::row::replace;
use crate::row::{NativeRow, Val};
use crate::session::Opening;
use crate::session::scripted::FakeRead;
use culprit_model::SharedResourceIdentity;
use culprit_protocol::collector_fleet::IntervalDiscoveryRequest;
use culprit_protocol::{CollectionBudget, CollectionSubject};

pub fn options(edition: i64, partitioned: bool) -> NativeRow {
    NativeRow::of(&[
        ("engine_edition", Val::Int(edition)),
        ("tempdb", Val::Int(1)),
        ("log_bytes", Val::Int(1)),
        ("replicas", Val::Int(i64::from(partitioned))),
        ("waits", Val::Int(1)),
        ("metadata_visibility", Val::Int(1)),
        ("actual_state_desc", Val::Text("READ_WRITE".into())),
        ("readonly_reason", Val::Int(0)),
        ("query_capture_mode_desc", Val::Text("AUTO".into())),
        ("variants", Val::Int(1)),
        ("page_server_read_availability", Val::Int(0)),
        ("wait_stats_capture_mode_desc", Val::Text("ON".into())),
    ])
}

pub fn request() -> IntervalDiscoveryRequest {
    IntervalDiscoveryRequest {
        from: "2026-11-10T06:30:00Z".into(),
        until: "2026-11-10T08:00:00Z".into(),
        cursor: None,
        limit: 1,
        budget: CollectionBudget::default(),
    }
}

pub fn replies(edition: i64, rows: Vec<NativeRow>, observed_at: &str, final_authority: NativeRow) -> FakeRead {
    let mut replies = vec![Ok(vec![native_platform(edition)])];
    if edition != 5 {
        replies.push(Ok(vec![crate::instance::fixture::epoch(100)]));
    }
    replies.extend([
        Ok(vec![authority(edition)]),
        Ok(vec![if edition == 5 { pressure() } else { instance_pressure_row() }]),
        Ok(vec![options(edition, true)]),
        Ok(vec![NativeRow::of(&[("observed_at", Val::Text(observed_at.into())), ("metadata_from", Val::Null)])]),
        Ok(rows),
    ]);
    if edition != 5 {
        replies.extend([Ok(vec![native_platform(edition)]), Ok(vec![crate::instance::fixture::epoch(100)])]);
    }
    replies.push(Ok(vec![final_authority]));
    FakeRead::new(replies)
}

/// An unprofiled read of a server at the address that the fixtures' identities name.
pub fn opening(subject: CollectionSubject, budget: CollectionBudget) -> Opening {
    Opening { subject, budget, host: "fixture.invalid".into(), port: 1433, approval: None }
}

pub async fn instance() -> SharedResourceIdentity {
    instance_on(8).await
}

pub async fn instance_on(edition: i64) -> SharedResourceIdentity {
    let mut io = FakeRead::new(vec![Ok(vec![platform(edition)]), Ok(vec![crate::instance::fixture::epoch(100)])])
        .with_generation(1);
    crate::instance::read(&mut io).await.unwrap().0.identity
}

pub fn platform(edition: i64) -> NativeRow {
    replace(
        &crate::instance::fixture::metadata(),
        &[("edition", Val::Int(edition)), ("major", Val::Text(if edition == 8 { "12" } else { "16" }.into()))],
    )
}

pub fn pressure() -> NativeRow {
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

pub fn native_platform(edition: i64) -> NativeRow {
    crate::instance::fixture::metadata_of(edition)
}

pub fn authority(edition: i64) -> NativeRow {
    replace(
        &crate::activity::reads::held::database_context::fixture::row(edition),
        &[
            ("database_name", Val::Text("fixture".into())),
            ("catalog_database_name", Val::Text("fixture".into())),
            ("incarnation", if edition == 5 { Val::Text("logical".into()) } else { Val::Null }),
            ("physical_incarnation", if edition == 5 { Val::Text("physical".into()) } else { Val::Null }),
        ],
    )
}

pub fn layout_row() -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("database_edition", Val::Text("Hyperscale".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("database_id", Val::Int(5)),
        ("performance_visibility", Val::Int(1)),
        ("supported_columns", Val::Int(10)),
        ("configured_rate_columns", Val::Int(1)),
    ])
}

pub fn native_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("replica_id", Val::Null),
        ("file_id", Val::Int(1)),
        ("component_id", Val::Text("00000001-2222-3333-4444-555555555555".into())),
        ("role", Val::Int(1)),
        ("role_desc", Val::Null),
        ("current_max_log_rate_bps", Val::Int(9_007_199_254_740_993)),
        ("catchup_rate_bps", Val::Int(0)),
        ("catchup_distance_bytes", Val::Int(i64::MAX)),
        ("last_reported_time_without_offset", Val::Null),
        ("configured_max_log_rate_bps", Val::Int(9_007_199_254_740_995)),
    ])
}
