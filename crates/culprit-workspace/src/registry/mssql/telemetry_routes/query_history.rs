//! Composed SQL Server Query Store history tests driven through the installed SQL Server binding.

use culprit_protocol::{CollectionBudget, CollectionSubject, TelemetryStream};
mod basic;
pub(super) mod boxed;
#[cfg(feature = "collector")]
mod closed_interval;
mod family;
mod page_server;

use super::*;
pub(super) use culprit_mssql_provider::native_test_support::scripted::query_history::*;

pub(super) fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::QueryHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T07:00:00Z".into(),
        },
        budget: CollectionBudget::default(),
    }
}

pub(super) fn native_platform(edition: i64) -> NativeRow {
    scripted::metadata_of(edition)
}

pub(super) fn authority(edition: i64) -> NativeRow {
    replace(
        &database_context(edition),
        &[
            ("database_name", Val::Text("fixture".into())),
            ("catalog_database_name", Val::Text("fixture".into())),
            ("incarnation", if edition == 5 { Val::Text("logical".into()) } else { Val::Null }),
            ("physical_incarnation", if edition == 5 { Val::Text("physical".into()) } else { Val::Null }),
        ],
    )
}

pub(super) fn description_rows() -> Replies {
    vec![
        Ok(vec![native_platform(5)]),
        Ok(vec![authority(5)]),
        Ok(vec![pressure()]),
        Ok(vec![options(5, true)]),
        Ok(vec![NativeRow::of(&[
            ("id", Val::Int(1)),
            ("starts", Val::Text("2020-01-01T06:00:00Z".into())),
            ("ends", Val::Text("2020-01-01T07:00:00Z".into())),
            ("has_older", Val::Int(1)),
            ("has_newer", Val::Int(1)),
        ])]),
        Ok(vec![replica_row(1, 1, None)]),
        Ok(vec![NativeRow::of(&[("plan_id", Val::Int(0))])]),
    ]
}

pub(super) fn closing_rows(availability: i64) -> Replies {
    let mut rows = description_rows();
    let Ok(options) = &mut rows[3] else { panic!() };
    options[0] = replace(&options[0], &[("page_server_read_availability", Val::Int(availability))]);
    let mut current = rows.drain(3..).collect::<Vec<_>>();
    current.push(Ok(vec![authority(5)]));
    current
}

/// A history without a single row: four streams, each behind its own look at the load.
pub(super) fn empty_replies() -> Replies {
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
    replies.extend(closing_rows(0));
    replies
}

pub(super) async fn drain_history(source: &mut TelemetrySource) -> Vec<TelemetryRecord> {
    let mut all = Vec::new();
    for stream in [
        TelemetryStream::QueryRuntime,
        TelemetryStream::QueryWaits,
        TelemetryStream::QueryDefinitions,
        TelemetryStream::PlanDefinitions,
    ] {
        all.extend(drain_stream(source, stream).await);
    }
    all
}
