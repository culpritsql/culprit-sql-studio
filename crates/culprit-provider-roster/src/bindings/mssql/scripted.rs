//! Script the SQL reads beneath an installed provider, including its original settlement boundary.

use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, ResourceDiscoveryRequest, SourceShutdown, TelemetryStream,
};
pub(super) mod cache;
pub(super) mod catalog;
mod columnstore;
pub(super) mod compilation;
mod domain_captures;
mod full_text;
pub(super) mod hyperscale_log_components;
mod pool_discovery;
mod query_store;
mod table_memory;
use super::MssqlBinding;
use crate::mssql::telemetry::*;
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_mssql_provider::native_test_support::scripted::{self, ScriptError};

use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_host::native::{
    capture_budgets,
    capture_recipes::{CaptureRead, DECLARED},
};
use scripted::{ReadTrace, database_context, instance_epoch, instance_metadata, instance_pressure, replace};
use std::sync::Arc;
type Replies = Vec<std::result::Result<Vec<NativeRow>, ScriptError>>;
const SESSION_SETUP_QUERIES: u32 = 1;

fn row(id: &str) -> &'static CaptureRead {
    DECLARED.iter().find(|read| read.id == id).unwrap()
}

fn authority(at: &str) -> NativeRow {
    replace(&database_context(3), &[("selected_database_id", Val::Int(7)), ("observed_at", Val::Text(at.into()))])
}

/// Which server answers for the database of the first row. A read of what a server has right now asks for it.
pub(super) fn answering_server(first: &NativeRow, at: &str) -> NativeRow {
    let name = first.columns().find(|(column, _)| *column == "database_name").unwrap().1.clone();
    let named =
        [("database_name", name.clone()), ("catalog_database_name", name), ("observed_at", Val::Text(at.into()))];
    replace(&database_context(5), &named)
}

/// The answer to the question about the elastic pool of a database that is in none.
pub(super) fn outside_a_pool() -> NativeRow {
    replace(&culprit_mssql::resources::pool::fixture::identity_row(), &[("pool_name", Val::Null)])
}

fn source(
    data: Replies,
    request: &CollectionRequest,
    generation: Option<u64>,
) -> (Box<TelemetrySource>, Arc<ReadTrace>) {
    let (driver, trace) = scripted::provider("original.invalid", 1433, generation, data).unwrap();
    (MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(request)).unwrap(), trace)
}

fn selected_object_replies(target: NativeRow, sample: NativeRow) -> Replies {
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
        Ok(vec![target.clone()]),
        Ok(vec![instance_pressure()]),
        Ok(vec![sample]),
        Ok(vec![NativeRow::of(&[
            ("observed_at", Val::Text("2020-01-01T06:00:00.6Z".into())),
            ("metadata_visibility", Val::Int(1)),
        ])]),
        Ok(vec![replace(&target, &[("observed_at", Val::Text("2020-01-01T06:00:00.8Z".into()))])]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:01Z")]),
    ]
}

async fn drain(source: &mut TelemetrySource) -> Vec<TelemetryRecord> {
    let mut cursor = None;
    let mut output = Vec::new();
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap()
        else {
            panic!("operational sample page")
        };
        output.extend(records);
        cursor = next_cursor;
        if cursor.is_none() {
            return output;
        }
    }
}
#[tokio::test]
async fn the_installed_source_owns_its_only_scripted_reader_and_settles_a_failed_acquisition() {
    let (driver, trace) = scripted::provider(
        "fixture.invalid",
        1433,
        Some(1),
        vec![Err(ScriptError::Stopped(CollectionStop::Cancelled))],
    )
    .unwrap();
    let binding = MssqlBinding::bind(driver);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: CollectionBudget::default(),
    };
    let mut source = binding.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let mut other = binding.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    assert!(trace.calls().is_empty());
    assert_eq!(CollectionStop::from_error(&other.describe().await.unwrap_err()), CollectionStop::SourceUnavailable);
    assert_eq!(other.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 0);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::Cancelled);
    assert_eq!(source.query_count(), 1);
    assert_eq!(trace.calls().len(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}
