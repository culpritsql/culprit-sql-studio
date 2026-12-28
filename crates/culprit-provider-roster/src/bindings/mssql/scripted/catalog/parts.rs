//! A catalog that doesn't fit into one capture, up to the file and the coverage that the collector keeps.

use super::*;
use crate::mssql::outbox_capture::SingleSource;
use culprit_admission::SourceGate;
use culprit_model::{
    coverage::{ListedTables, SourceState},
    error_detail::CollectionStop,
};
use culprit_native_collector::collector::capture::collect_once;
use culprit_protocol::CollectionStatus;
use tokio_util::sync::CancellationToken;

fn table(object: i64) -> NativeRow {
    replace(
        &native::row(CatalogRead::Tables),
        &[("object_id", Val::Int(object)), ("full_text_object_id", Val::Int(object))],
    )
}

#[tokio::test]
async fn a_catalog_over_the_row_limit_is_a_finished_capture_that_says_how_many_tables_it_lacks() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(catalog_dataset(CatalogRead::Tables)),
        budget: CollectionBudget { page_rows: 2, max_snapshot_rows: 3, ..Default::default() },
    };
    let rows = (1..=5).map(table).collect();
    let (source, trace) = azure_catalog_capture(CatalogRead::Tables, &request, rows, true, true);
    let request = CollectionRequest { budget: bounded_budget(CatalogRead::Tables, &request.budget), ..request };
    let root = tempfile::tempdir().unwrap();
    let manifest = collect_once(
        &SourceGate::default(),
        &SingleSource::new(request.clone(), Box::new(source)),
        request,
        &root.path().join("capture"),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(manifest.status, CollectionStatus::Complete);
    let snapshot = manifest.description.as_ref().unwrap().observation.snapshot().unwrap();
    let [source] = snapshot.sources.as_slice() else { panic!("one source") };
    assert_eq!((snapshot.records, source.records, source.state), (3, 3, SourceState::Partial));
    let first = ListedTables::First { read: 3, of: 5, stopped: CollectionStop::RowLimit };
    assert_eq!(source.tables, Some(first));
    let outcome = culprit_model::coverage::read_outcome(source, 3, true).unwrap();
    assert!(outcome.reason_text().unwrap().contains("3 of the 5 tables"), "{:?}", outcome.reason_text());
    let statement = trace.calls().into_iter().find(|call| call.sql.contains("BETWEEN")).unwrap();
    let parameters = statement.parameters.iter().map(|parameter| format!("{parameter:?}")).collect::<Vec<_>>();
    assert_eq!(parameters[0], "Integer(4)", "one row more than there is room for");
}
