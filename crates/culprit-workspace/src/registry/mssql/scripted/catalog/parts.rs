//! A catalog that doesn't fit into one capture, up to the file and the checkpoint that the collector keeps.

use super::*;
use culprit_admission::SourceGate;
use culprit_model::{Result, coverage::CatalogPart, coverage::SourceState};
use culprit_native_collector::collector::capture::{CaptureAdmission, SourceFactory, collect_once};
use culprit_protocol::CollectionStatus;
use tokio_util::sync::CancellationToken;

/// Opens its one source for the capture that asks first.
struct Opened(std::sync::Mutex<Option<Source>>);

#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for Opened {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        crate::capture_fixture_roster()
    }

    async fn open(&self, _: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        Ok(Box::new(self.0.lock().unwrap().take().unwrap()))
    }
}

fn table(object: i64) -> NativeRow {
    replace(
        &native::row(CatalogRead::Tables),
        &[("object_id", Val::Int(object)), ("full_text_object_id", Val::Int(object))],
    )
}

async fn capture(after: Option<Vec<i32>>, objects: std::ops::RangeInclusive<i64>) -> (CollectionManifest, Vec<String>) {
    let dataset = catalog_dataset(CatalogRead::Tables);
    let budget = CollectionBudget { page_rows: 2, max_snapshot_rows: 3, ..Default::default() };
    let selection = match after {
        Some(after) => CollectionSelection::continued_snapshot(dataset, after),
        None => CollectionSelection::plain_snapshot(dataset),
    };
    let request = CollectionRequest { subject: CollectionSubject::Database, selection, budget };
    let rows = objects.map(table).collect();
    let (source, trace) = azure_catalog_capture(CatalogRead::Tables, &request, rows, true, true);
    let request = CollectionRequest { budget: bounded_budget(CatalogRead::Tables, &request.budget), ..request };
    let root = tempfile::tempdir().unwrap();
    let manifest = collect_once(
        &SourceGate::default(),
        &Opened(Some(source).into()),
        request,
        &root.path().join("capture"),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    let statement = trace.calls().into_iter().find(|call| call.sql.contains("TOP (@P1)")).unwrap();
    (manifest, statement.parameters.iter().map(|parameter| format!("{parameter:?}")).collect())
}

#[tokio::test]
async fn a_catalog_over_the_row_limit_is_a_finished_capture_and_the_next_one_reads_the_rest() {
    let (first, _) = capture(None, 1..=4).await;
    let (rest, parameters) = capture(Some(vec![3]), 4..=5).await;
    let part = |after, through| Some(CatalogPart { after, through });
    for (manifest, records, expected) in [(first, 3, part(None, Some(vec![3]))), (rest, 2, part(Some(vec![3]), None))] {
        assert_eq!(manifest.status, CollectionStatus::Complete);
        let snapshot = manifest.description.as_ref().unwrap().observation.snapshot().unwrap();
        let [source] = snapshot.sources.as_slice() else { panic!("one source") };
        assert_eq!((snapshot.records, source.records, source.state), (records, records, SourceState::Partial));
        assert_eq!(source.part, expected);
        let outcome = culprit_model::coverage::read_outcome(source, records as usize, true).unwrap();
        assert!(outcome.reason_text().unwrap().contains("object ID 3"));
    }
    assert_eq!(parameters, ["Integer(4)", "Integer(4)"], "one row more than there is room, from the next ID on");
}

/// A capture that goes on somewhere else than asked would leave a hole that nobody sees.
#[tokio::test]
async fn an_answer_to_another_position_and_a_position_that_names_no_row_are_refused() {
    let (manifest, _) = capture(Some(vec![3]), 4..=5).await;
    let source = manifest.description.unwrap();
    let mut request = manifest.request;
    source.matches_request(&request).unwrap();
    let dataset = catalog_dataset(CatalogRead::Tables);
    for selection in
        [CollectionSelection::continued_snapshot(dataset, vec![2]), CollectionSelection::plain_snapshot(dataset)]
    {
        request.selection = selection;
        assert!(source.matches_request(&request).is_err());
    }
    for (dataset, after) in [
        (dataset, vec![]),
        (dataset, vec![1, 2, 3, 4]),
        (SnapshotDataset::Settings, vec![1]),
        (catalog_dataset(CatalogRead::IndexOperations), vec![1]),
    ] {
        request.selection = CollectionSelection::continued_snapshot(dataset, after);
        assert!(request.validate().is_err());
    }
}
