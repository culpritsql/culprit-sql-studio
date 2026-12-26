//! An answer that a source couldn't use has to be named in the receipt and in the event, whatever else is known.
use super::*;
use culprit_model::error::{ExpectedValue, FoundValue, ReadStep, RefusedAnswer, StoppedRead};

#[derive(Clone)]
struct Refusing {
    account: Option<StoppedRead>,
    shutdown: SourceShutdown,
}

fn answer() -> RefusedAnswer {
    RefusedAnswer::column("sample_column", ExpectedValue::WholeNumber, FoundValue::OutOfRange)
}

#[async_trait::async_trait]
impl SourceFactory<BuiltinCaptureFiles> for Refusing {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<BuiltinCaptureFiles>> {
        test_capture_admission()
    }
    async fn open(&self, _: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        Ok(Box::new(self.clone()))
    }
}

#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for Refusing {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        Err(CollectionStop::InvalidPage.error().with_refused_answer(answer()))
    }
    fn query_count(&self) -> u32 {
        6
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        self.account.clone()
    }
    async fn read_page(&mut self, _: TelemetryStream, _: Option<&str>) -> Result<CollectionRead> {
        panic!("a source that wasn't described has no pages")
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        panic!("a source that wasn't described can't be verified")
    }
    async fn close(&mut self) -> SourceShutdown {
        self.shutdown
    }
}

#[tokio::test]
async fn the_receipt_and_the_event_name_the_refused_answer_with_or_without_an_account_of_the_read() {
    let paged = StoppedRead { step: Some(ReadStep::Page), page: Some(1), ..StoppedRead::ended() };
    for account in [None, Some(paged)] {
        for (shutdown, status) in [
            (SourceShutdown::Quiescent, CollectionStop::InvalidPage),
            (SourceShutdown::Unconfirmed, CollectionStop::CancellationUnconfirmed),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let request = CollectionRequest {
                subject: culprit_protocol::CollectionSubject::Database,
                selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
                budget: CollectionBudget::default(),
            };
            let source = Refusing { account: account.clone(), shutdown };
            let CaptureResult { manifest, diagnostic } = collect_diagnosed(
                &SourceGate::default(),
                &source,
                request,
                &directory.path().join("capture"),
                culprit_admission::observation_identity().unwrap(),
                &CancellationToken::new(),
                None,
            )
            .await
            .unwrap();
            assert_eq!(manifest.status, CollectionStatus::Incomplete(status));
            let expected = StoppedRead {
                refused: Some(answer()),
                stop_confirmed: shutdown == SourceShutdown::Quiescent,
                ..account.clone().unwrap_or_else(StoppedRead::ended)
            };
            assert_eq!(manifest.stopped_read, Some(expected));
            assert_eq!(diagnostic.unwrap().stopped_read, manifest.stopped_read);
        }
    }
}
