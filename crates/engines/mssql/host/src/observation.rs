//! Record native work on the original operation through its final settlement.
use culprit_model::Engine;
use culprit_mssql_provider::ReaderWork;
use culprit_protocol::provider_observation::ProviderReadGap;
use culprit_protocol::read_metrics::NativeWork;
use culprit_read::provider_observation::ProviderReadContext;
use culprit_read::{ReaderObservation, ReaderObserver};
use std::sync::Arc;

pub fn observe<Work>(context: &ProviderReadContext<Work>) -> Option<Arc<dyn ReaderObserver<ReaderWork>>>
where
    Work: NativeWork<Summary: Send> + 'static,
    culprit_protocol::read_metrics::ReadWorkMetrics<Work>:
        From<culprit_mssql::resources::session_read::qualification::SourceReadMetrics>,
{
    context.is_observed().then(|| Arc::new(ReadObservation(context.clone())) as Arc<dyn ReaderObserver<ReaderWork>>)
}

struct ReadObservation<Work: NativeWork>(ProviderReadContext<Work>);

impl<Work> ReaderObserver<ReaderWork> for ReadObservation<Work>
where
    Work: NativeWork<Summary: Send> + 'static,
    culprit_protocol::read_metrics::ReadWorkMetrics<Work>:
        From<culprit_mssql::resources::session_read::qualification::SourceReadMetrics>,
{
    fn reader_started(&self, owner: Engine) -> ReaderObservation<ReaderWork> {
        let reader = self.0.reader(owner.id());
        let observer = reader.observer();
        ReaderObservation {
            checkpoint: Arc::new(move |queries, work| {
                let (source, setup) = work.map(|work: ReaderWork| (work.source, work.setup)).unwrap_or_default();
                observer.checkpoint(queries, source.map(Into::into));
                if let Some((queries, metrics)) = setup {
                    observer.setup_checkpoint(queries, metrics.map(Into::into));
                }
            }),
            settle: Box::new(move |shutdown| reader.finish(shutdown)),
        }
    }

    fn untracked_enrichment(&self) {
        self.0.partial_reader_coverage(ProviderReadGap::UnhookedEnrichment);
    }
}
