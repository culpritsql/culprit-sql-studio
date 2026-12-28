//! Record native work on the original operation through its final settlement.
use culprit_model::Engine;
use culprit_protocol::provider_observation::ProviderReadGap;
use culprit_protocol::read_metrics::NativeWork;
use culprit_read::provider_observation::ProviderReadContext;
use culprit_read::{ReaderObservation, ReaderObserver};
use std::sync::Arc;

pub fn observe<Work>(context: &ProviderReadContext<Work>) -> Option<Arc<dyn ReaderObserver>>
where
    Work: NativeWork<Summary: Send> + 'static,
{
    context.is_observed().then(|| Arc::new(ReadObservation(context.clone())) as Arc<dyn ReaderObserver>)
}

struct ReadObservation<Work: NativeWork>(ProviderReadContext<Work>);

impl<Work> ReaderObserver for ReadObservation<Work>
where
    Work: NativeWork<Summary: Send> + 'static,
{
    fn reader_started(&self, owner: Engine) -> ReaderObservation {
        let reader = self.0.reader(owner.id());
        reader.setup_included();
        let checkpoint = reader.observer();
        ReaderObservation {
            checkpoint: Arc::new(move |queries, metrics| checkpoint.checkpoint(queries, metrics.map(Into::into))),
            settle: Box::new(move |shutdown| reader.finish(shutdown)),
        }
    }

    fn untracked_enrichment(&self) {
        self.0.partial_reader_coverage(ProviderReadGap::UnhookedEnrichment);
    }
}
