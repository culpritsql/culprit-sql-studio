//! Attach the original host observation to a file worker that owns its connection through close.
use culprit_protocol::provider_observation::ProviderReadGap;
use culprit_provider_contract::ProviderReadContext;
use culprit_sqlite_provider::{FileReadObservation, FileReadObserver};
use std::sync::Arc;

struct FileObservation(ProviderReadContext);

pub(super) fn observe(context: &ProviderReadContext) -> Option<Arc<dyn FileReadObserver>> {
    context.is_observed().then(|| Arc::new(FileObservation(context.clone())) as Arc<dyn FileReadObserver>)
}

impl FileReadObserver for FileObservation {
    fn partial_coverage(&self) {
        self.0.partial_reader_coverage(ProviderReadGap::PartialReaderCoverage);
    }

    fn reader_started(&self) -> FileReadObservation {
        let reader = self.0.reader(culprit_portable_roster::engine_ids::SQLITE);
        reader.setup_included();
        let observer = reader.observer();
        FileReadObservation {
            checkpoint: Arc::new(move |queries, metrics| observer.checkpoint(queries, metrics.map(Into::into))),
            settle: Box::new(move |shutdown| reader.finish(shutdown)),
        }
    }
}
