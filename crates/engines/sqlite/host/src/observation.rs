//! Attach the original host observation to a file worker that owns its connection through close.
use culprit_protocol::provider_observation::ProviderReadGap;
use culprit_protocol::read_metrics::NativeWork;
use culprit_read::provider_observation::ProviderReadContext;
use culprit_sqlite_provider::{FileReadObservation, FileReadObserver};
use std::sync::Arc;

struct FileObservation<Work: NativeWork>(ProviderReadContext<Work>);

pub(super) fn observe<Work: NativeWork<Summary: Send> + 'static>(
    context: &ProviderReadContext<Work>,
) -> Option<Arc<dyn FileReadObserver>> {
    context.is_observed().then(|| Arc::new(FileObservation(context.clone())) as Arc<dyn FileReadObserver>)
}

impl<Work: NativeWork<Summary: Send> + 'static> FileReadObserver for FileObservation<Work> {
    fn partial_coverage(&self) {
        self.0.partial_reader_coverage(ProviderReadGap::PartialReaderCoverage);
    }

    fn reader_started(&self) -> FileReadObservation {
        let reader = self.0.reader(culprit_sqlite_knowledge::ID);
        reader.setup_included();
        let observer = reader.observer();
        FileReadObservation {
            checkpoint: Arc::new(move |queries, metrics| observer.checkpoint(queries, metrics.map(Into::into))),
            settle: Box::new(move |shutdown| reader.finish(shutdown)),
        }
    }
}
