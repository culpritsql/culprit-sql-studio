//! Observe native PostgreSQL-wire session work for either installed engine.
use culprit_core::ProviderReadContext;
use culprit_model::ResolvedEngine;
use culprit_pgwire_host::connect::WireObserver;
use culprit_protocol::provider_observation::ProviderReadGap;
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_read::{ReaderObservation, ReaderObserver};
use std::sync::Arc;

pub(super) fn observe(context: &ProviderReadContext) -> Option<Arc<dyn WireObserver>> {
    context.is_observed().then(|| Arc::new(Observation(context.clone())) as Arc<dyn WireObserver>)
}
struct Observation(ProviderReadContext);
impl ReaderObserver<ClientReadMetrics> for Observation {
    fn reader_started(&self, owner: ResolvedEngine) -> ReaderObservation<ClientReadMetrics> {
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
impl WireObserver for Observation {
    fn untracked_cancellation(&self) {
        self.0.partial_reader_coverage(ProviderReadGap::UnhookedCancellation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::ProviderReadObservation;
    use culprit_portable_roster::engine_ids;
    use culprit_protocol::SourceShutdown;
    use culprit_protocol::provider_observation::ProviderReadKind;
    use culprit_protocol::provider_observation::{
        ProviderReadCoverage, ProviderReadDisposition, ProviderSetupAccounting,
    };
    #[test]
    fn cancellation_and_enrichment_report_their_own_coverage_gaps() {
        for gap in [ProviderReadGap::UnhookedCancellation, ProviderReadGap::UnhookedEnrichment] {
            let read =
                ProviderReadObservation::begin("0123456789abcdef0123456789abcdef".into(), ProviderReadKind::Probe)
                    .unwrap();
            let operation = read.operation().unwrap();
            let context = operation.context();
            context.complete_reader_coverage();
            let observer = observe(&context).unwrap();
            if gap == ProviderReadGap::UnhookedCancellation {
                observer.untracked_cancellation();
            } else {
                observer.untracked_enrichment();
            }
            let summary = operation
                .source_finished(&Ok::<(), culprit_model::Error>(()), ProviderReadDisposition::NotStarted, Ok(()))
                .unwrap();
            assert!(summary.is_valid());
            assert_eq!(summary.coverage, ProviderReadCoverage::Partial { gaps: vec![gap] });
        }
    }

    #[test]
    fn wire_setup_is_included_in_the_same_reader_and_uses_its_final_settlement() {
        let owner =
            ProviderReadObservation::begin("0123456789abcdef0123456789abcdef".into(), ProviderReadKind::Probe).unwrap();
        let operation = owner.operation().unwrap();
        let context = operation.context();
        context.complete_reader_coverage();
        let engine = culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap();
        let reader = observe(&context).unwrap().reader_started(engine);
        (reader.checkpoint)(0, culprit_read::ReadMetricsRecorder::with_grammar(engine.grammar()).snapshot());
        (reader.settle)(SourceShutdown::Quiescent);
        operation
            .source_finished(&Ok::<(), culprit_model::Error>(()), ProviderReadDisposition::NotStarted, Ok(()))
            .unwrap();
        let attempt = owner.finish(Ok(()));
        let summary = attempt.acquisition().unwrap();
        assert!(summary.is_valid());
        assert_eq!(summary.coverage, ProviderReadCoverage::Complete);
        assert_eq!(summary.readers[0].queries, Some(0));
        assert_eq!(summary.readers[0].setup_queries, None);
        assert_eq!(summary.readers[0].setup_accounting, ProviderSetupAccounting::IncludedInReaderWork);
    }
}
