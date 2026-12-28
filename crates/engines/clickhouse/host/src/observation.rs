//! Record native work on the original operation through its final settlement.
use culprit_model::Engine;
use culprit_protocol::read_metrics::NativeWork;
use culprit_read::provider_observation::ProviderReadContext;
use culprit_read::{StatementObserver, StatementSettlement};
use std::sync::Arc;

pub fn observe<Work>(context: &ProviderReadContext<Work>) -> Option<Arc<dyn StatementObserver>>
where
    Work: NativeWork<Summary: Send> + 'static,
{
    context.is_observed().then(|| Arc::new(ReadObservation(context.clone())) as Arc<dyn StatementObserver>)
}

struct ReadObservation<Work: NativeWork>(ProviderReadContext<Work>);

impl<Work> StatementObserver for ReadObservation<Work>
where
    Work: NativeWork<Summary: Send> + 'static,
{
    fn statement_started(&self, owner: Engine) -> StatementSettlement {
        let reader = self.0.reader(owner.id());
        reader.setup_not_applicable();
        reader.checkpoint(1, None);
        Box::new(move |shutdown| reader.finish(shutdown))
    }
}
