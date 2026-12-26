//! Bind the installed union's final history witness to the shared frozen reader.
use crate::telemetry::{BuiltinCaptureFiles, CollectionDescription, SourceCompletion, SourceObservation};

pub type FrozenObservation = culprit_protocol::FrozenObservation<BuiltinCaptureFiles>;
pub type FrozenBinding<F> = culprit_protocol::FrozenBinding<BuiltinCaptureFiles, F>;

impl culprit_protocol::FrozenDomain for BuiltinCaptureFiles {
    fn frozen_completion(description: CollectionDescription, unchanged: bool) -> SourceCompletion {
        if !unchanged {
            return SourceCompletion::Changed;
        }
        match description.observation {
            SourceObservation::QueryHistory(history) if history.acquisition_owner.is_some() => {
                SourceCompletion::QueryHistory(Box::new(history))
            }
            _ => SourceCompletion::Verified,
        }
    }
}
