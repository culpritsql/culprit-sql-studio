//! Resolve the installed observation's original and final execution contexts.
use crate::telemetry::{BuiltinCaptureFiles, CollectionDescription, SourceCompletion, SourceObservation};
use culprit_model::{Result, coverage::UnplacedAnswer};
use culprit_protocol::{NativeReadContext, ProfileDomain};

impl ProfileDomain for BuiltinCaptureFiles {
    fn original_execution(
        description: &CollectionDescription,
        bound: Option<&NativeReadContext>,
    ) -> Result<NativeReadContext> {
        SourceObservation::investigation_read_context(description, bound)
    }

    fn unplaced(description: &CollectionDescription) -> Option<&UnplacedAnswer> {
        description.observation.unplaced()
    }

    fn verified_execution<'a>(
        completion: &'a SourceCompletion,
        original: &'a NativeReadContext,
    ) -> Option<&'a NativeReadContext> {
        completion.verified_execution(original)
    }
}
