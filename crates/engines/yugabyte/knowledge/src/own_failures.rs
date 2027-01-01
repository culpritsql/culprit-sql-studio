//! The failures in the log of a YugabyteDB node.

use crate::{evidence::YugabyteFact, native_failures::YugabyteLogFailureObservation};
use culprit_model::native_failures::NativeFailureBatch;
use culprit_protocol::own_failures::OwnFailures;

impl<Read> OwnFailures for YugabyteFact<Read> {
    type Event = YugabyteLogFailureObservation;

    fn event(&self) -> Option<&YugabyteLogFailureObservation> {
        let Self::LoggedFailure(row) = self else { return None };
        Some(row)
    }

    fn of_batch(failures: NativeFailureBatch<YugabyteLogFailureObservation>) -> Self {
        Self::LogFailures(Box::new(failures))
    }
}
