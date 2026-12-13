//! The closed roster selects the engine's declared current-work, recovery and wait policies.
use super::ActivityRequestFocus;
use crate::telemetry::CurrentRequestWorkProfile;
use culprit_model::waits::WaitMechanism;
use culprit_mssql::request_work::participant::MssqlRequestFocus;
use culprit_protocol::SourcePartition;

pub trait RequestFocusPolicy {
    fn is_current_request_work_focus(&self) -> bool;
    fn is_readable_secondary_recovery_focus(&self) -> bool;
    fn is_output_memory_focus(&self) -> bool;
    fn is_output_memory_focus_in(&self, owner: culprit_model::ResolvedEngine) -> bool;
}

impl RequestFocusPolicy for ActivityRequestFocus {
    fn is_current_request_work_focus(&self) -> bool {
        CurrentRequestWorkProfile::ALL.into_iter().any(|profile| profile.accepts_focus(self))
    }

    fn is_readable_secondary_recovery_focus(&self) -> bool {
        self.is_current_request_work_focus()
            && self.database_writable == Some(false)
            && matches!(self.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
            && crate::telemetry::supports_readable_secondary_recovery(self.target.engine())
            && self.original.key.request.is_some()
    }

    /// Classify the validated original through its selected native owner only after its receipt matches.
    fn is_output_memory_focus(&self) -> bool {
        self.output_memory_wait().is_some_and(|wait| {
            crate::engines::native_spec_for_id(&self.target.engine()).waits().rules.mechanism(wait)
                == Some(WaitMechanism::ClientResultOutput)
        })
    }

    fn is_output_memory_focus_in(&self, owner: culprit_model::ResolvedEngine) -> bool {
        self.output_memory_wait().is_some_and(|wait| {
            crate::native_spec(owner).waits().rules.mechanism(wait) == Some(WaitMechanism::ClientResultOutput)
        })
    }
}
