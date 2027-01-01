//! The closed roster selects the engine's declared current-work, recovery and wait policies.
use super::ActivityRequestFocus;
use crate::facts::RequestWorkRules;
use culprit_model::waits::WaitMechanism;
use culprit_protocol::SourcePartition;

pub trait RequestFocusPolicy {
    fn is_current_request_work_focus(&self) -> bool;
    fn is_readable_secondary_recovery_focus(&self) -> bool;
    fn is_output_memory_focus(&self) -> bool;
    fn is_output_memory_focus_in(&self, owner: culprit_model::Engine) -> bool;
}

impl RequestFocusPolicy for ActivityRequestFocus {
    fn is_current_request_work_focus(&self) -> bool {
        RequestWorkRules::of(&self.target.engine()).is_some_and(|rules| rules.accepts_focus(self))
    }

    fn is_readable_secondary_recovery_focus(&self) -> bool {
        // The poll of a whole server names the role of no database. There an answer has to say it.
        let role = self.target.database().map(|_| false);
        self.is_current_request_work_focus()
            && self.database_writable == role
            && matches!(self.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
            && crate::telemetry::supports_readable_secondary_recovery(self.target.engine())
            && self.original.key.request.is_some()
    }

    /// Classify the validated original through its selected native owner only after its receipt matches.
    fn is_output_memory_focus(&self) -> bool {
        self.local_request_wait_type().is_some_and(|wait| {
            crate::own_policies(&self.target.engine()).wait_rules.mechanism(wait)
                == Some(WaitMechanism::ClientResultOutput)
        })
    }

    fn is_output_memory_focus_in(&self, owner: culprit_model::Engine) -> bool {
        self.local_request_wait_type().is_some_and(|wait| {
            crate::own_policies(&owner.id()).wait_rules.mechanism(wait) == Some(WaitMechanism::ClientResultOutput)
        })
    }
}
