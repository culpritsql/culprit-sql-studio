//! An engine supplies the identity, recovery requirements and wording of an original incident.
//! Only the protocol joins that declaration to a qualified population and its later receipt.
use crate::{
    DiagnosticLifecycle, NativeRecordIdentity, derived_diagnosis::responsibility::Responsibility, recipes::Trigger,
};
use culprit_model::{NativeQueryIdentity, i18n::Message};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IncidentRecovery {
    /// An event, historical interval or irreversible outcome does not track current health.
    PointOnly,
    /// The original resource needs an uninterrupted native inventory and a stable epoch.
    CompleteScope,
    /// The observation itself names a generation and its objective, even without a server epoch.
    HealthySubject,
}

pub trait NativeIncident {
    fn is_valid(&self) -> bool;
    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool;
    fn recovery_policy(&self) -> IncidentRecovery;

    fn group_namespace(&self) -> Option<&'static str> {
        None
    }

    /// The statement that it is about. Its record can have others too.
    fn statement(&self) -> Option<&NativeQueryIdentity> {
        None
    }

    fn title(&self) -> Message;
    /// Who or what can be responsible for it, and what shows that.
    fn responsible(&self) -> Responsibility;
    /// What opened a case with it, which decides what the collector asks the server.
    fn trigger(&self) -> Trigger;
    fn guidance(&self) -> Message;
    fn verification(&self) -> Message;

    fn recorded_details(&self) -> Vec<Message> {
        Vec::new()
    }

    fn next_step(&self, lifecycle: DiagnosticLifecycle) -> Message {
        if lifecycle == DiagnosticLifecycle::Resolved { self.verification() } else { self.guidance() }
    }
}
