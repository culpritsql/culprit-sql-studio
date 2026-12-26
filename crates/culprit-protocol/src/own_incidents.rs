//! What only one engine calls an incident, and which of its captures can hold one.

use crate::{CollectionTarget, SourcePartition, diagnostic_revision::NativeIncident};
use culprit_model::{MeasurementScope, i18n::Message};

/// The captures in which an engine finds one kind of incident.
pub trait IncidentFamily: Copy + PartialEq + 'static {
    /// What such a capture measures. `None` if a read of this place from this source isn't one.
    fn measurement(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
    ) -> Option<MeasurementScope>;
}

/// An incident that the engine found by itself.
pub trait OwnIncident: NativeIncident + PartialEq {
    type Family: IncidentFamily;
    /// The reasons that the server itself gives for it. `Infallible` if Culprit reads none.
    type Verdict: Copy + PartialEq + 'static;

    /// The captures that can hold it.
    fn family(&self) -> Self::Family;
    /// What follows from the server's reason. `None` if this reason doesn't belong to this incident.
    fn explained_by(&self, verdict: &Self::Verdict) -> Option<IncidentDetail>;
}

/// What the original of an incident adds to the words about it.
pub struct IncidentDetail {
    pub explanation: Message,
    pub investigation: Option<Message>,
}
