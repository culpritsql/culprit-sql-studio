//! A settled interactive census. Only the interactive view receives the selected statement text.
use super::MssqlActivityPoint;
use culprit_protocol::{NativeReadContext, activity::ActivityFrame};

pub struct LiveParticipant {
    pub point: MssqlActivityPoint,
    pub sql: Option<String>,
}

pub struct LiveReading {
    pub census: ActivityFrame<LiveParticipant>,
    pub action_context: Option<NativeReadContext>,
    pub notes: Vec<String>,
}
