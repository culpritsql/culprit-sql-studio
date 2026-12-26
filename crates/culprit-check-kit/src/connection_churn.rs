//! What an engine knows about its own connections, for the check that reports how many are opened.

use culprit_model::{
    Fix, MetricKey, ServerPolicyInput,
    catalog::Setting,
    resources::{Pressure, signal_id},
};

use crate::Wording;

/// How one engine judges and words the rate of its new connections.
pub struct ConnectionChurnRule {
    /// New connections a second worth reporting on this server. `None` where its count can't say.
    pub reported_from: fn(ServerPolicyInput<'_>) -> Option<f64>,
    /// Whether the server's own numbers show that its connections are kept open or reused.
    pub kept_open: fn(&ConnectionEvidence<'_>) -> bool,
    /// How many the server accepted on average, and which databases and applications its count covers.
    pub accepted: fn(&AcceptedConnections<'_>) -> String,
    /// What a new connection costs, with what this server recorded about its own.
    pub explain: fn(&ConnectionEvidence<'_>) -> String,
    pub fix: fn(&ConnectionEvidence<'_>, &Wording<'_>) -> Fix,
}

/// The average since the server started or its statistics were reset, as a sentence shows it.
pub struct AcceptedConnections<'a> {
    pub product: &'a str,
    pub ago: &'a str,
    pub rate: &'a str,
}

pub struct ConnectionEvidence<'a> {
    pub pressure: &'a Pressure,
    pub settings: &'a [Setting],
    /// The rate covers a period that the engine recorded, so averages since startup don't describe it.
    pub native_period: bool,
}

impl ConnectionEvidence<'_> {
    pub fn signal(&self, id: &'static str) -> Option<f64> {
        self.pressure.signal(&MetricKey::from_static(id)).map(|signal| signal.value)
    }

    /// The seconds a session lasts on average, when the average covers the same time as the rate.
    pub fn session_length(&self) -> Option<f64> {
        if self.native_period { None } else { self.signal(signal_id::SESSION_LENGTH) }
    }
}
