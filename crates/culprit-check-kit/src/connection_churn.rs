//! What an engine knows about its own connections, for the check that reports how many are opened.

use culprit_model::{
    Fix, MetricKey, ServerPolicyInput, UtcInstant,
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

/// The average of a counter's whole period, as a sentence shows it.
pub struct AcceptedConnections<'a> {
    /// Such as "in the 7 hours since its statistics were last reset".
    pub period: &'a str,
    pub rate: &'a str,
}

pub struct ConnectionEvidence<'a> {
    pub pressure: &'a Pressure,
    pub settings: &'a [Setting],
    /// When the counter of new connections began.
    pub counted_since: UtcInstant,
}

impl ConnectionEvidence<'_> {
    pub fn signal(&self, id: &'static str) -> Option<f64> {
        self.pressure.signal(&MetricKey::from_static(id)).map(|signal| signal.value)
    }

    /// The seconds a session lasts on average, when the average covers the same time as the rate.
    pub fn session_length(&self) -> Option<f64> {
        let length = self.pressure.signal(&MetricKey::from_static(signal_id::SESSION_LENGTH))?;
        let has_same_start = length.counted_from.as_ref().is_some_and(|from| from.at == self.counted_since);
        has_same_start.then_some(length.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScanFixture;
    use culprit_model::resources::SignalUnit;

    #[test]
    fn a_session_length_needs_the_same_counter_start_as_the_connection_rate() {
        let scan = ScanFixture::healthy().total(signal_id::SESSION_LENGTH, 12.5, SignalUnit::Seconds).admit();
        let pressure = scan.base().fields().pressure.as_ref().unwrap();
        let mut evidence = ConnectionEvidence {
            pressure,
            settings: &[],
            counted_since: UtcInstant::parse(ScanFixture::WINDOW_START).unwrap(),
        };
        assert_eq!(evidence.session_length(), Some(12.5));
        evidence.counted_since = UtcInstant::parse(ScanFixture::TAKEN_AT).unwrap();
        assert_eq!(evidence.session_length(), None);
    }
}
