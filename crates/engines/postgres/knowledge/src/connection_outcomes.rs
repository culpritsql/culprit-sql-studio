//! One database's original PostgreSQL statistics row or the reason that row was unavailable.
use culprit_model::{
    StateSourceCoverage,
    native_counters::NativeCounterSet,
    resources::{ConnectionOutcomeObservation, ConnectionOutcomeProfile},
};
use culprit_protocol::{CollectionTarget, ObservationReadContext, connection_outcomes::ConnectionOutcomeRead};

pub fn profile(source: &str, counters: &NativeCounterSet) -> Option<ConnectionOutcomeProfile> {
    use culprit_model::resources::{
        ConnectionOutcomeAvailability as Availability, ConnectionOutcomeMetricKind as Kind,
        ConnectionOutcomeMetricSpec as Metric,
    };
    const METRICS: &[(&str, Kind)] = &[
        ("sessions", Kind::SessionsEstablished),
        ("sessions_abandoned", Kind::SessionsLostClient),
        ("sessions_fatal", Kind::SessionsFatal),
        ("sessions_killed", Kind::SessionsOperatorTerminated),
        ("session_time", Kind::SessionTime),
        ("active_time", Kind::ActiveTime),
        ("idle_in_transaction_time", Kind::IdleInTransactionTime),
    ];
    if source != "pg_stat_database" || counters.identity.id != "pg_stat_database" {
        return None;
    }
    let metrics = METRICS
        .iter()
        .map(|(native_key, kind)| {
            let availability = match counters.properties.get(&format!("has_{native_key}")).map(String::as_str) {
                Some("true") => Availability::Supported,
                Some("false") => Availability::Unsupported,
                _ if counters.counters.iter().any(|counter| counter.key == *native_key) => Availability::Supported,
                _ => Availability::Unknown,
            };
            Metric { native_key, kind: *kind, availability }
        })
        .collect();
    Some(ConnectionOutcomeProfile {
        scope: culprit_model::MeasurementScope::Database,
        metrics,
        observed_at: counters.properties.get("counter_observed_at").cloned(),
    })
}
pub fn database_profile(point: &ConnectionOutcomeObservation) -> Option<ConnectionOutcomeProfile> {
    profile(&point.source, &point.counters)
}
#[derive(Debug)]
pub struct DatabaseOutcomes {
    pub target: CollectionTarget,
    pub context: ObservationReadContext,
    pub source: StateSourceCoverage,
    pub observation: Option<ConnectionOutcomeObservation>,
}
impl DatabaseOutcomes {
    pub fn originals(&self) -> ConnectionOutcomeRead<'_> {
        ConnectionOutcomeRead {
            target: &self.target,
            context: &self.context,
            sources: std::slice::from_ref(&self.source),
            observations: self.observation.as_slice(),
        }
    }
}
