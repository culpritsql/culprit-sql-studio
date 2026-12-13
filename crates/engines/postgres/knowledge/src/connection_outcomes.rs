//! One database's original PostgreSQL statistics row or the reason that row was unavailable.
use culprit_model::{
    StateSourceCoverage,
    native_counters::NativeCounterSet,
    resources::{
        ConnectionOutcomeAvailability as Availability, ConnectionOutcomeMetricKind as Kind,
        ConnectionOutcomeMetricSpec as Metric, ConnectionOutcomeObservation, ConnectionOutcomeProfile,
        ConnectionOutcomeProperties,
    },
};
use culprit_protocol::{CollectionTarget, ObservationReadContext, connection_outcomes::ConnectionOutcomeRead};

pub(crate) const DATABASE: &str = "datname";
const OBSERVED_AT: &str = "counter_observed_at";
const VERSION: &str = "server_version_num";
const AVAILABILITY: &str = "has_";

const METRICS: &[(&str, Kind)] = &[
    ("sessions", Kind::SessionsEstablished),
    ("sessions_abandoned", Kind::SessionsLostClient),
    ("sessions_fatal", Kind::SessionsFatal),
    ("sessions_killed", Kind::SessionsOperatorTerminated),
    ("session_time", Kind::SessionTime),
    ("active_time", Kind::ActiveTime),
    ("idle_in_transaction_time", Kind::IdleInTransactionTime),
];
pub(crate) fn record_properties(
    properties: &mut std::collections::BTreeMap<String, String>,
    fields: &serde_json::Map<String, serde_json::Value>,
    version: u32,
) -> culprit_model::Result<()> {
    properties.insert(VERSION.into(), version.to_string());
    for (key, _) in METRICS {
        properties.insert(format!("{AVAILABILITY}{key}"), fields.contains_key(*key).to_string());
    }
    if let Some(at) = fields.get(OBSERVED_AT).and_then(serde_json::Value::as_str) {
        properties.insert(OBSERVED_AT.into(), culprit_model::time::canonical_time(at)?);
    }
    Ok(())
}

pub fn profile(source: &str, counters: &NativeCounterSet) -> Option<ConnectionOutcomeProfile> {
    if source != crate::operational::SESSIONS_SOURCE || counters.identity.id != source {
        return None;
    }
    let metrics = METRICS
        .iter()
        .map(|(native_key, kind)| {
            let availability = match counters.properties.get(&format!("{AVAILABILITY}{native_key}")).map(String::as_str)
            {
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
        properties: ConnectionOutcomeProperties {
            database: Some(DATABASE),
            server_version: Some(VERSION),
            observed_at: Some(OBSERVED_AT),
            availability_prefix: Some(AVAILABILITY),
        },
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
