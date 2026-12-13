//! The meaning of a connection-outcome measurement declared by its source owner.

use crate::{MeasurementScope, measurement::CounterUnit, native_counters::CounterNature};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ConnectionOutcomeMetricKind {
    SessionsEstablished,
    SessionsLostClient,
    SessionsFatal,
    SessionsOperatorTerminated,
    SessionTime,
    ActiveTime,
    IdleInTransactionTime,
    ConnectionAttempts,
    FailedConnectionAttempts,
    AbortedClientConnections,
    ConnectionErrorsAccept,
    ConnectionErrorsInternal,
    ConnectionErrorsMaxConnections,
    ConnectionErrorsPeerAddress,
    ConnectionErrorsSelect,
    ConnectionErrorsTcpwrap,
    ThreadsCreated,
    ThreadsConnected,
    ThreadsRunning,
}

impl ConnectionOutcomeMetricKind {
    pub fn unit(self) -> CounterUnit {
        match self {
            Self::SessionTime | Self::ActiveTime | Self::IdleInTransactionTime => CounterUnit::Milliseconds,
            _ => CounterUnit::Count,
        }
    }

    pub fn nature(self) -> CounterNature {
        match self {
            Self::ThreadsConnected | Self::ThreadsRunning => CounterNature::Gauge,
            _ => CounterNature::Cumulative,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum ConnectionOutcomeAvailability {
    Supported,
    Unsupported,
    Unknown,
}

/// An engine's source policy maps its own retained native schema to a precise meaning. A consumer never guesses
/// from a raw name, another engine's similarly named counter, a SQL dialect or a connection endpoint.
#[derive(Clone, Copy, Debug)]
pub struct ConnectionOutcomeMetricSpec {
    pub native_key: &'static str,
    pub kind: ConnectionOutcomeMetricKind,
    pub availability: ConnectionOutcomeAvailability,
}

/// Only property names declared by this row's native schema have meaning.
/// Unknown properties are private even when another acquisition uses the same spelling.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConnectionOutcomeProperties {
    pub database: Option<&'static str>,
    pub server_version: Option<&'static str>,
    pub observed_at: Option<&'static str>,
    pub availability_prefix: Option<&'static str>,
}

#[derive(Clone, Debug)]
pub struct ConnectionOutcomeProfile {
    pub scope: MeasurementScope,
    pub metrics: Vec<ConnectionOutcomeMetricSpec>,
    pub properties: ConnectionOutcomeProperties,
}

impl ConnectionOutcomeProfile {
    /// Only a native clock read with this counter can establish its rate.
    pub fn observed_at<'a>(&self, counters: &'a NativeCounterSet) -> Option<&'a str> {
        counters.properties.get(self.properties.observed_at?).map(String::as_str)
    }

    pub fn declares_metric(&self, key: &str) -> bool {
        self.metrics.iter().any(|metric| metric.native_key == key)
    }
}

use crate::ResetMarker;
use crate::native_counters::NativeCounterSet;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ConnectionOutcomeObservation {
    pub source: String,
    pub counters: NativeCounterSet,
}

impl ConnectionOutcomeObservation {
    pub fn key(&self) -> crate::Result<String> {
        self.counters.key()
    }
}
pub fn native_connection_rate(
    profile: &ConnectionOutcomeProfile,
    counters: &NativeCounterSet,
    metric: &ConnectionOutcomeMetricSpec,
) -> Option<super::ConnectionOutcomeRate> {
    if metric.availability != ConnectionOutcomeAvailability::Supported {
        return None;
    }
    let counter = counters.counters.iter().find(|counter| counter.key == metric.native_key)?;
    if counter.nature != CounterNature::Cumulative || counter.unit != CounterUnit::Count {
        return None;
    }
    let ResetMarker::At(reset_at) = &counter.reset else { return None };
    let observed_at = profile.observed_at(counters)?;
    let seconds = crate::counter_rates::counter_span_seconds(&counter.reset, observed_at)?;
    let value = counter.value.integer()? as f64;
    let rate = crate::counter_rates::AdmittedCounterRate::new(value, seconds)?;
    Some(super::ConnectionOutcomeRate {
        per_second: rate.per_second(),
        seconds: rate.seconds(),
        reset_at: reset_at.clone(),
        observed_at: observed_at.to_owned(),
    })
}
