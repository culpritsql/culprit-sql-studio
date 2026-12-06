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

#[derive(Clone, Debug)]
pub struct ConnectionOutcomeProfile {
    pub scope: MeasurementScope,
    pub metrics: Vec<ConnectionOutcomeMetricSpec>,
    /// Optional native clock from the SAME counter statement. Client clocks and an earlier probe cannot fill it.
    pub observed_at: Option<String>,
}
