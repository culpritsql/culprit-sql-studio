//! Bind the selected engine providers to the application's snapshot, plan and
//! capture unions. Only this composition layer sees both sides of that boundary.
mod bindings;
mod provider;

pub use bindings::*;
pub use provider::{
    Provider, ProviderReads, QuerySession, ScanSource, ServerStatement, SourceProfileAdmission, TelemetryProvider,
    TelemetryRequest,
};

use culprit_core::telemetry::NativeSessionReadWork;
use culprit_read::provider_observation as observation;

pub type ProviderReadContext = observation::ProviderReadContext<NativeSessionReadWork>;
pub type ProviderReadObservation = observation::ProviderReadObservation<NativeSessionReadWork>;
