//! What an engine's adapter offers to a host, and what the host tells it. The package holds the traits and their data.
//! It names no engine and decides nothing.
mod declaration;
mod provider;

pub use declaration::{
    BuiltinSafety, BuiltinSafetyVerifier, CostQualification, OpenProvider, ProviderConstructionPolicy,
    ProviderDeclaration,
};
pub use provider::{
    Provider, ProviderReads, ServerStatement, SourceProfileAdmission, TelemetryProvider, TelemetryRequest,
};

use culprit_core::telemetry::NativeSessionReadWork;
use culprit_read::provider_observation as observation;

pub type ProviderReadContext = observation::ProviderReadContext<NativeSessionReadWork>;
pub type ProviderReadObservation = observation::ProviderReadObservation<NativeSessionReadWork>;
