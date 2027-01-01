//! Bind the selected engine providers to the application's snapshot, plan and
//! capture unions. Only this composition layer sees both sides of that boundary.
mod bindings;
mod provider;

/// What the tests of a scheduled read expect of its approval.
#[cfg(all(test, any(feature = "mssql", feature = "postgres")))]
#[path = "../../../tests/support/capture_fixtures/baseline_profile.rs"]
mod baseline_profile;

#[cfg(all(test, any(feature = "mysql", feature = "postgres", feature = "sqlite", feature = "yugabyte")))]
mod played;

#[cfg(all(test, feature = "mysql"))]
mod replay;

#[cfg(all(
    test,
    any(feature = "clickhouse", feature = "mssql", feature = "mysql", feature = "postgres", feature = "yugabyte")
))]
mod searched;

pub use bindings::*;
pub use provider::{
    Provider, ProviderReads, QuerySession, ScanSource, ServerStatement, SourceProfileAdmission, TelemetryProvider,
    TelemetryRequest,
};

use culprit_core::telemetry::NativeSessionReadWork;
use culprit_read::provider_observation as observation;

pub type ProviderReadContext = observation::ProviderReadContext<NativeSessionReadWork>;
pub type ProviderReadObservation = observation::ProviderReadObservation<NativeSessionReadWork>;
