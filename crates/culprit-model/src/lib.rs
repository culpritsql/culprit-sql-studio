//! Portable models and shared primitives for Culprit. The ownership derive is compiled on the host.

pub mod actual;
mod auth_kind;
pub mod authentication_endpoint;
pub mod capability;
pub mod catalog;
pub mod cloud_provider;
pub mod connection_security;
pub mod coverage;
pub mod dialect;
pub mod disclosure;
pub mod engine;
mod engine_facts;
pub mod engine_owners;
pub mod error;
pub mod error_detail;
pub mod file_kind;
pub mod finding;
pub mod fix;
pub mod format;
pub mod i18n;
pub mod identity;
pub mod ids;
pub mod index_state;
pub mod limits;
pub mod live_values;
pub mod measurement;
pub mod period;
pub mod plan;
pub mod plan_leaves;
pub mod plan_names;
pub mod plan_policy;
pub mod platform;
pub mod policy_values;
pub mod presentation;
pub mod products;
pub mod profile;
mod provenance;
pub mod redaction_token;
pub mod resources;
pub mod roster;
mod secret;
pub mod sections;
pub mod server;
pub use sections::*;
pub mod session;
pub mod snapshot;
pub mod span;
pub mod sql;
pub mod statement_metrics;
pub mod time;
pub mod ts_exports;
pub mod waits;
pub mod wire_leaves;
pub mod workload;

pub use auth_kind::AuthKind;
pub use capability::*;
pub use cloud_provider::CloudProvider;
pub use connection_security::{ConnectionSecurityMode, ConnectionSecuritySpec};
pub use coverage::{CollectorNote, Coverage, Source, SourceOutcome, SourceState, StateSourceCoverage};
pub use dialect::*;
pub use engine::{Engine, EngineId, ResolvedEngine};
pub use engine_facts::EngineFacts;
pub use engine_owners::{EngineOwners, OwnerVisitor, OwnerWalkError, OwnerWalkResult};
pub use error::{Error, ErrorCode, ErrorDetail, Result};
pub use file_kind::FileKind;
pub use fix::Fix;
pub use format::span_when;
pub use i18n::LocalizedText;
pub use identity::{
    ActivityKey, BaselinePurpose, BaselineReference, CaptureIdentity, CaptureRevision, ConfiguredConnectionIdentity,
    DatabaseIdentity, DatabaseLocation, NativeActivityIdentity, NativeIdentity, NativePlanIdentity,
    NativeQueryIdentity, ScanReference, SharedResourceIdentity, SharedResourceKind,
};
pub use ids::{CheckId, ConnectionName, FindingId, MetricKey, SourceId, StoreKind};
pub use index_state::IndexState;
pub use live_values::*;
pub use measurement::MeasurementScope;
pub use plan::facts as plan_facts;
pub use plan::{Deadlock, deadlock};
pub use plan_leaves::*;
pub use plan_names::*;
pub use plan_policy::PlanPolicy;
pub use platform::{PLATFORMS, Platform};
pub use policy_values::*;
pub use presentation::*;
pub use products::*;
pub use profile::*;
pub use provenance::ComponentVersion;
pub use redaction_token::{RedactionToken, SensitiveValue};
pub use roster::{EngineRefusal, ResolveResult, Roster, RosterBuildError, ValueAdmissionError};
pub use secret::Secret;
pub use server::{ResolvedServer, ServerInfo, version_at_least};
pub use session::{SessionAction, session_number};
pub use snapshot::{Environment, SnapshotBase, SnapshotBaseFields};
pub use span::*;
pub use statement_metrics::*;
pub use time::{
    Comparison, ComparisonReason, CounterTransition, MeasurementContext, MeasurementPeriod, MeasurementSource,
    ObservationBounds, ObservationWindow, ResetMarker, SourceContinuity, TelemetryInterval, WorkloadKind,
};
pub use waits::{SignalScope, WaitScope};
pub use wire_leaves::{Counter, Digest, UtcInstant, parse_utc_instant, valid_digest};

/// The exact string used by a wire-tagged enum in saved data and generated facts.
pub fn wire_name<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

fn invalid_source() -> Error {
    Error::invalid(t!("collection.invalid_source"))
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod lookup_observer;
