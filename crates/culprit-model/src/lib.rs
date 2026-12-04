//! Portable models and shared primitives for Culprit. The ownership derive is compiled on the host.

pub mod capability;
pub mod cloud_provider;
pub mod connection_security;
pub mod dialect;
pub mod engine;
mod engine_facts;
pub mod engine_owners;
pub mod error;
pub mod error_detail;
pub mod file_kind;
pub mod fix;
pub mod format;
pub mod i18n;
pub mod index_state;
pub mod limits;
pub mod live_values;
pub mod measurement;
pub mod plan;
pub mod plan_leaves;
pub mod plan_names;
pub mod plan_policy;
pub mod platform;
pub mod policy_values;
pub mod presentation;
pub mod products;
pub mod profile;
pub mod roster;
pub mod sections;
pub mod server;
pub mod session;
#[cfg(feature = "native-profile")]
pub mod span;
pub mod sql;
pub mod statement_metrics;
pub mod ts_exports;
pub mod waits;
pub mod wire_leaves;

pub use capability::*;
pub use cloud_provider::CloudProvider;
pub use connection_security::{ConnectionSecurityMode, ConnectionSecuritySpec};
pub use dialect::*;
pub use engine::{Engine, EngineId, ResolvedEngine};
pub use engine_facts::EngineFacts;
pub use engine_owners::{EngineOwners, OwnerVisitor, OwnerWalkError, OwnerWalkResult};
pub use error::{Error, ErrorCode, ErrorDetail, Result};
pub use file_kind::FileKind;
pub use fix::Fix;
pub use format::span_when;
pub use i18n::LocalizedText;
pub use index_state::IndexState;
pub use live_values::*;
pub use measurement::MeasurementScope;
pub use plan::{Deadlock, deadlock, facts as plan_facts};
pub use plan_leaves::*;
pub use plan_names::*;
pub use plan_policy::PlanPolicy;
pub use platform::{PLATFORMS, Platform};
pub use policy_values::*;
pub use presentation::*;
pub use products::*;
pub use profile::*;
pub use roster::{EngineRefusal, ResolveResult, Roster, RosterBuildError, ValueAdmissionError};
pub use sections::*;
pub use server::{ResolvedServer, ServerInfo, version_at_least};
pub use session::{SessionAction, session_number};
#[cfg(feature = "native-profile")]
pub use span::*;
pub use statement_metrics::*;
pub use waits::{SignalScope, WaitScope};
pub use wire_leaves::{Digest, UtcInstant, parse_utc_instant, valid_digest};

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
