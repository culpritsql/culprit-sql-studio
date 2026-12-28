//! What a host knows about an engine's adapter before it opens a connection.
use crate::{Provider, ProviderReadContext};
use culprit_core::{
    RecipeQualificationAssessment,
    telemetry::{
        BuiltinRecipeSafety, CollectionDescription, CollectionManifest, CollectionRequest, RecipeDescriptor,
        RecipeSelector, TelemetrySource,
    },
};
use culprit_model::{ComponentVersion, Engine, EngineId, error::Result};
use culprit_protocol::{connection::ConnectionSpec, recipes::DeclaredReads};
use std::sync::Arc;

/// The normal observed path never invokes an unverified/eager constructor. Configuration work is client-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderConstructionPolicy {
    Unverified,
    DeferredNativeWork,
}

pub type BuiltinSafetyVerifier = Arc<dyn Fn(&BuiltinRecipeSafety) -> Result<bool> + Send + Sync>;

/// The build that may approve its own reads, and its check of such an approval.
pub struct BuiltinSafety {
    pub component: ComponentVersion,
    pub verifier: BuiltinSafetyVerifier,
}

/// How an engine measures what a scheduled read costs the server, before a host approves the read.
pub struct CostQualification {
    /// The read on a session of its own, which counts what it cost.
    pub open: fn(&ConnectionSpec, Engine, &CollectionRequest) -> Result<Box<TelemetrySource>>,
    /// Whether the sealed capture of that read is proof enough.
    pub assess: fn(&CollectionManifest, &CollectionDescription) -> Result<RecipeQualificationAssessment>,
}

/// The host has checked that the connection belongs to this engine, and hands over the admitted engine.
pub type OpenProvider = fn(&ConnectionSpec, Engine, ProviderReadContext) -> Result<Box<dyn Provider>>;

/// An engine's adapter. To declare it reads nothing and opens nothing. Every field needs an answer, also if the answer
/// is that the engine has none.
pub struct ProviderDeclaration {
    pub engine: EngineId,
    /// Every source that a scan reads, and what the login needs for each read.
    pub reads: DeclaredReads,
    pub construction: ProviderConstructionPolicy,
    pub open: OpenProvider,
    pub recipes: Vec<RecipeDescriptor>,
    pub builtin_safety: Option<BuiltinSafety>,
    /// The scheduled reads that check the approved source before they start.
    pub profile_selectors: Vec<RecipeSelector>,
    /// `None` if the engine can't measure what a read costs.
    pub cost_qualification: Option<CostQualification>,
}
