//! What the service asks of the host that owns saved connections, their providers and approvals.

use crate::collector::{
    fleet::FleetBackend,
    outbox::{CapturePublication, CompletedCaptureBudget, IssuedQualification, OutboxDelivery},
    synthesis::Synthesizer,
};
use culprit_auth::{CredentialProfileRegistry, DatabaseTokenProvider};
use culprit_core::telemetry::{
    BuiltinCaptureFiles, BuiltinRecipeSafety, RecipeCostReceipt, RecipeDescriptor, RecipeSelector,
};
use culprit_evidence::delivery::object_store::provider::RecoveryProvider;
use culprit_model::{AuthKind, EngineId, Result, Roster, i18n::Message};
use std::{future::Future, path::Path, sync::Arc};
use tokio_util::sync::CancellationToken;

/// Reads go through [`FleetBackend`]. The other methods read saved metadata and start no work on a source.
pub trait SourceHost: FleetBackend<BuiltinCaptureFiles> + Sized {
    /// A trusted provider chosen by the embedding program. No configuration file can name one.
    type Provider: SourceProvider;
    type Selected<'a>
    where
        Self: 'a;
    type Publication: SourcePublication;
    type Workers: SourceWorkers;

    fn open(path: &Path, roster: Arc<Roster>, providers: Vec<(EngineId, Self::Provider)>) -> Self;

    /// The kinds of credential profile a collector configuration may name.
    fn credential_profiles() -> CredentialProfileRegistry;

    /// The recovery storage this host can write, by the name a configuration gives it.
    fn recovery_providers() -> Vec<Arc<dyn RecoveryProvider>>;

    fn roster(&self) -> &Arc<Roster>;

    /// The analysis this host runs on its own reports, applied to retained captures.
    fn synthesizer(&self) -> Result<Arc<dyn Synthesizer>>;

    fn require_saved(&self, connection: &str) -> Result<()>;

    /// Sign-in kind of a saved connection whose engine and driver this host can use.
    fn checked_auth(&self, connection: &str) -> Result<AuthKind>;

    fn bind_tokens(&mut self, connection: &str, tokens: Arc<dyn DatabaseTokenProvider>) -> Result<()>;

    fn select<'a>(&'a self, connection: &'a str) -> Result<Self::Selected<'a>>;

    /// Read a declaration without the route's generation, so nothing it offers can start a capture.
    fn declared(&self, connection: &str) -> Result<Box<dyn EnrollableSource + '_>>;

    /// Bind the declaration to the saved route and the approvals installed for it.
    fn enrollable(&self, selected: &Self::Selected<'_>) -> Result<Box<dyn EnrollableSource + '_>>;

    fn saved_source(&self, selected: &Self::Selected<'_>) -> Result<SavedSource>;

    /// Hold `route` as the authority to publish a capture. A route that changed since is refused.
    fn publication(&self, connection: &str, route: &SavedSource) -> Result<Self::Publication>;

    fn workers(&self) -> &Self::Workers;

    /// Install only the approvals that this collector's own captures still prove.
    fn restore_approvals(
        &self,
        captures: &OutboxDelivery,
        budget: CompletedCaptureBudget,
        cancellation: &CancellationToken,
    ) -> impl Future<Output = Result<()>> + Send;
}

pub trait SourceProvider: Clone + Send + Sync {
    fn engine(&self) -> &EngineId;
}

/// What the provider of a saved connection declares.
pub trait EnrollableSource {
    /// Generation of the saved route. A declaration read for a preview has none.
    fn revision(&self) -> Option<&str>;
    fn recipes(&self) -> &[RecipeDescriptor];
    /// Whether the provider can check a source profile before its first read.
    fn supports_profile(&self, selector: &RecipeSelector) -> bool;
    fn verify_builtin_safety(&self, policy: &BuiltinRecipeSafety) -> Result<bool>;
    /// The approval installed for this receipt, provider and route.
    fn approval(&self, receipt: &RecipeCostReceipt) -> Result<Option<IssuedQualification>>;
    /// Which troubles only the log of the server shows, and how to let Culprit read it.
    fn only_in_its_log(&self) -> Option<Message>;
}

/// The saved row that authorizes a capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSource {
    pub id: String,
    pub generation: String,
    pub engine: EngineId,
    pub revision: String,
}

pub trait SourcePublication: CapturePublication {
    fn recheck(&self) -> Result<()>;
}

/// Bounds the disk work of one host.
pub trait SourceWorkers: Send + Sync {
    fn run<T, W>(&self, work: W) -> impl Future<Output = Result<T>> + Send
    where
        T: Send + 'static,
        W: FnOnce() -> Result<T> + Send + 'static;
}
