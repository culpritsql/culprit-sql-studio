//! Composition root for opt-in adapters. Runtime registration uses the same contract as the built-ins.

use super::*;
use culprit_evidence::delivery::object_store::provider::RecoveryProvider;
use culprit_model::error::Result;
use culprit_protocol::FleetSummary;

pub struct CollectorRuntime {
    roster: Arc<culprit_model::Roster>,
    pub(super) recovery: recovery::RecoveryRegistry,
    pub(super) providers: Vec<(culprit_model::EngineId, crate::ProviderRegistration)>,
    pub(super) credentials: Option<Arc<dyn culprit_auth::CredentialResolver>>,
    synthesizer: Option<Arc<dyn crate::collector::synthesis::Synthesizer>>,
}
impl CollectorRuntime {
    pub fn new(roster: Arc<culprit_model::Roster>) -> Self {
        let providers: Vec<Arc<dyn RecoveryProvider>> = vec![
            #[cfg(feature = "recovery-azure")]
            Arc::new(culprit_blob_azure::WRITE),
            #[cfg(feature = "recovery-s3")]
            Arc::new(culprit_blob_s3::WRITE),
        ];
        Self {
            roster,
            recovery: recovery::RecoveryRegistry::builtins(providers),
            providers: vec![],
            credentials: None,
            synthesizer: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn empty(roster: Arc<culprit_model::Roster>) -> Self {
        Self {
            roster,
            recovery: recovery::RecoveryRegistry::default(),
            providers: vec![],
            credentials: None,
            synthesizer: None,
        }
    }
    /// Select the same trusted provider registration used by Workspace; configuration files cannot supply it.
    pub fn with_provider(
        mut self,
        engine: culprit_model::EngineId,
        registration: crate::ProviderRegistration,
    ) -> Result<Self> {
        let admitted = self.roster.require(&engine)?;
        if registration.engine() != &admitted.id() {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        if self.providers.iter().any(|(selected, _)| *selected == engine) {
            return Err(culprit_model::error::Error::invalid(culprit_model::t!("engine.registry.duplicate_provider")));
        }
        self.providers.push((engine, registration));
        Ok(self)
    }
    pub(super) fn workspace(&self, path: &Path) -> Workspace {
        let mut workspace = Workspace::open_in(path, self.roster.clone());
        workspace.providers = self.providers.clone();
        workspace
    }
    pub fn with_recovery_provider(mut self, provider: Arc<dyn RecoveryProvider>) -> Result<Self> {
        self.recovery.register(provider)?;
        Ok(self)
    }
    /// Embedders may supply their own profile registry. No role inherits a different profile implicitly.
    /// Set-once: a second call is refused.
    pub fn with_credentials(mut self, credentials: Arc<dyn culprit_auth::CredentialResolver>) -> Result<Self> {
        if self.credentials.is_some() {
            return Err(culprit_model::error::Error::invalid(culprit_model::t!("engine.credentials.invalid_profile")));
        }
        self.credentials = Some(credentials);
        Ok(self)
    }
    /// Replace only pure retained-evidence analysis. Native collection and credential ownership stay unchanged.
    /// Set-once: a second call is refused.
    pub fn with_synthesizer(mut self, synthesizer: Arc<dyn crate::collector::synthesis::Synthesizer>) -> Result<Self> {
        if self.synthesizer.is_some() {
            return Err(culprit_model::error::Error::invalid(culprit_model::t!(
                "engine.registry.invalid_qualification"
            )));
        }
        self.synthesizer = Some(synthesizer);
        Ok(self)
    }
    pub(super) fn synthesizer(
        &self,
        workspace: &Workspace,
    ) -> Result<Arc<dyn crate::collector::synthesis::Synthesizer>> {
        if let Some(synthesizer) = &self.synthesizer {
            return Ok(synthesizer.clone());
        }
        Ok(Arc::new(crate::checks_synthesis::ChecksSynthesizer::new_in(
            Arc::new(culprit_core::analysis::pipeline_in(&workspace.extra_checks, &workspace.roster)),
            culprit_core::retained_synthesis::checks_synthesis::BUILTIN_RULES_VERSION,
            workspace.roster.clone(),
        )?))
    }
    pub(super) fn automatic_synthesis(
        &self,
        workspace: &Workspace,
        budget: crate::collector::outbox::CompletedCaptureBudget,
    ) -> Result<crate::collector::synthesis::AutomaticSynthesis> {
        crate::collector::synthesis::AutomaticSynthesis::new_in(
            self.synthesizer(workspace)?,
            budget,
            workspace.roster.clone(),
        )
    }
    /// Validate the configuration and preview declared schedules without tokens, connections or recovery.
    /// The running service resolves enrollment again with the recovered approvals and live route generations.
    pub fn validate(&self, config: &CollectorConfig) -> Result<culprit_protocol::MonitoringEnrollmentSummary> {
        let configured = ConfiguredAdapters::new(config, SourceMode::Collect, self)?;
        monitoring::Enrollment::preview(&configured.workspace, config)
    }
    /// Explicit namespace provisioning. Normal startup refuses a missing remote history.
    pub async fn initialize(&self, config: &CollectorConfig) -> Result<()> {
        ConfiguredAdapters::new(config, SourceMode::Collect, self)?.open(RecoveryStart::Initialize).await.map(|_| ())
    }
    /// The host must first establish that the previous source owner is quiescent.
    /// A storage epoch fences writes, never an orphan SQL request. Delivery-only mode needs no source assertion.
    pub async fn run(
        &self,
        config: &CollectorConfig,
        mode: SourceMode,
        cancellation: &CancellationToken,
        max_work: Option<u32>,
        reporter: &dyn ServiceReporter,
    ) -> Result<FleetSummary> {
        run_with_runtime(self, config, mode, cancellation, max_work, reporter).await
    }
}
