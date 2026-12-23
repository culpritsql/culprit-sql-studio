//! Composition root for opt-in adapters. Runtime registration uses the same contract as the built-ins.

use super::*;
use culprit_evidence::delivery::object_store::provider::RecoveryProvider;
use culprit_model::error::Result;
use culprit_protocol::FleetSummary;

pub struct CollectorRuntime<H: SourceHost> {
    roster: Arc<culprit_model::Roster>,
    pub(super) recovery: recovery::RecoveryRegistry,
    providers: Vec<(culprit_model::EngineId, H::Provider)>,
    pub(super) credentials: Option<Arc<dyn culprit_auth::CredentialResolver>>,
    synthesizer: Option<Arc<dyn crate::collector::synthesis::Synthesizer>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) sink: Option<destination::OpenSink>,
}
impl<H: SourceHost> CollectorRuntime<H> {
    pub fn new(roster: Arc<culprit_model::Roster>) -> Self {
        Self {
            roster,
            recovery: recovery::RecoveryRegistry::builtins(H::recovery_providers()),
            providers: vec![],
            credentials: None,
            synthesizer: None,
            #[cfg(any(test, feature = "test-support"))]
            sink: None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn empty(roster: Arc<culprit_model::Roster>) -> Self {
        Self {
            roster,
            recovery: recovery::RecoveryRegistry::default(),
            providers: vec![],
            credentials: None,
            synthesizer: None,
            sink: None,
        }
    }
    /// Deliver there instead of to the configured warehouse, which is still opened.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_sink(mut self, sink: destination::OpenSink) -> Self {
        self.sink = Some(sink);
        self
    }
    /// Select a trusted provider of the host. Configuration files cannot supply one.
    pub fn with_provider(mut self, engine: culprit_model::EngineId, registration: H::Provider) -> Result<Self> {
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
    #[doc(hidden)]
    pub fn host(&self, path: &Path) -> H {
        H::open(path, self.roster.clone(), self.providers.clone())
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
    pub(super) fn automatic_synthesis(
        &self,
        host: &H,
        budget: crate::collector::outbox::CompletedCaptureBudget,
    ) -> Result<crate::collector::synthesis::AutomaticSynthesis> {
        crate::collector::synthesis::AutomaticSynthesis::new_in(
            self.synthesizer.clone().map_or_else(|| host.synthesizer(), Ok)?,
            budget,
            host.roster().clone(),
        )
    }
    /// Validate the configuration and preview declared schedules without tokens, connections or recovery.
    /// The running service resolves enrollment again with the recovered approvals and live route generations.
    pub fn validate(&self, config: &CollectorConfig) -> Result<culprit_protocol::MonitoringEnrollmentSummary> {
        let configured = ConfiguredAdapters::new(config, SourceMode::Collect, self)?;
        monitoring::Enrollment::preview(&configured.host, config)
    }
    /// Explicit namespace provisioning. Normal startup refuses a missing remote history.
    pub async fn initialize(&self, config: &CollectorConfig) -> Result<()> {
        ConfiguredAdapters::new(config, SourceMode::Collect, self)?.open(RecoveryStart::Initialize).await.map(|_| ())
    }
    /// Lets the next start send every range again that delivery had set aside, and returns their number. Refused while
    /// a collector uses this state. Neither the archive nor the warehouse is asked.
    pub async fn send_again(&self, config: &CollectorConfig) -> Result<u32> {
        let contract = ConfiguredAdapters::new(config, SourceMode::DeliveryOnly, self)?.contract;
        restore::send_again(&config.state, &contract).await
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
