//! A selected provider owns both native construction and its static declarations. Listing never runs its factory.
use crate::ProviderFactory;
use culprit_core::{
    ComponentVersion, ConnectionSpec, EngineId, Error, Provider, ProviderOperationObservation, Result,
    telemetry::{
        CollectionDescription, ExportedRecord, RecipeAdmission, RecipeCostReceipt, RecipeDescriptor,
        qualification_component_is_valid, recipe_catalog_is_valid,
    },
};
use std::sync::Arc;
#[cfg(feature = "collector")]
mod profile;
#[cfg(feature = "collector")]
use culprit_core::telemetry::{
    CollectionRequest, DiagnosticEvidenceRef, RecipePurpose, RecipeSelector, SourceProfileAdmission, TelemetrySource,
};

#[cfg(feature = "collector")]
pub type RecipeQualificationFactory = Arc<
    dyn Fn(
            &ConnectionSpec,
            &culprit_core::telemetry::CollectionRequest,
        ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>>
        + Send
        + Sync,
>;

#[cfg(feature = "collector")]
pub type RecipeQualificationIssuer = Arc<
    dyn for<'a> Fn(
            culprit_collector_host::outbox::NativeQualificationEvidence<'a>,
        ) -> Result<culprit_collector_host::outbox::NativeQualificationDecision>
        + Send
        + Sync,
>;

pub type BuiltinSafetyVerifier =
    Arc<dyn Fn(&culprit_core::telemetry::BuiltinRecipeSafety) -> Result<bool> + Send + Sync>;

/// Native profile intake reuses the constructed provider and its existing reader. Construction stays lazy.
/// The implementation must check the expected native owner/role before source work and at its final witness;
/// rejecting the result only after an unqualified query ran is insufficient. The same reader checks approval
/// liveness at every internal dispatch, preserves the original deadline/caller caps and retains cancellation work.
/// No default source fallback exists and this declaration issues no native cost approval.
#[cfg(feature = "collector")]
pub type ProfileSourceFactory = Arc<
    dyn Fn(&dyn Provider, &CollectionRequest, &SourceProfileAdmission) -> Result<Box<dyn TelemetrySource>>
        + Send
        + Sync,
>;

#[cfg(feature = "collector")]
#[derive(Clone)]
struct ProfileSourceIntake {
    selectors: Vec<RecipeSelector>,
    open: ProfileSourceFactory,
}

/// The normal observed path never invokes an unverified/eager constructor. Configuration work is client-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderConstructionPolicy {
    Unverified,
    DeferredNativeWork,
}

#[derive(Clone)]
pub struct ProviderRegistration {
    engine: EngineId,
    factory: ProviderFactory,
    construction: ProviderConstructionPolicy,
    recipes: Vec<RecipeDescriptor>,
    builtin_safety: Option<(ComponentVersion, BuiltinSafetyVerifier)>,
    #[cfg(feature = "collector")]
    profile_source: Option<ProfileSourceIntake>,
    #[cfg(feature = "collector")]
    issuer: Option<RecipeQualificationIssuer>,
    #[cfg(feature = "collector")]
    qualification_factory: Option<RecipeQualificationFactory>,
}
impl ProviderRegistration {
    /// An empty catalog is explicitly undeclared support. Declarations establish neither native availability
    /// nor production cost qualification; the provider retains all native admission and lifetime checks.
    pub fn new(
        engine: EngineId,
        factory: ProviderFactory,
        construction: ProviderConstructionPolicy,
        recipes: Vec<RecipeDescriptor>,
    ) -> Result<Self> {
        if !recipe_catalog_is_valid(&recipes) {
            return Err(Error::invalid(culprit_core::t!("engine.registry.invalid_recipes")));
        }
        Ok(Self {
            engine,
            factory,
            construction,
            recipes,
            builtin_safety: None,
            #[cfg(feature = "collector")]
            profile_source: None,
            #[cfg(feature = "collector")]
            issuer: None,
            #[cfg(feature = "collector")]
            qualification_factory: None,
        })
    }

    pub fn engine(&self) -> &EngineId {
        &self.engine
    }

    pub fn telemetry_recipes(&self) -> &[RecipeDescriptor] {
        &self.recipes
    }

    /// Trusted source code supplies this verifier. Structural/deserialized policy data cannot install it.
    /// Set-once: a second call is refused.
    pub fn with_builtin_safety(mut self, component: ComponentVersion, verifier: BuiltinSafetyVerifier) -> Result<Self> {
        if self.builtin_safety.is_some()
            || !culprit_core::telemetry::BuiltinRecipeSafety::component_is_valid(&component)
        {
            return Err(Error::invalid(culprit_core::t!("engine.registry.invalid_qualification")));
        }
        self.builtin_safety = Some((component, verifier));
        Ok(self)
    }
    pub fn verify_builtin_safety(&self, policy: &culprit_core::telemetry::BuiltinRecipeSafety) -> Result<bool> {
        let Some((component, verifier)) = &self.builtin_safety else {
            return Ok(false);
        };
        if !policy.is_valid() || &policy.component != component || !self.recipes.iter().any(|recipe| {
            policy.matches_recipe(recipe)
                && matches!(&recipe.admission, RecipeAdmission::BuiltinSafety(selected) if selected.as_ref()==policy)
        }) {
            return Ok(false);
        }
        verifier(policy)
    }

    /// Declare only the existing native routes that can enforce a source/profile expectation before reading.
    /// This grants no cost approval, performs no native work and changes no ordinary explicit source route.
    /// Set-once: a second call is refused.
    #[cfg(feature = "collector")]
    pub fn with_profile_source(mut self, selectors: Vec<RecipeSelector>, open: ProfileSourceFactory) -> Result<Self> {
        if self.profile_source.is_some()
            || self.construction != ProviderConstructionPolicy::DeferredNativeWork
            || selectors.is_empty()
            || selectors.len() > self.recipes.len()
            || selectors.iter().enumerate().any(|(index, selector)| {
                selectors[..index].contains(selector)
                    || !self
                        .recipes
                        .iter()
                        .any(|recipe| recipe.purpose == RecipePurpose::Baseline && recipe.selector == *selector)
            })
        {
            return Err(Error::invalid(culprit_core::t!("engine.registry.invalid_qualification")));
        }
        self.profile_source = Some(ProfileSourceIntake { selectors, open });
        Ok(self)
    }

    #[cfg(feature = "collector")]
    pub fn supports_profile_source(&self, selector: &RecipeSelector) -> bool {
        self.construction == ProviderConstructionPolicy::DeferredNativeWork
            && self.profile_source.as_ref().is_some_and(|intake| intake.selectors.contains(selector))
    }

    #[cfg(feature = "collector")]
    pub(crate) fn validate_profile(&self, request: &CollectionRequest, profile: &SourceProfileAdmission) -> Result<()> {
        let selected = self.recipes.iter().any(|recipe| {
            recipe.purpose == RecipePurpose::Baseline && recipe.accepts(request) && profile.matches_recipe(recipe)
        });
        let authority = match (profile.qualification(), profile.builtin_policy()) {
            (Some(receipt), None) => self.qualification_component() == Some(&receipt.component),
            (None, Some(policy)) => self.verify_builtin_safety(policy)?,
            _ => false,
        };
        if !profile.matches_request(request)
            || !self.supports_profile_source(&profile.selector())
            || !selected
            || !authority
        {
            return Err(Error::invalid(culprit_core::t!("engine.registry.invalid_qualification")));
        }
        Ok(())
    }

    #[cfg(feature = "collector")]
    pub(crate) fn profile_source(
        &self,
        provider: &dyn Provider,
        request: &CollectionRequest,
        profile: &SourceProfileAdmission,
    ) -> Result<Box<dyn TelemetrySource>> {
        self.validate_profile(request, profile)?;
        let intake = self
            .profile_source
            .as_ref()
            .ok_or_else(|| Error::invalid(culprit_core::t!("engine.registry.invalid_qualification")))?;
        let source = (intake.open)(provider, request, profile)?;
        Ok(Box::new(profile::ProfileSource::new(source, profile.clone())))
    }

    pub fn qualification_component(&self) -> Option<&ComponentVersion> {
        self.builtin_safety.as_ref().map(|(component, _)| component)
    }

    /// The caller first authenticates the artifact's manifest membership and ordinal through outbox/recovery.
    /// This gate checks exact selected receipt/source/payload consistency against this registration's declared
    /// component and native qualification issuer. It never runs the factory, discovers credentials or authorizes
    /// live native work.
    pub fn verify_cost(
        &self,
        receipt: &RecipeCostReceipt,
        source: &CollectionDescription,
        record: &ExportedRecord,
    ) -> Result<bool> {
        let Some(component) = self.qualification_component() else {
            return Ok(false);
        };
        if !qualification_component_is_valid(component) || !receipt.is_valid() || &receipt.component != component {
            return Ok(false);
        }
        let Some(recipe) = self
            .recipes
            .iter()
            .find(|recipe| recipe.id == receipt.recipe_id && recipe.version == receipt.recipe_version)
        else {
            return Ok(false);
        };
        let RecipeAdmission::Measured(selected) = &recipe.admission else {
            return Ok(false);
        };
        if !receipt.matches_recipe(recipe)
            || receipt.key()? != selected.key()?
            || !source.target.is_valid()
            || source.target.telemetry_id()? != receipt.scope.target().telemetry_id()?
        {
            return Ok(false);
        }
        self.verify_candidate(receipt, source, record)
    }

    /// Verify structural receipt, component, recipe, target, canonical-record and export-reference gates
    /// for a candidate approved by the registration's native qualification issuer.
    pub(crate) fn verify_candidate(
        &self,
        receipt: &RecipeCostReceipt,
        source: &CollectionDescription,
        record: &ExportedRecord,
    ) -> Result<bool> {
        #[cfg(not(feature = "collector"))]
        {
            let _ = (receipt, source, record);
            Ok(false)
        }
        #[cfg(feature = "collector")]
        {
            let Some(component) = self.qualification_component() else {
                return Ok(false);
            };
            if self.issuer.is_none() {
                return Ok(false);
            }
            let Some(recipe) = self
                .recipes
                .iter()
                .find(|recipe| recipe.id == receipt.recipe_id && recipe.version == receipt.recipe_version)
            else {
                return Ok(false);
            };
            if !qualification_component_is_valid(component)
                || !receipt.is_valid()
                || &receipt.component != component
                || !receipt.matches_recipe(recipe)
                || source.target.telemetry_id()? != receipt.scope.target().telemetry_id()?
                || receipt.evidence.validate_canonical_record(source, &record.record).is_err()
                || !has_native_cost_measurement(receipt, source, record)
            {
                return Ok(false);
            }
            let reference = match DiagnosticEvidenceRef::from_export(
                source,
                &receipt.evidence.manifest_sha256,
                record,
                receipt.evidence.row_ordinal,
            ) {
                Ok(reference) => reference,
                Err(_) => return Ok(false),
            };
            Ok(reference == receipt.evidence)
        }
    }

    #[cfg(feature = "collector")]
    /// Attach the native qualification source factory and issuer for this registration. Approvals are
    /// gated by the registration's declared qualification component and structural admission checks.
    /// Set-once: a second call is refused.
    pub fn with_native_qualification_issuer(
        mut self,
        factory: RecipeQualificationFactory,
        issuer: RecipeQualificationIssuer,
    ) -> Result<Self> {
        if self.issuer.is_some() || self.qualification_factory.is_some() {
            return Err(Error::invalid(culprit_core::t!("engine.registry.invalid_qualification")));
        }
        self.issuer = Some(issuer);
        self.qualification_factory = Some(factory);
        Ok(self)
    }

    #[cfg(feature = "collector")]
    pub(crate) fn qualification_source(
        &self,
        spec: &ConnectionSpec,
        request: &culprit_core::telemetry::CollectionRequest,
    ) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
        self.qualification_factory
            .as_ref()
            .ok_or_else(|| Error::invalid(culprit_core::t!("engine.registry.invalid_qualification")))?(
            spec, request
        )
    }

    #[cfg(feature = "collector")]
    pub(crate) fn native_issuer(&self) -> Option<RecipeQualificationIssuer> {
        self.issuer.clone()
    }

    #[cfg(feature = "collector")]
    pub(crate) fn with_installed(mut self, receipts: impl IntoIterator<Item = RecipeCostReceipt>) -> Result<Self> {
        let Some(component) =
            self.qualification_component().filter(|component| qualification_component_is_valid(component)).cloned()
        else {
            return Ok(self);
        };
        if self.issuer.is_none() {
            return Ok(self);
        }
        for receipt in receipts {
            if !receipt.is_valid() || receipt.component != component {
                continue;
            }
            if let Some(recipe) = self
                .recipes
                .iter_mut()
                .find(|recipe| recipe.id == receipt.recipe_id && recipe.version == receipt.recipe_version)
                && receipt.matches_recipe(recipe)
            {
                recipe.admission = RecipeAdmission::Measured(Box::new(receipt));
            }
        }
        if !recipe_catalog_is_valid(&self.recipes) {
            return Err(Error::invalid(culprit_core::t!("engine.registry.invalid_qualification")));
        }
        Ok(self)
    }

    pub(crate) fn open(&self, spec: &ConnectionSpec) -> Result<Box<dyn Provider>> {
        let owner = crate::registry::engine(spec)?;
        self.open_for_owner(spec, culprit_core::ProviderReadContext::unobserved(), owner)
    }

    pub(crate) fn open_unobserved_in(
        &self,
        connection: culprit_core::ResolvedConnection<'_>,
    ) -> Result<Box<dyn Provider>> {
        let context =
            culprit_core::ProviderReadContext::unobserved().with_admitted_template_grammar(connection.engine());
        self.open_for_owner(connection.wire(), context, &connection.engine().id())
    }

    fn open_for_owner(
        &self,
        spec: &ConnectionSpec,
        context: culprit_core::ProviderReadContext,
        owner: &culprit_core::EngineId,
    ) -> Result<Box<dyn Provider>> {
        if self.engine != *owner {
            return Err(culprit_core::EngineRefusal::InvalidSource.into());
        }
        let provider = (self.factory)(spec, context)?;
        if provider.engine().id() != *owner {
            return Err(culprit_core::EngineRefusal::InvalidSource.into());
        }
        Ok(provider)
    }

    pub(crate) fn open_admitted(
        &self,
        connection: culprit_core::ResolvedConnection<'_>,
        observation: &ProviderOperationObservation,
    ) -> Result<Box<dyn Provider>> {
        let context = observation.context().with_admitted_template_grammar(connection.engine());
        self.open_with_read_context(connection.wire(), observation, context)
    }

    fn open_with_read_context(
        &self,
        spec: &ConnectionSpec,
        observation: &ProviderOperationObservation,
        context: culprit_core::ProviderReadContext,
    ) -> Result<Box<dyn Provider>> {
        let span = observation.factory();
        let result = (|| {
            if self.construction != ProviderConstructionPolicy::DeferredNativeWork {
                return Err(Error::new(
                    culprit_core::ErrorCode::Unsupported,
                    culprit_core::t!("engine.registry.deferred_native_required"),
                ));
            }
            let owner = crate::registry::engine(spec)?;
            observation.bind_engine(owner.clone());
            self.open_for_owner(spec, context, owner)
        })();
        span.finish(&result);
        result
    }
}

/// Require native server-side cost measurements rather than client-only accounting properties.
#[cfg(feature = "collector")]
fn has_native_cost_measurement(
    receipt: &RecipeCostReceipt,
    source: &CollectionDescription,
    record: &ExportedRecord,
) -> bool {
    if let Some(work) = receipt.read_metrics.native_session_work.as_deref()
        && let Ok(summary) = work.summary(Some(source))
        && summary.state == culprit_core::telemetry::NativeReadWorkState::Settled
        && summary.issue.is_none()
        && summary.binding != culprit_core::telemetry::NativeReadOwnerBinding::Contradictory
        && summary.interval.is_some()
        && work.as_mssql().is_some_and(|mssql| {
            mssql.issue.is_none()
                && mssql.settlement == culprit_core::telemetry::NativeReadSettlement::Quiescent
                && mssql.interval.as_deref().is_some_and(|interval| {
                    interval.context.target == source.target
                        && interval.latest.is_some()
                        && interval.has_comparable_counters()
                })
        })
    {
        return true;
    }
    match &record.record {
        culprit_core::telemetry::TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::CounterSet(point),
            ..
        }) => !point.counters.is_empty(),
        culprit_core::telemetry::TelemetryRecord::Activity(_) => receipt.purpose == RecipePurpose::Baseline,
        _ => false,
    }
}

#[cfg(test)]
mod tests;
