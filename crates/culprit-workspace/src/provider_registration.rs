//! A selected provider owns both native construction and its static declarations. Listing never runs its factory.
use crate::{Provider, ProviderFactory, ProviderOperationObservation, ProviderReadContext};
use culprit_core::telemetry::{
    CollectionDescription, ExportedRecord, RecipeAdmission, RecipeCostReceipt, RecipeDescriptor,
};
use culprit_model::{
    ComponentVersion, EngineId,
    error::{DeclaredRight, Error, Result},
};
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::recipes::{Questions, recipe_catalog_is_valid};
#[cfg(feature = "collector")]
use culprit_provider_roster::CostQualification;
use culprit_provider_roster::{BuiltinSafety, ProviderDeclaration};
use std::sync::Arc;
#[cfg(all(test, feature = "collector"))]
mod profile;
#[cfg(feature = "collector")]
use {
    crate::{SourceProfileAdmission, TelemetryRequest},
    culprit_core::telemetry::{CollectionRequest, RecipeSelector, TelemetrySource},
    culprit_protocol::{DiagnosticEvidenceRef, RecipePurpose},
};

#[cfg(feature = "collector")]
pub type RecipeQualificationFactory = Arc<
    dyn Fn(
            &ConnectionSpec,
            &culprit_core::telemetry::CollectionRequest,
        ) -> Result<Box<culprit_core::telemetry::TelemetrySource>>
        + Send
        + Sync,
>;

#[cfg(feature = "collector")]
pub type RecipeQualificationIssuer = Arc<
    dyn for<'a> Fn(
            culprit_native_collector::collector::outbox::NativeQualificationEvidence<'a>,
        ) -> Result<culprit_native_collector::collector::outbox::NativeQualificationDecision>
        + Send
        + Sync,
>;

pub use culprit_provider_roster::{BuiltinSafetyVerifier, ProviderConstructionPolicy};

#[derive(Clone)]
pub struct ProviderRegistration {
    engine: EngineId,
    factory: ProviderFactory,
    construction: ProviderConstructionPolicy,
    recipes: Vec<RecipeDescriptor>,
    rights: fn(&str) -> &'static [DeclaredRight],
    questions: Questions,
    builtin_safety: Option<(ComponentVersion, BuiltinSafetyVerifier)>,
    #[cfg(feature = "collector")]
    profile_selectors: Vec<RecipeSelector>,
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
            return Err(Error::invalid(culprit_model::t!("engine.registry.invalid_recipes")));
        }
        Ok(Self {
            engine,
            factory,
            construction,
            recipes,
            rights: |_| &[],
            questions: Questions::NONE,
            builtin_safety: None,
            #[cfg(feature = "collector")]
            profile_selectors: Vec::new(),
            #[cfg(feature = "collector")]
            issuer: None,
            #[cfg(feature = "collector")]
            qualification_factory: None,
        })
    }

    /// The registration of an installed engine. The connection's owner is checked here, once for every engine.
    pub(crate) fn declared(declaration: ProviderDeclaration) -> Result<Self> {
        let (expected, open) = (declaration.engine.clone(), declaration.open);
        let factory: ProviderFactory = Arc::new(move |spec, context| {
            let owner = crate::registry::driver_owner(spec, &context, expected.clone())?;
            open(spec, owner, context)
        });
        Self::declared_with(declaration, factory)
    }

    /// The same registration with another way to open the engine. The tests put a scripted server there.
    pub(crate) fn declared_with(declaration: ProviderDeclaration, factory: ProviderFactory) -> Result<Self> {
        let ProviderDeclaration { engine, reads, construction, open: _, recipes, builtin_safety, cost_qualification } =
            declaration;
        let mut registration = Self::new(engine, factory, construction, recipes)?
            .with_rights(reads.rights)
            .with_questions(reads.questions);
        if let Some(BuiltinSafety { component, verifier }) = builtin_safety {
            registration = registration.with_builtin_safety(component, verifier)?;
        }
        #[cfg(feature = "collector")]
        for read in registration.recipes.iter().filter(|read| read.is_approved_baseline()) {
            // A database and its server can have the same selector.
            if !registration.profile_selectors.contains(&read.selector) {
                registration.profile_selectors.push(read.selector.clone());
            }
        }
        #[cfg(feature = "collector")]
        if let Some(CostQualification { open, assess }) = cost_qualification {
            let expected = registration.engine.clone();
            registration = registration.with_native_qualification_issuer(
                Arc::new(move |spec, request| {
                    let context = ProviderReadContext::unobserved();
                    open(spec, crate::registry::driver_owner(spec, &context, expected.clone())?, request)
                }),
                Arc::new(move |evidence| assess(evidence.manifest, evidence.captured.source())),
            )?;
        }
        // Only a collector measures reads for its schedule.
        #[cfg(not(feature = "collector"))]
        let _ = cost_qualification;
        Ok(registration)
    }

    pub fn engine(&self) -> &EngineId {
        &self.engine
    }

    pub fn telemetry_recipes(&self) -> &[RecipeDescriptor] {
        &self.recipes
    }

    /// What the login needs for each read. An installed engine always says so, in the table of the registry. Without it, a
    /// refusal shows only what the server said.
    pub fn with_rights(mut self, rights: fn(&str) -> &'static [DeclaredRight]) -> Self {
        self.rights = rights;
        self
    }

    /// Which of its reads a case asks for. Without it, the collector asks nothing about a case of this engine.
    pub fn with_questions(mut self, questions: Questions) -> Self {
        self.questions = questions;
        self
    }

    pub fn questions(&self) -> Questions {
        self.questions
    }

    /// What the login needs for the read that answers this request. A request that no registered read answers has no
    /// declaration.
    pub fn rights_for(&self, request: &culprit_core::telemetry::CollectionRequest) -> &'static [DeclaredRight] {
        let recipe = self.recipes.iter().find(|recipe| recipe.accepts(request));
        recipe.map_or(&[], |recipe| (self.rights)(&recipe.id))
    }

    /// Trusted source code supplies this verifier. Structural/deserialized policy data cannot install it.
    /// Set-once: a second call is refused.
    pub fn with_builtin_safety(mut self, component: ComponentVersion, verifier: BuiltinSafetyVerifier) -> Result<Self> {
        if self.builtin_safety.is_some()
            || !culprit_core::telemetry::BuiltinRecipeSafety::component_is_valid(&component)
        {
            return Err(Error::invalid(culprit_model::t!("engine.registry.invalid_qualification")));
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
    pub fn with_profile_selectors(mut self, selectors: Vec<RecipeSelector>) -> Result<Self> {
        if !self.profile_selectors.is_empty()
            || self.construction != ProviderConstructionPolicy::DeferredNativeWork
            || selectors.is_empty()
            || selectors.len() > self.recipes.len()
            || selectors.iter().enumerate().any(|(index, selector)| {
                selectors[..index].contains(selector)
                    || !self
                        .recipes
                        .iter()
                        .any(|recipe| recipe.purpose.serves(RecipePurpose::Baseline) && recipe.selector == *selector)
            })
        {
            return Err(Error::invalid(culprit_model::t!("engine.registry.invalid_qualification")));
        }
        self.profile_selectors = selectors;
        Ok(self)
    }

    #[cfg(feature = "collector")]
    pub fn supports_profile_source(&self, selector: &RecipeSelector) -> bool {
        self.construction == ProviderConstructionPolicy::DeferredNativeWork && self.profile_selectors.contains(selector)
    }

    #[cfg(feature = "collector")]
    pub(crate) fn validate_profile(&self, request: &CollectionRequest, profile: &SourceProfileAdmission) -> Result<()> {
        let selected = self.recipes.iter().any(|recipe| {
            recipe.purpose.serves(RecipePurpose::Baseline) && recipe.accepts(request) && profile.matches_recipe(recipe)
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
            return Err(Error::invalid(culprit_model::t!("engine.registry.invalid_qualification")));
        }
        Ok(())
    }

    #[cfg(feature = "collector")]
    pub(crate) fn profile_source(
        &self,
        provider: &dyn Provider,
        request: &CollectionRequest,
        profile: &SourceProfileAdmission,
    ) -> Result<Box<TelemetrySource>> {
        self.validate_profile(request, profile)?;
        let source = provider.telemetry()?.telemetry_source(TelemetryRequest::Profiled { request, profile })?;
        Ok(profile.watch_source(source))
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
        if !component.identifies_build() || !receipt.is_valid() || &receipt.component != component {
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
            || receipt.proof()? != selected.proof()?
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
            if !component.identifies_build()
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
            return Err(Error::invalid(culprit_model::t!("engine.registry.invalid_qualification")));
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
    ) -> Result<Box<culprit_core::telemetry::TelemetrySource>> {
        self.qualification_factory
            .as_ref()
            .ok_or_else(|| Error::invalid(culprit_model::t!("engine.registry.invalid_qualification")))?(
            spec, request
        )
    }

    #[cfg(feature = "collector")]
    pub(crate) fn native_issuer(&self) -> Option<RecipeQualificationIssuer> {
        self.issuer.clone()
    }

    #[cfg(feature = "collector")]
    pub(crate) fn with_installed(mut self, receipts: impl IntoIterator<Item = RecipeCostReceipt>) -> Result<Self> {
        let Some(component) = self.qualification_component().filter(|component| component.identifies_build()).cloned()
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
            return Err(Error::invalid(culprit_model::t!("engine.registry.invalid_qualification")));
        }
        Ok(self)
    }

    pub(crate) fn open(&self, spec: &ConnectionSpec) -> Result<Box<dyn Provider>> {
        let owner = crate::registry::engine(spec)?;
        self.open_for_owner(spec, ProviderReadContext::unobserved(), owner)
    }

    pub(crate) fn open_unobserved_in(
        &self,
        connection: culprit_protocol::ResolvedConnection<'_>,
    ) -> Result<Box<dyn Provider>> {
        let context = ProviderReadContext::unobserved().with_admitted_template_grammar(connection.engine());
        self.open_for_owner(connection.wire(), context, &connection.engine().id())
    }

    fn open_for_owner(
        &self,
        spec: &ConnectionSpec,
        context: ProviderReadContext,
        owner: &culprit_model::EngineId,
    ) -> Result<Box<dyn Provider>> {
        if self.engine != *owner {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        let provider = (self.factory)(spec, context)?;
        if provider.engine().id() != *owner {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        Ok(provider)
    }

    pub(crate) fn open_admitted(
        &self,
        connection: culprit_protocol::ResolvedConnection<'_>,
        observation: &ProviderOperationObservation,
    ) -> Result<Box<dyn Provider>> {
        let context = observation.context().with_admitted_template_grammar(connection.engine());
        self.open_with_read_context(connection.wire(), observation, context)
    }

    fn open_with_read_context(
        &self,
        spec: &ConnectionSpec,
        observation: &ProviderOperationObservation,
        context: ProviderReadContext,
    ) -> Result<Box<dyn Provider>> {
        let span = observation.factory();
        let result = (|| {
            if self.construction != ProviderConstructionPolicy::DeferredNativeWork {
                return Err(Error::new(
                    culprit_model::error::ErrorCode::Unsupported,
                    culprit_model::t!("engine.registry.deferred_native_required"),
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
    if receipt.read_metrics.native_session_work.as_deref().is_some_and(|work| work.has_settled_measurement_for(source))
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
