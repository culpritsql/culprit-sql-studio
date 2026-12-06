//! Original scalar facts are bound to one retained statement, not an execution count.
use super::{binding::PayloadBinding, *};
use culprit_model::{
    plan::{
        digest,
        facts::{PlanParameterContext, PlanParameterIssue, redact_parameter_context},
        json_size,
    },
    sql::{redact_sql_for_grammar, strip_database},
};

pub const MAX_MSSQL_PARAMETER_CONTEXT_BYTES: usize = 16 * 1024;
const MAX_PARAMETER_FACT_BYTES: usize = 8 * 1024;
pub const MSSQL_PARAMETER_CONTEXT_SCOPE_DOMAIN: &str = "mssql-parameter-context-scope-v1";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
/// Hashes bind source-owned facts to native content. The authenticated row supplies provenance; these fields
/// establish no execution identity, reuse, completion, timing or counterfactual benefit.
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlParameterContextProof {
    pub source_scope: String,
    pub input_sha256: String,
    pub context: PlanParameterContext,
}

impl MssqlParameterContextProof {
    pub fn for_scope(
        source_scope: String,
        definition: &MssqlRetainedPlanDefinition,
        mut context: PlanParameterContext,
    ) -> Result<Self> {
        if !definition.is_valid() || !context.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        redact_context(&mut context);
        if json_size(&context, MAX_PARAMETER_FACT_BYTES).is_err() {
            context = PlanParameterContext {
                retrieved_from_cache: context.retrieved_from_cache,
                parameters: vec![],
                uses: vec![],
                issues: vec![PlanParameterIssue::MetadataLimit],
            };
        }
        let value = Self {
            input_sha256: Self::content_fingerprint(&source_scope, definition, &context)?,
            source_scope,
            context,
        };
        if !value.matches_contents(definition) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(value)
    }

    pub fn is_valid(&self) -> bool {
        valid_digest(&self.source_scope)
            && valid_digest(&self.input_sha256)
            && self.context.is_valid()
            && json_size(self, MAX_MSSQL_PARAMETER_CONTEXT_BYTES).is_ok()
            && {
                let mut safe = self.context.clone();
                redact_context(&mut safe);
                safe == self.context
            }
    }

    pub fn matches_contents(&self, definition: &MssqlRetainedPlanDefinition) -> bool {
        self.is_valid()
            && definition.batch_plan.is_valid()
            && definition.batch_plan.payload.is_available()
            && definition.batch_plan.native_sha256.is_some()
            && Self::content_fingerprint(&self.source_scope, definition, &self.context)
                .is_ok_and(|expected| expected == self.input_sha256)
    }

    /// Computes the binding digest from the supplied contents, independently of their validity.
    pub fn content_fingerprint(
        scope: &str,
        value: &MssqlRetainedPlanDefinition,
        context: &PlanParameterContext,
    ) -> Result<String> {
        serde_json::to_vec(&(
            "mssql-retained-parameter-context-v1",
            scope,
            &value.context,
            &value.module_parameters,
            PayloadBinding::from(&value.statement),
            PayloadBinding::from(&value.batch_plan),
            context,
        ))
        .map(|bytes| digest(&bytes))
        .map_err(|_| culprit_model::locate_error!(invalid()))
    }
}

fn redact_context(context: &mut PlanParameterContext) {
    let grammar = culprit_mssql_portable::PROFILE.grammar();
    redact_parameter_context(
        context,
        |name| strip_database(&redact_sql_for_grammar(name, grammar)),
        culprit_mssql_portable::plan::redact_parameter_type,
    );
}
