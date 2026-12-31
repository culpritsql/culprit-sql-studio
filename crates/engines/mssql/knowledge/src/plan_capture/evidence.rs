//! Inputs retained with a native cache definition before its source is bound by the host.
use crate::plan_cache::definitions::{
    MssqlCachedDefinition, MssqlRetainedPlanDefinition,
    scope::{self, OriginalDefinitions},
};
use crate::plan_cache::definitions::{MssqlRelationalInputBinding, MssqlRelationalInputProof};
use culprit_model::plan_facts::PlanParameterContext;
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

#[derive(Clone)]
pub struct DefinitionRead<D> {
    pub definition: D,
    pub evidence: Option<OriginalStatementEvidence>,
}

pub enum PlanInputOrigin<'a> {
    /// Only the original acquisition can supply this namespace; a pooled probe or current connection cannot.
    OriginalNative {
        read: Option<&'a NativeReadContext>,
    },
    /// A whole server isn't a database, so its read also says in which one it was. The statement ran there.
    OriginalOnServer {
        read: &'a NativeReadContext,
        database: &'a str,
    },
    OriginalCapture {
        target: &'a CollectionTarget,
        partition: &'a SourcePartition,
    },
    StoredRedacted {
        proof: Option<&'a MssqlRelationalInputProof>,
    },
}

/// Optional classification of already-retained native bodies. No source I/O, counters or plan display tree are
/// acquired here; unsupported/ambiguous native scope keeps the payload but supplies no positive proof.
#[derive(Clone)]
pub struct OriginalStatementEvidence {
    pub relational_inputs: Option<Vec<MssqlRelationalInputBinding>>,
    pub parameter_context: Option<PlanParameterContext>,
}

impl DefinitionRead<MssqlCachedDefinition> {
    pub fn bind(self, source: &impl OriginalDefinitions) -> culprit_model::Result<MssqlCachedDefinition> {
        let mut definition = self.definition;
        if let Some(bindings) = self.evidence.and_then(|e| e.relational_inputs)
            && definition.accepts_relational_inputs(&bindings)
        {
            definition.relational_input_proof =
                Some(scope::bind_cached_relational_inputs(source, &definition, bindings)?);
        }
        definition.is_valid().then_some(definition).ok_or_else(crate::row::invalid_data)
    }
}

impl DefinitionRead<MssqlRetainedPlanDefinition> {
    pub fn bind(self, source: &impl OriginalDefinitions) -> culprit_model::Result<MssqlRetainedPlanDefinition> {
        let mut definition = self.definition;
        if let Some(evidence) = self.evidence {
            if let Some(bindings) = evidence.relational_inputs
                && definition.accepts_relational_inputs(&bindings)
            {
                definition.relational_input_proof =
                    Some(scope::bind_retained_relational_inputs(source, &definition, bindings)?);
            }
            if let Some(context) = evidence.parameter_context
                && definition.accepts_parameter_context()
            {
                definition.parameter_context_proof = scope::original_parameter_context(source, &definition, context)?;
            }
        }
        definition.is_valid().then_some(definition).ok_or_else(crate::row::invalid_data)
    }
}
