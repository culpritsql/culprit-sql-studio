//! Inputs retained with a native cache definition before its source is bound by the host.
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
