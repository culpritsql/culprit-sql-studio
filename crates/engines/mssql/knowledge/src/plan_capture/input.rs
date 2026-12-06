//! Bind the selected statement to the original native cache or receipt.
use super::{MssqlPlan, finish, statement::batch_slice};
use crate::plan_cache::{
    definitions::{MssqlModuleParameters, MssqlRelationalInputBinding, MssqlRelationalInputProof},
    runtime::CachedStatementContext,
};
use culprit_model::{Result, plan_facts::PlanParameterContext};
use culprit_mssql_portable::plan::{
    ExpectedBindings, OriginalNamespace, StatementInput, StatementOrigin, read_original_evidence,
    read_selected_statement,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

pub struct CachedInputContext<'a> {
    pub statement: &'a CachedStatementContext,
    pub module_parameters: Option<&'a MssqlModuleParameters>,
    pub text: Option<&'a str>,
    pub origin: PlanInputOrigin<'a>,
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

impl PlanInputOrigin<'_> {
    fn is_valid(&self) -> bool {
        match self {
            Self::OriginalNative { read } => read.is_none_or(|read| {
                read.is_valid() && read.target.database().is_some() && read.target.engine() == crate::ID
            }),
            Self::OriginalCapture { target, partition } => {
                target.engine() == crate::ID && target.database().is_some() && partition.is_valid_for(target)
            }
            Self::StoredRedacted { .. } => true,
        }
    }

    fn original_database(&self) -> Option<&str> {
        let target = match self {
            Self::OriginalNative { read: Some(read) } if read.has_qualified_local_owner() => &read.target,
            Self::OriginalCapture { target, partition }
                if partition.is_qualified() && matches!(partition, SourcePartition::InstanceLocal { .. }) =>
            {
                target
            }
            _ => return None,
        };
        target.database().map(|database| database.database.as_str())
    }
}

impl CachedInputContext<'_> {
    pub(super) fn checked_statement(&self) -> Result<StatementInput<'_>> {
        if !self.statement.is_valid()
            || !self.statement.identity.has_plan_handle()
            || !self.statement.identity.has_sql_handle()
            || !self.origin.is_valid()
        {
            return Err(culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")));
        }

        let origin = match &self.origin {
            PlanInputOrigin::StoredRedacted { proof } => StatementOrigin::StoredRedacted {
                bindings: proof.map(|proof| {
                    if proof.is_valid() {
                        ExpectedBindings::Checked(
                            proof.bindings.iter().map(|binding| (binding.node_id, binding.input)).collect(),
                        )
                    } else {
                        ExpectedBindings::Invalid
                    }
                }),
            },
            _ => StatementOrigin::Original {
                namespace: self
                    .origin
                    .original_database()
                    .map(|database| OriginalNamespace { database, batch_slice: batch_slice(self.statement).ok() }),
            },
        };
        Ok(StatementInput {
            query_hash: self.statement.query_hash.as_deref(),
            text: self.text,
            table_parameters: self
                .module_parameters
                .filter(|parameters| parameters.is_valid_for(self.statement))
                .map(|parameters| &parameters.table_parameters),
            origin,
        })
    }
}

/// Parse once and qualify declarations while the exact native statement/scope still exists. A detached Plan tree
/// or a variable-shaped display name cannot establish which module owns an input introduced by inlined code.
pub fn parse_cached_statement(xml: &str, context: CachedInputContext<'_>) -> Result<MssqlPlan> {
    finish(read_selected_statement(xml, context.checked_statement()?)?)
}

/// Optional classification of already-retained native bodies. No source I/O, counters or plan display tree are
/// acquired here; unsupported/ambiguous native scope keeps the payload but supplies no positive proof.
#[derive(Clone)]
pub struct OriginalStatementEvidence {
    pub relational_inputs: Option<Vec<MssqlRelationalInputBinding>>,
    pub parameter_context: Option<PlanParameterContext>,
}

pub fn original_statement_evidence(xml: &str, context: CachedInputContext<'_>) -> Option<OriginalStatementEvidence> {
    let input = context.checked_statement().ok()?;
    let evidence = read_original_evidence(xml, &input)?;
    Some(OriginalStatementEvidence {
        relational_inputs: evidence.relational_inputs.map(|bindings| {
            bindings.into_iter().map(|(node_id, input)| MssqlRelationalInputBinding { node_id, input }).collect()
        }),
        parameter_context: evidence.parameter_context,
    })
}
