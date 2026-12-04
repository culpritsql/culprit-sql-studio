//! Check current capture contracts before passing statement selection inputs to the Showplan parser.

use culprit_core::engines::ids;

use culprit_core::{
    Plan, Result,
    plan_facts::PlanParameterContext,
    telemetry::{
        CachedStatementContext, MssqlModuleParameters, MssqlRelationalInputBinding, MssqlRelationalInputProof,
        NativeReadContext,
    },
};

use super::{
    invalid_data, read_original_evidence, read_selected_statement,
    statement::batch_slice,
    statement_input::{ExpectedBindings, OriginalNamespace, StatementInput, StatementOrigin},
};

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
    #[cfg(feature = "telemetry")]
    OriginalCapture {
        source: &'a culprit_core::telemetry::CollectionDescription,
    },
    StoredRedacted {
        proof: Option<&'a MssqlRelationalInputProof>,
    },
}

impl PlanInputOrigin<'_> {
    fn is_valid(&self) -> bool {
        match self {
            Self::OriginalNative { read } => read.is_none_or(|read| {
                read.is_valid() && read.target.database().is_some() && read.target.engine() == ids::MSSQL
            }),
            #[cfg(feature = "telemetry")]
            Self::OriginalCapture { source } => {
                source.target.engine() == ids::MSSQL
                    && source.target.database().is_some()
                    && source.partition.is_valid_for(&source.target)
            }
            Self::StoredRedacted { .. } => true,
        }
    }

    fn original_database(&self) -> Option<&str> {
        let target = match self {
            Self::OriginalNative { read: Some(read) } if read.has_qualified_local_owner() => &read.target,
            #[cfg(feature = "telemetry")]
            Self::OriginalCapture { source }
                if source.is_partition_qualified()
                    && matches!(source.partition, culprit_core::telemetry::SourcePartition::InstanceLocal { .. }) =>
            {
                &source.target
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
            return Err(invalid_data());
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
pub fn parse_cached_statement(xml: &str, context: CachedInputContext<'_>) -> Result<Plan> {
    read_selected_statement(xml, context.checked_statement()?)
}

/// Optional classification of already-retained native bodies. No source I/O, counters or plan display tree are
/// acquired here; unsupported/ambiguous native scope keeps the payload but supplies no positive proof.
pub struct OriginalStatementEvidence {
    pub relational_inputs: Option<Vec<MssqlRelationalInputBinding>>,
    pub parameter_context: Option<PlanParameterContext>,
}

pub fn original_statement_evidence(xml: &str, context: CachedInputContext<'_>) -> Option<OriginalStatementEvidence> {
    let input = context.checked_statement().ok()?;
    if !input.is_original() {
        return None;
    }
    let evidence = read_original_evidence(
        xml,
        &input,
        #[cfg(all(test, feature = "telemetry"))]
        |statement| super::original_statement_diagnostics::report(statement, &context),
    )?;
    Some(OriginalStatementEvidence {
        relational_inputs: evidence.relational_inputs.map(|bindings| {
            bindings.into_iter().map(|(node_id, input)| MssqlRelationalInputBinding { node_id, input }).collect()
        }),
        parameter_context: evidence.parameter_context,
    })
}
