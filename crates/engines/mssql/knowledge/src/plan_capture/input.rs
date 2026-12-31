//! Bind the selected statement to the original native cache or receipt.

use super::{MssqlPlan, OriginalStatementEvidence, PlanInputOrigin, finish, statement::batch_slice};
use crate::plan_cache::{
    definitions::{MssqlModuleParameters, MssqlRelationalInputBinding},
    runtime::CachedStatementContext,
};
use crate::request_work::participant::Place;
use culprit_model::Result;
use culprit_mssql_portable::plan::{
    ExpectedBindings, OriginalNamespace, StatementInput, StatementOrigin, read_original_evidence,
    read_selected_statement,
};
use culprit_protocol::SourcePartition;

pub struct CachedInputContext<'a> {
    pub statement: &'a CachedStatementContext,
    pub module_parameters: Option<&'a MssqlModuleParameters>,
    pub text: Option<&'a str>,
    pub origin: PlanInputOrigin<'a>,
}

impl PlanInputOrigin<'_> {
    fn is_valid(&self) -> bool {
        match self {
            Self::OriginalNative { read } => read.is_none_or(|read| {
                read.is_valid() && read.target.database().is_some() && read.target.engine() == crate::ID
            }),
            Self::OriginalOnServer { read, database: _ } => {
                read.is_valid() && matches!(Place::of(&read.target), Some(Place::Server))
            }
            Self::OriginalCapture { target, partition } => {
                Place::of(target).is_some() && partition.is_valid_for(target)
            }
            Self::StoredRedacted { .. } => true,
        }
    }

    fn original_database(&self) -> Option<&str> {
        let target = match self {
            Self::OriginalOnServer { read, database } => return read.has_qualified_local_owner().then_some(*database),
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
