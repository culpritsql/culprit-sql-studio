//! Adapt a concrete captured source to SQL Server's statement input.
use culprit_model::Result;
use culprit_mssql::plan_cache::{
    definitions::{MssqlModuleParameters, MssqlRelationalInputProof},
    runtime::CachedStatementContext,
};
use culprit_mssql::plan_capture as owner;
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::NativeReadContext;

use culprit_mssql::plan_capture::OriginalStatementEvidence;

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
        source: &'a crate::telemetry::CollectionDescription,
    },
    StoredRedacted {
        proof: Option<&'a MssqlRelationalInputProof>,
    },
}

impl<'a> CachedInputContext<'a> {
    fn into_owner(self) -> owner::CachedInputContext<'a> {
        let origin = match self.origin {
            PlanInputOrigin::OriginalNative { read } => owner::PlanInputOrigin::OriginalNative { read },
            PlanInputOrigin::OriginalCapture { source } => {
                owner::PlanInputOrigin::OriginalCapture { target: &source.target, partition: &source.partition }
            }
            PlanInputOrigin::StoredRedacted { proof } => owner::PlanInputOrigin::StoredRedacted { proof },
        };
        owner::CachedInputContext {
            statement: self.statement,
            module_parameters: self.module_parameters,
            text: self.text,
            origin,
        }
    }
}

pub fn parse_cached_statement(xml: &str, context: CachedInputContext<'_>) -> Result<Plan> {
    crate::facts::mssql::bind_plan(owner::parse_cached_statement(xml, context.into_owner())?)
}

pub fn original_statement_evidence(xml: &str, context: CachedInputContext<'_>) -> Option<OriginalStatementEvidence> {
    owner::original_statement_evidence(xml, context.into_owner())
}
