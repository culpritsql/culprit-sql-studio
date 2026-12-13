//! Dispatch retained reads through the concrete variant authenticated in the original.
use super::{EngineFact, mysql::MysqlRecords, postgres::PostgresRecords};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::explanations::{Explanation, MssqlRetainedExplanation};
use crate::telemetry::DiagnosticReport;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::{
    Engine, Roster,
    error::Result,
    plan::{ActivityClient, DefinitionPayload},
};

impl EngineFact {
    pub(crate) fn retained_focused_explanation(
        &self,
        report: &DiagnosticReport,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        owner: Engine,
        roster: &Roster,
    ) -> Result<Explanation> {
        match self {
            Self::Mssql(fact) => fact.focused_report(report, original, position, owner, roster),
            _ => Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error())),
        }
    }

    pub(crate) fn is_retained_cleanup_owner(&self) -> bool {
        matches!(self, Self::Mssql(_))
    }

    pub(crate) fn retained_failure_context(&self) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)> {
        match self {
            Self::Mssql(fact) => fact.failure_context(),
            Self::Mysql(fact) => fact.failure_context(),
            Self::Postgres(fact) => fact.failure_context(),
            _ => None,
        }
    }

    pub(crate) fn annotate_retained_job(
        &self,
        answer: &mut Explanation,
        policy: impl FnOnce(&mut Explanation) -> Result<()>,
        step: impl FnOnce(&mut Explanation) -> Result<()>,
    ) -> Result<()> {
        match self {
            Self::Postgres(_) => policy(answer),
            Self::Mssql(_) => step(answer),
            _ => Ok(()),
        }
    }
}
