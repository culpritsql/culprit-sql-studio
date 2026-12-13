//! A current-work read has one matched point. Operator observation and parameter evidence require
//! different native origin proofs and use different clocks.
use super::MssqlQuestion;
use crate::{plan_cache::runtime::CachedStatementContext, request_work::original::MssqlCurrentRequestPlan};
use culprit_model::{
    ObservationBounds, Result, SourceState,
    error_detail::CollectionStop,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    locate_error,
    workload::StatementOrigin,
};
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity, StateSnapshotDescription};

pub fn valid_work_receipt(receipt: &DiagnosticEvidenceRef) -> bool {
    receipt.is_valid()
        && receipt.row_ordinal == 0
        && matches!(&receipt.native_key, NativeRecordIdentity::Operational {source, ..}
            if source == crate::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id)
}

pub fn admits_relational_input(cache: &CachedStatementContext, from: &str, until: &str) -> bool {
    cache.is_valid()
        && cache.identity.has_plan_handle()
        && cache.identity.has_sql_handle()
        && cache.origin == StatementOrigin::Application
        && ObservationBounds::new(from, until).is_some()
}

pub enum CurrentWorkSelection<'a> {
    ExecutionProfile { work_until: &'a str },
    RelationalInput { cache: &'a CachedStatementContext, cache_from: &'a str, cache_until: &'a str },
}

impl<'a> CurrentWorkSelection<'a> {
    /// Called only after the selected point has been matched to its request and native source.
    pub fn from_snapshot<D>(
        question: MssqlQuestion,
        snapshot: &'a StateSnapshotDescription<D>,
        binding: FocusedRequestBinding,
        membership: FocusedRequestMembership,
        plan: &'a MssqlCurrentRequestPlan,
    ) -> Result<Option<Self>> {
        let MssqlCurrentRequestPlan::Observed { context, observed_from, observed_until, .. } = plan else {
            return Ok(None);
        };
        if snapshot.records != 1
            || snapshot.coverage_state()? != SourceState::Collected
            || binding != FocusedRequestBinding::Matched
            || membership != FocusedRequestMembership::Observed
        {
            return Ok(None);
        }
        match question {
            // Unknown statement origin allows a direct profile. It cannot authorize parameter evidence.
            MssqlQuestion::CurrentExecutionProfile
                if matches!(context.origin, StatementOrigin::Application | StatementOrigin::Unknown) =>
            {
                Ok(Some(Self::ExecutionProfile { work_until: &snapshot.observed_until }))
            }
            MssqlQuestion::RelationalInputContext
                if admits_relational_input(context, observed_from, observed_until) =>
            {
                Ok(Some(Self::RelationalInput {
                    cache: context,
                    cache_from: observed_from,
                    cache_until: observed_until,
                }))
            }
            _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
}
