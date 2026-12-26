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
use culprit_protocol::{DiagnosticEvidenceRef, StateSnapshotDescription};

pub fn valid_work_receipt(receipt: &DiagnosticEvidenceRef) -> bool {
    receipt.singleton_operational_key(crate::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id).is_some()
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
        let (origin, finished) = match plan {
            MssqlCurrentRequestPlan::Observed { context, observed_from, observed_until, .. } => {
                (context.origin, Some((context, observed_from, observed_until)))
            }
            MssqlCurrentRequestPlan::NoFinishedRun { origin, .. } => (*origin, None),
            MssqlCurrentRequestPlan::Unavailable { .. } => return Ok(None),
        };
        if snapshot.records != 1
            || snapshot.coverage_state()? != SourceState::Collected
            || binding != FocusedRequestBinding::Matched
            || membership != FocusedRequestMembership::Observed
        {
            return Ok(None);
        }
        match (question, finished) {
            // Unknown statement origin allows a direct profile. It cannot authorize parameter evidence.
            (MssqlQuestion::CurrentExecutionProfile, _)
                if matches!(origin, StatementOrigin::Application | StatementOrigin::Unknown) =>
            {
                Ok(Some(Self::ExecutionProfile { work_until: &snapshot.observed_until }))
            }
            (MssqlQuestion::RelationalInputContext, Some((cache, cache_from, cache_until)))
                if admits_relational_input(cache, cache_from, cache_until) =>
            {
                Ok(Some(Self::RelationalInput { cache, cache_from, cache_until }))
            }
            // The parameter question compares the generation that a plan gets with a finished run, and it needs a proven
            // origin. Azure SQL Database proves none. A question that doesn't fit leaves the answer and the others alone.
            (MssqlQuestion::CurrentExecutionProfile | MssqlQuestion::RelationalInputContext, _) => Ok(None),
            _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        activity::reads::held::current_request_work_fixture::cache, plan_cache::reads::cached_statements::context,
        request_work::MssqlCurrentPlanUnavailable,
    };
    use FocusedRequestBinding::{Matched, ParticipantChanged};
    use FocusedRequestMembership::{NotObserved, Observed};
    use MssqlQuestion::{CurrentExecutionProfile, RelationalInputContext};
    use culprit_model::{
        StateSourceCoverage,
        plan::{DefinitionPayload, PayloadUnavailable},
    };

    const FROM: &str = "2020-01-01T06:00:00Z";
    const UNTIL: &str = "2020-01-01T06:00:01Z";

    fn snapshot(records: u32, complete: bool) -> StateSnapshotDescription<String> {
        let source = crate::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id.to_owned();
        StateSnapshotDescription {
            dataset: "work".into(),
            observed_from: FROM.into(),
            observed_until: UNTIL.into(),
            records,
            sources: vec![StateSourceCoverage::observed(source, records, complete)],
        }
    }

    fn no_text() -> DefinitionPayload {
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
    }

    fn no_finished_run(origin: StatementOrigin) -> MssqlCurrentRequestPlan {
        let (observed_from, observed_until) = (FROM.into(), UNTIL.into());
        MssqlCurrentRequestPlan::NoFinishedRun { observed_from, observed_until, origin, plan: no_text() }
    }

    fn asked(question: MssqlQuestion, plan: &MssqlCurrentRequestPlan) -> Result<Option<&'static str>> {
        let snapshot = snapshot(1, true);
        let selected = CurrentWorkSelection::from_snapshot(question, &snapshot, Matched, Observed, plan)?;
        Ok(selected.map(|selection| match selection {
            CurrentWorkSelection::ExecutionProfile { work_until } => {
                assert_eq!(work_until, UNTIL);
                "profile"
            }
            CurrentWorkSelection::RelationalInput { .. } => "inputs",
        }))
    }

    fn finished(origin: StatementOrigin) -> MssqlCurrentRequestPlan {
        let mut context = context(&cache(FROM, 4)).unwrap();
        context.origin = origin;
        let (observed_from, observed_until) = (FROM.into(), UNTIL.into());
        MssqlCurrentRequestPlan::Observed { observed_from, observed_until, context: Box::new(context), plan: no_text() }
    }

    /// The incident is usually a new query that hasn't finished once, so its live numbers can't wait for that. Whose
    /// statement it is decides what is asked, and never whether the answer about the request itself can be used.
    #[test]
    fn a_plan_without_a_finished_run_or_a_proven_origin_gets_its_profile_and_not_the_parameter_question() {
        for (origin, profile) in [
            (StatementOrigin::Application, Some("profile")),
            (StatementOrigin::Unknown, Some("profile")),
            (StatementOrigin::Culprit, None),
            (StatementOrigin::CulpritMonitoring, None),
            (StatementOrigin::EngineInternal, None),
        ] {
            let inputs = (origin == StatementOrigin::Application).then_some("inputs");
            for (plan, inputs) in [(no_finished_run(origin), None), (finished(origin), inputs)] {
                assert_eq!(asked(CurrentExecutionProfile, &plan).unwrap(), profile, "{origin:?}");
                assert_eq!(asked(RelationalInputContext, &plan).unwrap(), inputs, "{origin:?}");
            }
        }
        assert!(asked(MssqlQuestion::WorkerStarvation, &finished(StatementOrigin::Application)).is_err());
        let unknown = MssqlCurrentRequestPlan::Unavailable { reason: MssqlCurrentPlanUnavailable::NotObserved };
        for question in [CurrentExecutionProfile, RelationalInputContext] {
            assert_eq!(asked(question, &unknown).unwrap(), None);
        }
    }

    #[test]
    fn a_first_run_is_profiled_only_for_the_request_that_was_found() {
        let plan = no_finished_run(StatementOrigin::Application);
        for (records, complete, binding, membership) in [
            (0, true, Matched, Observed),
            (1, false, Matched, Observed),
            (1, true, ParticipantChanged, Observed),
            (1, true, Matched, NotObserved),
        ] {
            let snapshot = snapshot(records, complete);
            let selected =
                CurrentWorkSelection::from_snapshot(CurrentExecutionProfile, &snapshot, binding, membership, &plan);
            assert!(selected.unwrap().is_none());
        }
    }
}
