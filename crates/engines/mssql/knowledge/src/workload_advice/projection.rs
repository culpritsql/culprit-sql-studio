use super::{
    ForcedPlan, QueryHint, TuningAdvice, TuningRecommendation,
    capture::{TUNING, TuningEvidence, TuningRead, TuningRow, TuningRows},
};
use culprit_model::{
    Coverage, Result, SourceOutcome, SourceState, StateSourceCoverage, coverage::read_outcome, i18n::Message, message,
    plan::DefinitionPayload,
};
use culprit_protocol::SourceShutdown;
impl TuningRead {
    pub fn finish(
        self,
        coverage: &mut Coverage,
        grant_hint: &str,
        shutdown: SourceShutdown,
        query_store_readable: bool,
    ) -> Option<TuningAdvice> {
        let mut advice = TuningAdvice {
            plan_scope: culprit_protocol::confirm_shutdown(shutdown, Ok(self.plan_scope)).unwrap_or_default(),
            ..Default::default()
        };
        let mut successful = 0;
        let mut failed = 0;
        let (mut partial, mut unattributed) = (false, false);
        for (kind, result) in self.parts {
            let result = culprit_protocol::confirm_shutdown(shutdown, result);
            let result = result.map_err(|error| crate::sources::permission_hint(error, || grant_hint));
            match result {
                Ok(None) => coverage
                    .not_applicable(kind.source(), culprit_model::message!("provider.mssql.tuning.not_applicable")),
                Ok(Some(TuningRows { rows, unread_counts, unread_replicas })) => {
                    successful += 1;
                    let facts = coverage.read_rows(kind.source(), Ok(rows)).unwrap_or_default();
                    coverage.unread_counts(kind.source(), &unread_counts);
                    partial |= unread_counts.iter().any(|count| count.rows_left_out);
                    let is_hidden =
                        |fact: &TuningRow| matches!(fact, TuningRow::Hint(value) if !value.hint.is_available());
                    if facts.iter().any(is_hidden) {
                        coverage.partial(kind.source(), message!("provider.mssql.tuning.partial"));
                        partial = true;
                    } else if let Some(error) = unread_replicas {
                        coverage.partly_failed(kind.source(), &error, kind.source().needs);
                        partial = true;
                    } else if !kind.has_complete_attribution(&facts) {
                        coverage.partial(kind.source(), of_which_replica());
                        unattributed = true;
                    }
                    for fact in facts {
                        // Configured forcing/hints remain collectible when Query Store is OFF. The app grades only
                        // its readable workload; background telemetry retains the native configuration independently.
                        if query_store_readable || !matches!(fact, TuningRow::ForcedPlan(_) | TuningRow::Hint(_)) {
                            fact.append_to(&mut advice);
                        }
                    }
                }
                Err(error) => {
                    failed += 1;
                    coverage.source_failed(kind.source(), &error);
                }
            }
        }
        if failed > 0 || partial {
            coverage.partial(&TUNING, message!("provider.mssql.tuning.partial"));
        } else if unattributed {
            coverage.partial(&TUNING, of_which_replica());
        } else {
            coverage.read(&TUNING, Ok(()));
        }
        (successful > 0 || failed == 0).then_some(advice)
    }
}

impl TuningAdvice {
    /// The advice of a saved capture, with what each of its reads could see. A plan forced or a hint set in a Query
    /// Store that is off changes nothing, so without its state (`query_store_readable`) both are left out.
    pub fn from_saved(
        sources: &[StateSourceCoverage],
        rows: &[TuningEvidence<'_>],
        complete: bool,
        query_store_readable: Option<bool>,
    ) -> Result<(Option<Self>, Vec<SourceOutcome>)> {
        let mut outcomes = Vec::new();
        for read in sources {
            let own = rows.iter().filter(|row| row.reader().source().name == read.source);
            let mut outcome = read_outcome(read, own.clone().count(), complete)?;
            let is_open = own.clone().any(|row| !row.attribution_is_complete());
            if is_open && outcome.state == SourceState::Partial && outcome.reason.is_none() {
                outcome.reason = Some(of_which_replica().into());
            }
            if query_store_readable.is_none() && own.clone().any(|row| of_query_store(*row)) {
                outcome.state = SourceState::Partial;
                outcome.reason = Some(message!("provider.mssql.tuning.partial").into());
            }
            outcomes.push(outcome);
        }
        let read = |state: &SourceState| !matches!(state, SourceState::Unavailable | SourceState::NotApplicable);
        let advised = outcomes.iter().any(|outcome| read(&outcome.state)).then(|| {
            let mut scopes = rows.iter().filter_map(|row| row.plan_scope());
            let plan_scope = scopes.next().filter(|first| scopes.all(|scope| scope == *first));
            let mut advice = Self { plan_scope: plan_scope.cloned().unwrap_or_default(), ..Default::default() };
            for row in rows.iter().filter(|row| query_store_readable == Some(true) || !of_query_store(**row)) {
                row.to_row().append_to(&mut advice);
            }
            advice
        });
        let is_whole = |state: &SourceState| !matches!(state, SourceState::Unavailable | SourceState::Partial);
        let gap = !outcomes.iter().all(|outcome| is_whole(&outcome.state));
        let mut whole = read_outcome(&StateSourceCoverage::collected(TUNING.name.into(), 0), 0, true)?;
        if gap {
            let replica = Some(of_which_replica().into());
            let reasons = || outcomes.iter().filter(|outcome| !is_whole(&outcome.state)).map(|outcome| &outcome.reason);
            let only_the_replica = reasons().all(|reason| *reason == replica);
            whole.state = SourceState::Partial;
            whole.reason =
                if only_the_replica { replica } else { Some(message!("provider.mssql.tuning.partial").into()) };
        }
        outcomes.push(whole);
        Ok((advised, outcomes))
    }
}

/// Why rows that are all there still leave something open.
fn of_which_replica() -> Message {
    message!("provider.mssql.tuning.which_replica")
}

fn of_query_store(row: TuningEvidence<'_>) -> bool {
    matches!(row, TuningEvidence::ForcedPlan(_) | TuningEvidence::Hint(_))
}

impl TuningRow {
    pub fn append_to(self, advice: &mut TuningAdvice) {
        match self {
            TuningRow::Option(value) => advice.automatic_tuning.push(value),
            TuningRow::Recommendation(value) => {
                let gain = value.estimated_cpu_reduction();
                let error_prone = value.regressed_has_more_aborted_executions();
                advice.recommendations.push(TuningRecommendation {
                    name: value.name,
                    kind: value.kind,
                    reason: value.reason,
                    state: value.state,
                    query_id: value.query_id,
                    regressed_plan_id: value.regressed.plan_id,
                    recommended_plan_id: value.recommended.plan_id,
                    estimated_gain: gain,
                    error_prone,
                    script: payload_text(value.script),
                    valid_since: value.valid_since_utc_estimate,
                    last_execution: value.last_execution_at,
                    score: value.score.map(f64::from),
                    applied_at: value.applied_utc_estimate,
                    index: value.index,
                });
            }
            TuningRow::ForcedPlan(value) => advice.forced_plans.push(ForcedPlan {
                query_id: value.query_id,
                plan_id: value.plan_id,
                failures: value.failures.get() as f64,
                last_failure_reason: meaningful(value.last_failure_reason),
                last_execution: value.last_execution_at,
                forcing: meaningful(value.forcing),
            }),
            TuningRow::Hint(value) => {
                if let Some(hint) = payload_text(value.hint) {
                    advice.hints.push(QueryHint {
                        query_id: value.query_id,
                        hint_id: value.hint_id,
                        scope: value.scope,
                        hint,
                        failures: value.failures.get() as f64,
                        last_failure_reason: meaningful(value.last_failure_reason),
                    });
                }
            }
        }
    }
}
fn meaningful(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.is_empty() && v != "NONE")
}
fn payload_text(payload: DefinitionPayload) -> Option<String> {
    match payload {
        DefinitionPayload::Available { text, .. } => Some(text),
        DefinitionPayload::Unavailable { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload_advice::{
        QueryStoreScope,
        capture::{FORCED_PLANS, TuningSource},
        originals::NativeForcedPlan,
    };
    use culprit_model::{Counter, Error, ErrorCode, ResetMarker, Result, SourceFailure, SourceState};

    fn read(hints: Result<Option<TuningRows>>) -> (Option<SourceState>, bool) {
        let nothing = || Ok(Some(TuningRows { rows: vec![], unread_counts: vec![], unread_replicas: None }));
        let read = TuningRead {
            plan_scope: QueryStoreScope::Local,
            parts: vec![(TuningSource::Options, nothing()), (TuningSource::Hints, hints)],
        };
        let mut coverage = Coverage::default();
        let advice = read.finish(&mut coverage, "grant", SourceShutdown::Quiescent, true);
        let whole = coverage.outcomes().into_iter().find(|outcome| outcome.source == TUNING.name);
        (whole.map(|outcome| outcome.state), advice.is_some())
    }

    /// Hints that couldn't be read may exist. The rest is still worth showing.
    #[test]
    fn advice_is_partial_when_one_of_its_reads_failed() {
        let complete = read(Ok(Some(TuningRows { rows: vec![], unread_counts: vec![], unread_replicas: None })));
        assert_eq!(complete, (Some(SourceState::Collected), true));
        assert_eq!(read(Ok(None)), (Some(SourceState::Collected), true), "a server without hints");
        let refused = Error::new(ErrorCode::PermissionDenied, "refused");
        assert_eq!(read(Err(refused)), (Some(SourceState::Partial), true));
    }

    /// A saved answer and a live one give the same reason, and only for a row that could belong to another replica. If
    /// Query Store refused the list of replicas, both name the right that it needs.
    #[test]
    fn a_forced_plan_that_could_belong_to_another_replica_names_that_reason() {
        let forced = |plan_scope: &QueryStoreScope| {
            TuningRow::ForcedPlan(Box::new(NativeForcedPlan {
                plan_scope: plan_scope.clone(),
                query_id: "3".into(),
                plan_id: "9".into(),
                failures: Counter::new(0),
                last_failure_reason: None,
                last_execution_at: None,
                forcing: Some("MANUAL".into()),
                reset: ResetMarker::Unknown,
            }))
        };
        let reasons = |outcomes: &[SourceOutcome]| -> Vec<_> {
            let of = |source: &str| outcomes.iter().find(|outcome| outcome.source == source).unwrap();
            [FORCED_PLANS.name, TUNING.name].map(|source| of(source).reason_text().map(str::to_owned)).into()
        };
        let saved_and_live = |scope: QueryStoreScope, rows: Vec<TuningRow>, unread_replicas: Option<Error>| {
            let source = TuningSource::ForcedPlans;
            let complete = source.has_complete_attribution(&rows);
            let failure = unread_replicas.as_ref().map(|error| SourceFailure::of(error, FORCED_PLANS.needs));
            let saved = StateSourceCoverage::observed(FORCED_PLANS.name.into(), rows.len() as u32, complete)
                .with_failure(failure);
            let evidence: Vec<_> = rows.iter().map(TuningRow::evidence).collect();
            let (_, saved) = TuningAdvice::from_saved(&[saved], &evidence, true, Some(true)).unwrap();
            let mut coverage = Coverage::default();
            let parts = vec![(source, Ok(Some(TuningRows { rows, unread_counts: vec![], unread_replicas })))];
            let read = TuningRead { plan_scope: scope, parts };
            read.finish(&mut coverage, "grant", SourceShutdown::Quiescent, true).unwrap();
            [reasons(&saved), reasons(&coverage.outcomes())]
        };
        let both = |scope: QueryStoreScope, rows: Vec<TuningRow>| {
            let [saved, live] = saved_and_live(scope, rows, None);
            assert_eq!(saved, live);
            saved
        };
        let group = QueryStoreScope::ReplicaGroup { id: "1".into() };
        let why = "Query Store can have data of more than one replica here, and SQL Server doesn't say whose this is.";
        let unknown = both(QueryStoreScope::Unknown, vec![forced(&QueryStoreScope::Unknown), forced(&group)]);
        assert_eq!(unknown, [Some(why.to_owned()), Some(why.to_owned())]);
        assert_eq!(both(group.clone(), vec![forced(&group)]), [None, None]);
        assert_eq!(both(QueryStoreScope::Unknown, vec![]), [None, None], "nothing that could belong to another one");
        let refused = Error::new(ErrorCode::PermissionDenied, "refused");
        for reasons in saved_and_live(QueryStoreScope::Unknown, vec![forced(&QueryStoreScope::Unknown)], Some(refused))
        {
            let [plans, whole] = <[_; 2]>::try_from(reasons).unwrap().map(Option::unwrap);
            assert!(plans.contains("VIEW DATABASE STATE"), "{plans}");
            assert_eq!(whole, message!("provider.mssql.tuning.partial").render());
        }
    }
}
