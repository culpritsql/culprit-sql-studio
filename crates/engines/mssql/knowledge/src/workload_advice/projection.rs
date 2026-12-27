use super::{
    ForcedPlan, QueryHint, TuningAdvice, TuningRecommendation,
    capture::{TUNING, TuningEvidence, TuningRead, TuningRow, TuningRows},
};
use culprit_model::{
    Coverage, Result, SourceOutcome, SourceState, StateSourceCoverage, coverage::read_outcome, message,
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
        let mut partial = false;
        for (kind, result) in self.parts {
            let result = culprit_protocol::confirm_shutdown(shutdown, result);
            let result = result.map_err(|error| crate::sources::permission_hint(error, || grant_hint));
            match result {
                Ok(None) => coverage
                    .not_applicable(kind.source(), culprit_model::message!("provider.mssql.tuning.not_applicable")),
                Ok(Some(TuningRows { rows, unread_counts })) => {
                    successful += 1;
                    let facts = coverage.read_rows(kind.source(), Ok(rows)).unwrap_or_default();
                    coverage.unread_counts(kind.source(), &unread_counts);
                    partial |= unread_counts.iter().any(|count| count.rows_left_out);
                    if !kind.has_complete_attribution(&advice.plan_scope, &facts)
                        || facts.iter().any(|fact| {
                            matches!(
                                fact,
                                TuningRow::Hint(value) if !value.hint.is_available()
                            )
                        })
                    {
                        coverage.partial(kind.source(), culprit_model::message!("provider.mssql.tuning.partial"));
                        partial = true;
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
            coverage.partial(&TUNING, culprit_model::message!("provider.mssql.tuning.partial"));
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
        let whole = |state: &SourceState| !matches!(state, SourceState::Unavailable | SourceState::Partial);
        let gap = !outcomes.iter().all(|outcome| whole(&outcome.state));
        let mut whole = read_outcome(&StateSourceCoverage::collected(TUNING.name.into(), 0), 0, true)?;
        if gap {
            whole.state = SourceState::Partial;
            whole.reason = Some(message!("provider.mssql.tuning.partial").into());
        }
        outcomes.push(whole);
        Ok((advised, outcomes))
    }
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
    use crate::workload_advice::{QueryStoreScope, capture::TuningSource};
    use culprit_model::{Error, ErrorCode, Result, SourceState};

    fn read(hints: Result<Option<TuningRows>>) -> (Option<SourceState>, bool) {
        let nothing = || Ok(Some(TuningRows { rows: vec![], unread_counts: vec![] }));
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
        let complete = read(Ok(Some(TuningRows { rows: vec![], unread_counts: vec![] })));
        assert_eq!(complete, (Some(SourceState::Collected), true));
        assert_eq!(read(Ok(None)), (Some(SourceState::Collected), true), "a server without hints");
        let refused = Error::new(ErrorCode::PermissionDenied, "refused");
        assert_eq!(read(Err(refused)), (Some(SourceState::Partial), true));
    }
}
