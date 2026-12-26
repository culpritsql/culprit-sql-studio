//! Independent retained tuning facts reference native rows; they do not authorize a workload join or a command.
use std::{cmp::Reverse, collections::BTreeSet};

use culprit_check_kit::sections::SectionTitle;
use culprit_model::{
    Error, Result, SourceOutcome, SourceState, catalog_key,
    coverage::consistent_source,
    i18n::{Message, MessageValue},
    locate_error, message,
};
use culprit_protocol::{CollectionBudget, CollectionStop};

use crate::workload_advice::{
    AutomaticTuningOption,
    capture::TuningEvidence,
    originals::{NativeForcedPlan, NativeQueryHint, NativeTuningRecommendation},
};

pub use culprit_mssql_portable::reports::tuning::{TuningExplanation, TuningReport};

pub const REPORT_TITLE: SectionTitle = SectionTitle::new(catalog_key!("view.tuning.title"));

struct ValidatedCase<'a> {
    source: &'a str,
    key: String,
    attribution_complete: bool,
    detail: ValidatedDetail<'a>,
}

enum ValidatedDetail<'a> {
    Automatic(&'a AutomaticTuningOption),
    Recommendation(&'a NativeTuningRecommendation),
    Forced(&'a NativeForcedPlan),
    Hint(&'a NativeQueryHint),
}

pub fn explain<'a>(
    observations: impl ExactSizeIterator<Item = Option<(&'a str, TuningEvidence<'a>)>>,
    sources: &[SourceOutcome],
) -> Result<TuningReport> {
    if observations.len() > CollectionBudget::upper_limits().max_snapshot_rows as usize {
        return Err(locate_error!(invalid()));
    }
    let mut rows = observations
        .map(|point| {
            let (source, evidence) = point.ok_or_else(|| locate_error!(invalid()))?;
            ValidatedCase::new(source, evidence)
        })
        .collect::<Result<Vec<_>>>()?;
    validate_sources(&rows, sources)?;
    rows.sort_unstable_by(|left, right| (left.source, &left.key).cmp(&(right.source, &right.key)));
    if rows.windows(2).any(|pair| pair[0].source == pair[1].source && pair[0].key == pair[1].key) {
        return Err(locate_error!(invalid()));
    }
    rows.sort_by_key(ValidatedCase::urgency);
    let mut limitations = Vec::new();
    if rows.iter().any(|row| !row.attribution_complete) {
        limitations.push(message!("view.tuning.limit.scope"));
    }
    limitations.extend([message!("view.tuning.limit.execution"), message!("view.tuning.limit.management")]);
    if rows.iter().any(|row| match row.detail {
        ValidatedDetail::Recommendation(value) => !value.script.is_available(),
        ValidatedDetail::Hint(native) => !native.hint.is_available(),
        ValidatedDetail::Automatic(_) | ValidatedDetail::Forced(_) => false,
    }) {
        limitations.push(message!("view.tuning.limit.definition"));
    }
    if sources.is_empty() || rows.iter().any(|row| !sources.iter().any(|source| *source.source == *row.source)) {
        limitations.push(message!("view.tuning.limit.source_unknown"));
    }
    if sources.iter().any(|source| source.state == SourceState::Partial) {
        limitations.push(message!("view.tuning.limit.source_partial"));
    }
    if sources.iter().any(|source| source.state == SourceState::Unavailable) {
        limitations.push(message!("view.tuning.limit.source_unavailable"));
    }
    if sources.iter().any(|source| source.state == SourceState::NotApplicable) {
        limitations.push(message!("view.tuning.limit.source_not_applicable"));
    }
    Ok(TuningReport {
        sources: sources.to_vec(),
        title: REPORT_TITLE.display(),
        summary: if rows.is_empty() {
            message!("view.tuning.summary.empty").into()
        } else {
            message!("view.tuning.summary.rows", count = MessageValue::Digits(rows.len().to_string())).into()
        },
        limitations: limitations.into_iter().map(Into::into).collect(),
        entries: rows.into_iter().map(render).collect(),
    })
}

fn validate_sources(rows: &[ValidatedCase<'_>], sources: &[SourceOutcome]) -> Result<()> {
    let mut source_names = BTreeSet::new();
    for source in sources {
        if source.source.trim().is_empty()
            || !culprit_model::ids::valid_evidence_key(&source.source)
            || !source_names.insert(&source.source)
            || !consistent_source(
                Some(source),
                rows.iter().filter(|row| *row.source == *source.source).map(|row| row.source),
            )
        {
            return Err(locate_error!(invalid()));
        }
    }
    Ok(())
}

impl<'a> ValidatedCase<'a> {
    fn new(source: &'a str, evidence: TuningEvidence<'a>) -> Result<Self> {
        if !evidence.is_valid_for(source) {
            return Err(locate_error!(invalid()));
        }
        let detail = match evidence {
            TuningEvidence::Option(value) => ValidatedDetail::Automatic(value),
            TuningEvidence::Recommendation(value) => ValidatedDetail::Recommendation(value),
            TuningEvidence::ForcedPlan(native) => ValidatedDetail::Forced(native),
            TuningEvidence::Hint(native) => ValidatedDetail::Hint(native),
        };
        Ok(Self { source, key: evidence.key(), attribution_complete: evidence.attribution_is_complete(), detail })
    }

    /// First the advice that nobody has followed yet, the best by the server's own score at the top. Then the forced plans
    /// and hints that the server couldn't apply, then all the others.
    fn urgency(&self) -> (u8, Reverse<Option<u64>>) {
        let failed = |failures: culprit_model::Counter| match failures.get() {
            0 => (2, None),
            count => (1, Some(count)),
        };
        let (place, worth) = match self.detail {
            ValidatedDetail::Recommendation(advice) if super::is_waiting(advice.state.as_deref()) => {
                (0, advice.score.map(u64::from))
            }
            ValidatedDetail::Forced(plan) => failed(plan.failures),
            ValidatedDetail::Hint(hint) => failed(hint.failures),
            ValidatedDetail::Recommendation(_) | ValidatedDetail::Automatic(_) => (2, None),
        };
        (place, Reverse(worth))
    }
}

fn render(case: ValidatedCase<'_>) -> TuningExplanation {
    let (scope, title, explanation, investigation) = match case.detail {
        ValidatedDetail::Automatic(value) => (
            None,
            message!("view.tuning.option.title", name = &value.name),
            message!(
                "view.tuning.option.explanation",
                desired = MessageValue::state_word(&value.desired),
                actual = MessageValue::state_word(&value.actual),
                has_reason = MessageValue::keyword(if value.reason.is_some() { "yes" } else { "no" }),
                reason = value
                    .reason
                    .as_deref()
                    .map(|raw| crate::workload_advice::AutomaticTuningReason::classify(raw).to_message_value())
                    .unwrap_or_else(|| MessageValue::Text(String::new()))
            ),
            message!("view.tuning.option.investigation"),
        ),
        ValidatedDetail::Recommendation(value) => {
            let mut explanation = vec![message!(
                "view.tuning.recommendation.explanation",
                kind = &value.kind,
                has_state = MessageValue::keyword(if value.state.is_some() { "yes" } else { "no" }),
                state = value.state.as_deref().unwrap_or_default()
            )];
            if let Some(reduction) = value.estimated_cpu_reduction().filter(|value| *value > 0.0) {
                explanation.push(message!("view.tuning.recommendation.cpu", gain = MessageValue::Percent(reduction)));
            }
            if value.regressed_has_more_aborted_executions() {
                explanation.push(message!("view.tuning.recommendation.aborted"));
            }
            (
                Some(value.plan_scope.clone()),
                message!("view.tuning.recommendation.title", name = &value.name),
                Message::sequence(explanation, " "),
                message!("view.tuning.recommendation.investigation"),
            )
        }
        ValidatedDetail::Forced(native) => (
            Some(native.plan_scope.clone()),
            if native.failures.get() > 0 {
                message!("view.tuning.forced.failures")
            } else {
                message!("view.tuning.forced.title")
            },
            message!(
                "view.tuning.forced.explanation",
                query = &native.query_id,
                plan = &native.plan_id,
                count = MessageValue::Digits(native.failures.into()),
                has_reason = MessageValue::keyword(if native.last_failure_reason.is_some() { "yes" } else { "no" }),
                reason = native
                    .last_failure_reason
                    .as_deref()
                    .map(|raw| crate::workload_advice::FailureReason::classify(raw).to_message_value())
                    .unwrap_or_else(|| MessageValue::Text(String::new()))
            ),
            message!("view.tuning.configuration.investigation"),
        ),
        ValidatedDetail::Hint(native) => (
            Some(native.scope.clone()),
            if native.failures.get() > 0 {
                message!("view.tuning.hint.failures")
            } else {
                message!("view.tuning.hint.title")
            },
            message!(
                "view.tuning.hint.explanation",
                query = &native.query_id,
                hint = MessageValue::Digits(native.hint_id.clone()),
                count = MessageValue::Digits(native.failures.into()),
                has_reason = MessageValue::keyword(if native.last_failure_reason.is_some() { "yes" } else { "no" }),
                reason = native
                    .last_failure_reason
                    .as_deref()
                    .map(|raw| crate::workload_advice::FailureReason::classify(raw).to_message_value())
                    .unwrap_or_else(|| MessageValue::Text(String::new()))
            ),
            message!("view.tuning.configuration.investigation"),
        ),
    };
    TuningExplanation {
        source: case.source.to_owned(),
        observation_key: case.key,
        scope,
        title: title.into(),
        explanation: explanation.into(),
        investigation: investigation.into(),
        verify: message!("view.tuning.verify").into(),
    }
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
