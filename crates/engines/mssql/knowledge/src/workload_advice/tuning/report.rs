//! Independent retained tuning facts reference native rows; they do not authorize a workload join or a command.
use std::collections::BTreeSet;

use culprit_model::{
    Error, Result, SourceOutcome, SourceState,
    coverage::consistent_source,
    i18n::{Message, MessageValue},
    locate_error, message,
};
use culprit_protocol::{CollectionBudget, CollectionStop};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::workload_advice::{
    AutomaticTuningOption, QueryStoreScope,
    originals::{NativeForcedPlan, NativeQueryHint, NativeTuningRecommendation},
};

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TuningReport {
    pub sources: Vec<SourceOutcome>,
    pub title: Message,
    pub summary: Message,
    pub limitations: Vec<Message>,
    pub entries: Vec<TuningExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TuningExplanation {
    /// Exact native source and scope-sensitive row key in this capture. Neither is a query-definition reference.
    pub source: String,
    pub observation_key: String,
    /// Plan-reference scope for recommendations/forcing; each hint retains its own scope. None for options.
    pub scope: Option<QueryStoreScope>,
    pub title: Message,
    pub explanation: Message,
    pub investigation: Message,
    pub verify: Message,
}

pub enum TuningDetail<'a> {
    Automatic(&'a AutomaticTuningOption),
    Recommendation(&'a NativeTuningRecommendation),
    Forced(&'a NativeForcedPlan),
    Hint(&'a NativeQueryHint),
}

pub struct TuningRow<'a> {
    pub source: &'a str,
    pub key: String,
    pub attribution_complete: bool,
    pub detail: TuningDetail<'a>,
}

struct ValidatedCase<'a> {
    row: &'a TuningRow<'a>,
    detail: ValidatedDetail<'a>,
}

enum ValidatedDetail<'a> {
    Automatic(&'a AutomaticTuningOption),
    Recommendation(&'a NativeTuningRecommendation),
    Forced { native: &'a NativeForcedPlan, failures: u64 },
    Hint { native: &'a NativeQueryHint, failures: u64 },
}

pub fn explain(rows: &[TuningRow<'_>], sources: &[SourceOutcome]) -> Result<TuningReport> {
    let mut cases = validate(rows, sources)?;
    cases.sort_by(|left, right| (left.row.source, &left.row.key).cmp(&(right.row.source, &right.row.key)));
    let mut limitations = Vec::new();
    if rows.iter().any(|row| !row.attribution_complete) {
        limitations.push(message!("view.tuning.limit.scope"));
    }
    limitations.extend([message!("view.tuning.limit.execution"), message!("view.tuning.limit.management")]);
    if rows.iter().any(|row| match row.detail {
        TuningDetail::Recommendation(value) => !value.script.is_available(),
        TuningDetail::Hint(value) => !value.hint.is_available(),
        TuningDetail::Automatic(_) | TuningDetail::Forced(_) => false,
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
        title: message!("view.tuning.title"),
        summary: if rows.is_empty() {
            message!("view.tuning.summary.empty")
        } else {
            message!("view.tuning.summary.rows", count = MessageValue::Digits(rows.len().to_string()))
        },
        limitations,
        entries: cases.into_iter().map(render).collect(),
    })
}

pub fn check_row_limit(row_count: usize) -> Result<()> {
    if row_count > CollectionBudget::upper_limits().max_snapshot_rows as usize {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

fn validate<'a>(rows: &'a [TuningRow<'a>], sources: &[SourceOutcome]) -> Result<Vec<ValidatedCase<'a>>> {
    check_row_limit(rows.len())?;
    let mut source_names = BTreeSet::new();
    for source in sources {
        if source.source.trim().is_empty()
            || source.source.len() > 512
            || source.source.chars().any(char::is_control)
            || !source_names.insert(&source.source)
            || !consistent_source(
                Some(source),
                rows.iter().filter(|row| *row.source == *source.source).map(|row| row.source),
            )
        {
            return Err(locate_error!(invalid()));
        }
    }
    let mut keys = BTreeSet::new();
    rows.iter()
        .map(|row| {
            if !keys.insert((row.source, row.key.as_str())) {
                return Err(locate_error!(invalid()));
            }
            let detail = match row.detail {
                TuningDetail::Automatic(value) => ValidatedDetail::Automatic(value),
                TuningDetail::Recommendation(value) => ValidatedDetail::Recommendation(value),
                TuningDetail::Forced(native) => ValidatedDetail::Forced {
                    native,
                    failures: native.failures.parse().map_err(|_| locate_error!(invalid()))?,
                },
                TuningDetail::Hint(native) => ValidatedDetail::Hint {
                    native,
                    failures: native.failures.parse().map_err(|_| locate_error!(invalid()))?,
                },
            };
            Ok(ValidatedCase { row, detail })
        })
        .collect()
}

fn render(case: ValidatedCase<'_>) -> TuningExplanation {
    let (scope, title, explanation, investigation) = match case.detail {
        ValidatedDetail::Automatic(value) => (
            None,
            message!("view.tuning.option.title", name = &value.name),
            message!(
                "view.tuning.option.explanation",
                desired = &value.desired,
                actual = &value.actual,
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
        ValidatedDetail::Forced { native, failures } => (
            Some(native.plan_scope.clone()),
            if failures > 0 { message!("view.tuning.forced.failures") } else { message!("view.tuning.forced.title") },
            message!(
                "view.tuning.forced.explanation",
                query = &native.query_id,
                plan = &native.plan_id,
                count = MessageValue::Digits(native.failures.clone()),
                has_reason = MessageValue::keyword(if native.last_failure_reason.is_some() { "yes" } else { "no" }),
                reason = native
                    .last_failure_reason
                    .as_deref()
                    .map(|raw| crate::workload_advice::FailureReason::classify(raw).to_message_value())
                    .unwrap_or_else(|| MessageValue::Text(String::new()))
            ),
            message!("view.tuning.configuration.investigation"),
        ),
        ValidatedDetail::Hint { native, failures } => (
            Some(native.scope.clone()),
            if failures > 0 { message!("view.tuning.hint.failures") } else { message!("view.tuning.hint.title") },
            message!(
                "view.tuning.hint.explanation",
                query = &native.query_id,
                hint = &native.hint_id,
                count = MessageValue::Digits(native.failures.clone()),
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
        source: case.row.source.to_owned(),
        observation_key: case.row.key.clone(),
        scope,
        title,
        explanation,
        investigation,
        verify: message!("view.tuning.verify"),
    }
}

pub fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
