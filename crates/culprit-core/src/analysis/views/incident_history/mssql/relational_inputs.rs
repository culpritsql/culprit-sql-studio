//! The persisted answer keeps native input kind separate from execution or harmful-reuse attribution.

use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_mssql::source_read::relational_input::{
    RelationalInputAnswer, RelationalInputGap, RelationalInputSelection,
};
pub(super) fn append(answer: &RelationalInputAnswer, reasons: &mut Vec<Message>) {
    reasons.push(match &answer.selection {
        RelationalInputSelection::Observed { input_proof, retained_plan_available, .. } => {
            let (tvps, variables) = input_proof
                .as_ref()
                .map(|proof| {
                    use culprit_model::plan::facts::RelationalInputKind;
                    (
                        proof
                            .bindings
                            .iter()
                            .filter(|binding| {
                                binding.input.qualified_kind() == RelationalInputKind::TableValuedParameter
                            })
                            .count(),
                        proof
                            .bindings
                            .iter()
                            .filter(|binding| binding.input.qualified_kind() == RelationalInputKind::LocalTableVariable)
                            .count(),
                    )
                })
                .unwrap_or((0, 0));
            if input_proof.is_some() {
                message!(
                    "view.relational_input_question.inputs",
                    tvps = MessageValue::Count(tvps as f64),
                    variables = MessageValue::Count(variables as f64)
                )
            } else if *retained_plan_available {
                message!("view.relational_input_question.input_unknown")
            } else {
                message!("view.relational_input_question.plan_unavailable")
            }
        }
        RelationalInputSelection::NotObserved => message!("view.relational_input_question.not_observed"),
        RelationalInputSelection::IncarnationChanged => message!("view.relational_input_question.changed"),
    });
    reasons.push(message!(
        "view.relational_input_question.bounds",
        from = MessageValue::Timestamp(answer.cache_observed_from.clone()),
        until = MessageValue::Timestamp(answer.cache_observed_until.clone()),
        result_from = MessageValue::Timestamp(answer.result_context.observed_from.clone()),
        result_until = MessageValue::Timestamp(answer.result_context.observed_until.clone())
    ));
    reasons.push(message!("view.relational_input_question.execution_limit"));
    reasons.extend(answer.unresolved.iter().map(|gap| match gap {
        RelationalInputGap::AffectedExecutionPlan => message!("view.relational_input_question.gap.plan"),
        RelationalInputGap::RuntimeParameterValues => message!("view.relational_input_question.gap.values"),
        RelationalInputGap::RuntimeInputCardinality => message!("view.relational_input_question.gap.rows"),
        RelationalInputGap::ComparableExecutionWork => message!("view.relational_input_question.gap.work"),
        RelationalInputGap::BlockingAndGrantDemand => message!("view.relational_input_question.gap.waits"),
        RelationalInputGap::StatisticsAndForcingContext => message!("view.relational_input_question.gap.statistics"),
    }));
}
