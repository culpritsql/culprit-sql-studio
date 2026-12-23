//! The persisted answer keeps native input kind separate from execution or harmful-reuse attribution.

use super::{RelationalInputAnswer, RelationalInputGap, RelationalInputSelection};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
    plan::facts::RelationalInputKind,
};

impl RelationalInputAnswer {
    pub fn incident_history_words(&self) -> Vec<Message> {
        let mut reasons = vec![
            self.selection.description(),
            message!(
                "view.relational_input_question.bounds",
                from = MessageValue::Timestamp(self.cache_observed_from.clone()),
                until = MessageValue::Timestamp(self.cache_observed_until.clone()),
                result_from = MessageValue::Timestamp(self.result_context.observed_from.clone()),
                result_until = MessageValue::Timestamp(self.result_context.observed_until.clone())
            ),
            message!("view.relational_input_question.execution_limit"),
        ];
        reasons.extend(self.unresolved.iter().map(RelationalInputGap::description));
        reasons
    }
}

impl RelationalInputSelection {
    fn description(&self) -> Message {
        match self {
            Self::Observed { input_proof: Some(proof), .. } => {
                let count = |kind| {
                    let matched = proof.bindings.iter().filter(|binding| binding.input.qualified_kind() == kind);
                    MessageValue::Count(matched.count() as f64)
                };
                message!(
                    "view.relational_input_question.inputs",
                    tvps = count(RelationalInputKind::TableValuedParameter),
                    variables = count(RelationalInputKind::LocalTableVariable)
                )
            }
            Self::Observed { retained_plan_available: true, .. } => {
                message!("view.relational_input_question.input_unknown")
            }
            Self::Observed { retained_plan_available: false, .. } => {
                message!("view.relational_input_question.plan_unavailable")
            }
            Self::NotObserved => message!("view.relational_input_question.not_observed"),
            Self::IncarnationChanged => message!("view.relational_input_question.changed"),
        }
    }
}

impl RelationalInputGap {
    fn description(&self) -> Message {
        match self {
            Self::AffectedExecutionPlan => message!("view.relational_input_question.gap.plan"),
            Self::RuntimeParameterValues => message!("view.relational_input_question.gap.values"),
            Self::RuntimeInputCardinality => message!("view.relational_input_question.gap.rows"),
            Self::ComparableExecutionWork => message!("view.relational_input_question.gap.work"),
            Self::BlockingAndGrantDemand => message!("view.relational_input_question.gap.waits"),
            Self::StatisticsAndForcingContext => message!("view.relational_input_question.gap.statistics"),
        }
    }
}

#[cfg(test)]
mod tests;
