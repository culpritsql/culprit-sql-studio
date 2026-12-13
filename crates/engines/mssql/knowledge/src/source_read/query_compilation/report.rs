//! Presentation uses the persisted answer; it never rebinds a query or infers a failed execution's cause.
use super::{QueryCompilationAnswer, QueryCompilationGap, QueryCompilationSelection};
use culprit_model::coverage::SourceState;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

impl QueryCompilationAnswer {
    pub fn incident_history_words(&self) -> Vec<Message> {
        let mut reasons = Vec::new();
        reasons.push(match &self.selection {
            QueryCompilationSelection::Observed { counters, .. } => message!(
                "view.incident_history.compilation.observed",
                count = MessageValue::Digits(counters.compilations.clone()),
                duration =
                    message!("common.duration.us", n = MessageValue::Digits(counters.average_duration_us.to_string())),
                last = MessageValue::Timestamp(counters.last_compile_at.clone()),
            ),
            QueryCompilationSelection::NotObserved => message!("view.incident_history.compilation.not_observed"),
            QueryCompilationSelection::IncarnationChanged => message!("view.incident_history.compilation.changed"),
        });
        reasons.push(message!("view.incident_history.compilation.independent"));
        reasons.push(message!(
            "view.incident_history.compilation.read_bounds",
            from = MessageValue::Timestamp(self.result_context.observed_from.clone()),
            until = MessageValue::Timestamp(self.result_context.observed_until.clone()),
            original_from = MessageValue::Timestamp(self.original_interval.from.clone()),
            original_until = MessageValue::Timestamp(self.original_interval.until.clone())
        ));
        match self.source_state {
            SourceState::Partial => reasons.push(message!("view.compilation.limit.source_partial")),
            SourceState::Unavailable | SourceState::NotApplicable => {
                reasons.push(message!("view.compilation.limit.source_unavailable"))
            }
            SourceState::Collected | SourceState::Empty => (),
        }
        reasons.extend(self.unresolved.iter().map(|gap| match gap {
            QueryCompilationGap::ActualExecutionPlan => message!("view.incident_history.compilation.gap.actual_plan"),
            QueryCompilationGap::RuntimeInputs => message!("view.incident_history.compilation.gap.inputs"),
            QueryCompilationGap::ComparableExecutionWork => message!("view.incident_history.compilation.gap.work"),
            QueryCompilationGap::BlockingAndGrantDemand => message!("view.incident_history.compilation.gap.waits"),
            QueryCompilationGap::StatisticsAndForcingContext => {
                message!("view.incident_history.compilation.gap.context")
            }
        }));
        reasons
    }
}
