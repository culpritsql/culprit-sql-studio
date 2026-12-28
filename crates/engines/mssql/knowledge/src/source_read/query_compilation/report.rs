//! Presentation uses the persisted answer; it never rebinds a query or infers a failed execution's cause.
use super::{QueryCompilationAnswer, QueryCompilationGap, QueryCompilationSelection};
use crate::query_store::compilation::report::CompilationReport;
use crate::query_store::compilation::view::CompilationCoverage;
use crate::source_read::unknown_role;
use culprit_model::{Result, SourceState, derived_diagnosis::DerivedClaimKind, locate_error};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{CollectionStop, derived_diagnosis::explanation::IncidentExplanation};

impl QueryCompilationAnswer {
    /// Reuse the qualified report for the exact saved incarnation. A missing or
    /// recycled query contributes only the read's independently observed limits.
    pub fn retained_explanation(
        &self,
        report: CompilationReport,
        coverage: SourceState,
    ) -> Result<IncidentExplanation> {
        let QueryCompilationSelection::Observed { counters, .. } = &self.selection else {
            let mut incident = IncidentExplanation::default();
            incident.limitations.extend(CompilationCoverage::source_limitation(Some(coverage)));
            incident.limitations.extend(unknown_role(&self.basis_context, &self.result_context));
            return Ok(incident);
        };
        let entry = report
            .entries
            .iter()
            .find(|entry| entry.observation_key == counters.observation_key)
            .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        let mut incident = IncidentExplanation::words(
            DerivedClaimKind::Observed,
            &entry.explanation,
            &entry.investigation,
            &entry.verify,
        );
        for limitation in report.limitations {
            incident.add_limitation(limitation.into_message());
        }
        incident.limitations.extend(unknown_role(&self.basis_context, &self.result_context));
        Ok(incident)
    }

    pub fn explain_reopened<'a, Row: crate::query_store::compilation::capture::CompilationSample + 'a>(
        &self,
        context: &culprit_protocol::NativeReadContext,
        observations: &[&'a Row],
        outcome: &culprit_model::SourceOutcome,
        selected_present: bool,
        engine: culprit_model::engine_access::EngineAccess,
    ) -> Result<IncidentExplanation> {
        use crate::query_store::compilation::report::evidence::BoundCompilation;
        let report = BoundCompilation::without_definitions(Some(context), observations.iter().copied(), Some(outcome))?
            .qualify(engine)?
            .explain(None)?;
        if matches!(self.selection, QueryCompilationSelection::Observed { .. }) && !selected_present {
            return Ok(IncidentExplanation::default());
        }
        self.retained_explanation(report, outcome.state)
    }

    pub fn incident_history_words(&self) -> Vec<Message> {
        let mut reasons = Vec::new();
        reasons.push(match &self.selection {
            QueryCompilationSelection::Observed { counters, .. } => message!(
                "view.incident_history.compilation.observed",
                count = MessageValue::Digits(counters.compilations.into()),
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
        reasons.extend(CompilationCoverage::source_limitation(Some(self.source_state)));
        reasons.extend(unknown_role(&self.basis_context, &self.result_context));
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
