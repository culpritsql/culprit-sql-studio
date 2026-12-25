//! Coverage and reporting shared by retained native log families.
use culprit_check_kit::sections::{SectionTitle, failures::NativeFailureBuffer};
use culprit_model::{
    Engine, Error, Result, SourceOutcome, format, locate_error, message,
    plan::{ActivityClient, DefinitionPayload, deadlock::Deadlock},
    t,
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::{DerivedIncidentQuery, explanation::IncidentExplanation},
};
use culprit_protocol::{DiagnosticInputQualification, reports::retained_failure_report::RetainedFailureReport};

pub const REPORT_TITLE: SectionTitle = SectionTitle::new(culprit_model::catalog_key!("view.native_failures.title"));

pub fn explain<Source>(
    evidence: &dyn NativeFailureBuffer<'_>,
    source: Option<&SourceOutcome>,
    input: DiagnosticInputQualification<Source>,
) -> Result<RetainedFailureReport<Source>> {
    let buffer = evidence.source();
    if !evidence.is_valid() || !buffer.accepts(source) {
        return Err(locate_error!(Error::invalid(t!("view.native_failures.invalid_capture"))));
    }
    let limitations = buffer.limitations(
        vec![
            message!("view.native_failures.limit.coverage").into(),
            message!("view.native_failures.limit.attribution").into(),
            message!("view.native_failures.limit.messages").into(),
        ],
        evidence.limitations(),
        source,
    );
    let summary = if buffer.count == 0 {
        t!("view.native_failures.summary.empty")
    } else {
        t!("view.native_failures.summary.retained", n = buffer.count, count = format::count(buffer.count as f64))
    };
    Ok(RetainedFailureReport::new(input, source, REPORT_TITLE.display(), summary, limitations, evidence.entries()))
}

/// Native position selects the explanation even when delivery reordered the rows.
/// Only actions on that exact event can supply context, never a causal identity.
pub struct FailurePoint<'a> {
    position: u32,
    action: Option<FailureAction<'a>>,
    deadlock: Option<Deadlock>,
}

struct FailureAction<'a> {
    statement: &'a DefinitionPayload,
    client: Option<&'a ActivityClient>,
}

impl<'a> FailurePoint<'a> {
    pub fn without_context(position: u32) -> Self {
        Self { position, action: None, deadlock: None }
    }

    pub fn observed(position: u32, statement: &'a DefinitionPayload, client: Option<&'a ActivityClient>) -> Self {
        Self { position, action: Some(FailureAction { statement, client }), deadlock: None }
    }

    /// The failure ended a deadlock, and the server reported who took part in it.
    pub fn in_deadlock(self, deadlock: Option<Deadlock>) -> Self {
        Self { deadlock, ..self }
    }

    pub fn incident<Source, Session, Cached>(
        self,
        report: RetainedFailureReport<Source>,
        owner: Engine,
        receipt: DiagnosticEvidenceRef,
    ) -> Result<IncidentExplanation<DerivedIncidentQuery<Session, Cached>>> {
        let Some(entry) = report.entries.iter().find(|entry| entry.position == self.position) else {
            return Ok(IncidentExplanation::default());
        };
        let mut explanation =
            IncidentExplanation::with_victim(&entry.title, &entry.explanation, &entry.investigation, &entry.verify);
        explanation.add_limits(report.limitations);
        if let Some(graph) = &self.deadlock {
            explanation.participants = crate::deadlocks::taking_part(graph, owner, &receipt)?;
        }
        if let Some(action) = self.action.and_then(FailureAction::candidate) {
            explanation.candidates.push(DerivedIncidentQuery::from_event(
                action.statement.clone(),
                action.client.cloned(),
                receipt,
            ));
        }
        Ok(explanation)
    }
}

impl FailureAction<'_> {
    fn candidate(mut self) -> Option<Self> {
        self.client = self.client.filter(|client| {
            [&client.application, &client.user, &client.host]
                .into_iter()
                .flatten()
                .any(|value| !value.trim().is_empty())
        });
        let has_sql = matches!(self.statement, DefinitionPayload::Available { text, .. } if !text.trim().is_empty());
        (has_sql || self.client.is_some()).then_some(self)
    }
}

#[cfg(test)]
mod tests;
