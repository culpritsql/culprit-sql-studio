//! A classified graph identifies the waiting victim and possible peers, never an exclusive culprit.
use culprit_model::{
    AdvicePresentation, Engine, Result, derived_diagnosis::DerivedClaimKind, error_detail::DeliveryProblem,
    i18n::Message, locate_error, message, plan::deadlock::Deadlock,
};
use culprit_protocol::{DiagnosticEvidenceRef, derived_diagnosis::explanation::IncidentExplanation};

pub fn retained(graph: Deadlock, owner: Engine, receipt: &DiagnosticEvidenceRef) -> Result<IncidentExplanation> {
    let action = advice(&graph, owner)?;
    let participants = super::taking_part(&graph, owner, receipt)?;
    Ok(IncidentExplanation {
        victim_summary: graph.messages.headline,
        claims: graph.messages.explanation.map(|said| (DerivedClaimKind::Observed, said)).into_iter().collect(),
        action,
        verify: Some(message!("check.deadlocks.verify.graph")),
        participants,
        ..Default::default()
    })
}

fn advice(graph: &Deadlock, owner: Engine) -> Result<Option<Message>> {
    let mut actions = Vec::new();
    let target = AdvicePresentation::redacted_for(owner);
    for (fix, sql) in graph.present_fixes(target)? {
        let title = fix.messages.title.clone().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let detail = fix.messages.detail.clone().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let action = Message::sequence(vec![title, detail], ": ");
        let entry = match sql {
            Some(sql) if !sql.trim().is_empty() => message!("view.synthesis.action_sql", action = action, sql = sql),
            _ => action,
        };
        if !actions.contains(&entry) {
            actions.push(entry);
        }
    }
    Ok((!actions.is_empty()).then(|| Message::sequence(actions, "\n\n")))
}
