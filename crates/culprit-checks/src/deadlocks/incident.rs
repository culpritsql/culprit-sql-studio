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

/// How often it happened in the day until then, if this isn't the first time. Two can be chance, so that alone is no finding.
pub fn came_back(times: u32) -> Option<Message> {
    (times > 1).then(|| message!("check.deadlocks.incident.again", count = times))
}

fn advice(graph: &Deadlock, owner: Engine) -> Result<Option<Message>> {
    let mut actions = Vec::new();
    let target = AdvicePresentation::redacted_for(owner);
    for (fix, sql) in graph.present_fixes(target)? {
        let title = fix.messages.title.clone().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let detail = fix.messages.detail.clone().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let action = Message::sequence(vec![title, detail], ": ");
        let entry = match (&fix.sql, sql) {
            (Some(advice), Some(sql)) if !sql.trim().is_empty() => {
                let sql = advice.in_a_sentence(owner.dialect(), owner.grammar())?;
                message!("view.synthesis.action_sql", action = action, sql = sql)
            }
            _ => action,
        };
        if !actions.contains(&entry) {
            actions.push(entry);
        }
    }
    Ok((!actions.is_empty()).then(|| Message::sequence(actions, "\n\n")))
}
