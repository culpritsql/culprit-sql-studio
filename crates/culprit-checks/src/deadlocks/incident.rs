//! A classified graph identifies the waiting victim and possible peers, never an exclusive culprit.
use culprit_model::{
    AdvicePresentation, Engine, Result,
    error_detail::DeliveryProblem,
    i18n::Message,
    locate_error, message,
    plan::{DefinitionPayload, deadlock::Deadlock},
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::{DerivedIncidentQuery, explanation::IncidentExplanation},
    synthesis_output_budget::incident_queries::deduplicate,
};

pub fn retained<Session: serde::Serialize, Cached: serde::Serialize>(
    graph: Deadlock,
    owner: Engine,
    receipt: DiagnosticEvidenceRef,
) -> Result<IncidentExplanation<DerivedIncidentQuery<Session, Cached>>> {
    let action = advice(&graph, owner)?;
    let participants = super::taking_part(&graph, owner, &receipt)?;
    let mut incident = IncidentExplanation {
        victim_summary: graph.messages.headline,
        mechanism: graph.messages.explanation,
        action,
        verify: Some(message!("check.deadlocks.verify.graph")),
        participants,
        ..Default::default()
    };
    for process in &graph.processes {
        let Some(statement) = process.statement.as_deref().filter(|sql| !sql.trim().is_empty()) else {
            continue;
        };
        let sql = DefinitionPayload::sql_with_grammar(statement, owner.grammar());
        let query = DerivedIncidentQuery::from_event(sql, None, receipt.clone());
        if process.victim {
            incident.affected.push(query);
        } else {
            incident.candidates.push(query);
        }
    }
    deduplicate(&mut incident.affected)?;
    deduplicate(&mut incident.candidates)?;
    Ok(incident)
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
