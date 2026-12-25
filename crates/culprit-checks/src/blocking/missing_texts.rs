//! What an incident says about the SQL of a chain that nobody has read. The poll records who waits for whom, and the
//! texts come with a read of their own, so a server that has no room for that one costs only the texts.
use crate::views::incident_history::issue_message;
use culprit_model::{
    i18n::Message,
    message,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    DiagnosticAnalysisStatus,
    activity::{ActivityBlockingFocusResult, RequestCode},
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::participants::{DerivedParticipants, DerivedStatement},
};

/// `None` if every text was asked for. Each one that didn't come then has its own reason.
pub fn about_missing_texts(
    taken: &DerivedParticipants,
    analysis: DiagnosticAnalysisStatus,
    issue: Option<&DiagnosticAnalysisIssue>,
) -> Option<Message> {
    let mut statements = taken.entries.iter().flat_map(|one| &one.statements);
    if !statements.any(|statement| nobody_asked(statement.statement())) {
        return None;
    }
    match issue {
        None | Some(DiagnosticAnalysisIssue::Queued) if analysis.needs_work() => {
            Some(message!("view.blocking.texts.coming"))
        }
        issue => Some(message!("view.blocking.texts.unread", reason = issue_message(issue?))),
    }
}

/// One question has a limit, and an incident says so if it cost something.
pub fn about_left_out<Row>(answers: &ActivityBlockingFocusResult<Row>) -> Option<Message> {
    (answers.left_out > 0).then(|| message!("view.blocking.texts.left_out", count = answers.left_out))
}

/// A request that is known only by its batch has the text there. Its statement never gets one.
fn nobody_asked(statement: &DerivedStatement) -> bool {
    let batch = statement.code.as_ref().and_then(RequestCode::batch);
    let text = batch.unwrap_or(&statement.sql);
    matches!(text, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected })
}

#[cfg(test)]
mod tests;
