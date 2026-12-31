//! What a later read found can call for one more question, which only its engine asks. The incident says how that question
//! stands until the collector asks it. No poll can say this, because none shows the row that the question starts from.
use super::*;

pub(super) fn qualify(
    input: &DiagnosticInput,
    assignment: &DiagnosticAssignment,
    update: &mut DiagnosticUpdate,
) -> Result<BTreeSet<DiagnosisRefusal>> {
    let Some(recipes) = &assignment.recipes else { return Ok(BTreeSet::new()) };
    let mut is_changed = false;
    for episode in update.checkpoint.episodes.iter_mut().filter(|episode| episode.analysis.needs_work()) {
        let answered = episode.leads_on_from();
        let is_answered = answered.is_some();
        // A later read can see the same incident once more. Its question still starts from what the first one saw.
        let start = answered.or_else(|| episode.signal.seen_by_read().map(|seen| seen.row));
        let Some(row) = input.rows.iter().find(|row| Some(&row.reference) == start) else { continue };
        let Some(selector) = input.source.called_for_by(&row.reference, &row.row.record) else { continue };
        // What the incident said about its first question is over once that one has an answer.
        let issue = match declared_issue(recipe_for(assignment, &selector)) {
            issue if is_answered => Some(issue),
            issue => reason_after_poll(episode, issue),
        };
        if let Some(issue) = issue {
            (episode.analysis, episode.issue) = (DiagnosticAnalysisStatus::Deferred, Some(issue));
            is_changed = true;
        }
    }
    if !is_changed {
        return Ok(BTreeSet::new());
    }
    update.step_id = capture_id(&("diagnostic-further-question-v1", &update.step_id, recipes))?;
    rebuild_revisions(input, update)
}
