//! Recipe declarations explain withheld native questions; they never open a source or grant admission.

use super::*;
use crate::collector::outbox::DiagnosticInputRow;
use culprit_collector_host::fleet::refusals::may_ask_again;
use culprit_core::telemetry::{EngineSignal, MssqlDiagnosticSignal};
use culprit_model::locate_error;
use culprit_model::{ActivityKey, error_detail::CollectionStop, plan::digest};
use culprit_protocol::RecipePurpose;
use culprit_protocol::{
    ActivityCondition, CollectionBudget, CollectionSubject, DiagnosticAnalysisStatus, NativeRecordIdentity,
    collector_fleet::DiagnosticAnalysisIssue,
};
use std::collections::{BTreeMap, BTreeSet};
pub(super) mod source_read;
pub(crate) use source_read::continuation_due;

/// Whether a reason stays when a poll sees the same incident again, until somebody plans the question anew. The others
/// end by themselves, because the question's next turn may find what this one lacked.
pub(crate) fn outlasts_polls(issue: &DiagnosticAnalysisIssue) -> bool {
    use DiagnosticAnalysisIssue as Issue;
    match issue {
        Issue::CostUnqualified
        | Issue::PolicyChanged
        | Issue::MissingNativeIdentity { .. }
        | Issue::NativeContextGone
        | Issue::OnlyStatements
        | Issue::SourceChanged
        | Issue::Unsupported
        | Issue::EvidenceUnavailable => true,
        Issue::Refused { .. } | Issue::SourceUnavailable { .. } => may_ask_again(issue),
        Issue::Queued
        | Issue::NoGapBetweenPolls
        | Issue::NotPlanned { .. }
        | Issue::BudgetExhausted
        | Issue::Interrupted
        | Issue::Capacity => false,
    }
}

/// Catalog and subject order have no policy meaning. Keep every descriptor field in its replay fingerprint.
pub(super) fn canonical_catalog(mut recipes: Vec<RecipeDescriptor>) -> Result<Vec<RecipeDescriptor>> {
    recipes.sort_by(|left, right| left.id.cmp(&right.id));
    for recipe in &mut recipes {
        let mut subjects = std::mem::take(&mut recipe.subjects)
            .into_iter()
            .map(|subject| {
                let key =
                    serde_json::to_vec(&subject).map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
                Ok((key, subject))
            })
            .collect::<Result<Vec<_>>>()?;
        subjects.sort_by(|left, right| left.0.cmp(&right.0));
        recipe.subjects = subjects.into_iter().map(|(_, subject)| subject).collect();
    }
    Ok(recipes)
}

pub(super) fn qualify_questions(
    input: &DiagnosticInput,
    assignment: Option<&DiagnosticAssignment>,
    update: &mut DiagnosticUpdate,
) -> Result<BTreeSet<DiagnosisRefusal>> {
    let Some(assignment) = assignment else {
        return Ok(BTreeSet::new());
    };
    if diagnostic_original_source_kind(&input.source).is_some() {
        if let Some(recipes) = &assignment.recipes {
            for episode in &mut update.checkpoint.episodes {
                if episode.first.capture_ref() != input.parent || episode.analysis != DiagnosticAnalysisStatus::Pending
                {
                    continue;
                }
                if let Some(selector) = episode.signal.recorded_execution_selector()
                    && culprit_core::telemetry::RecordedExecutionFocus::selector_for_scope(&episode.scope).as_ref()
                        == Some(&selector)
                    && let Some(recipe) = recipes.iter().find(|recipe| {
                        recipe.purpose == RecipePurpose::Investigation
                            && recipe.selector == selector
                            && recipe.subjects.iter().any(|value| value.accepts(&assignment.subject))
                    })
                {
                    episode.analysis = DiagnosticAnalysisStatus::Deferred;
                    episode.issue = Some(declared_issue(Some(recipe)));
                }
            }
        }
        return source_read::qualify(input, assignment, update);
    }
    if let Some(route) = input.source.retained_diagnostic_route()
        && let Some(result) = super::pages::qualify(route, input, assignment, update)
    {
        return result;
    }
    if input.source.observation.current_request_work_result().is_some() {
        return source_read::qualify(input, assignment, update);
    }
    let Some(recipes) = &assignment.recipes else {
        return if input.source.observation.activity().is_some() {
            source_read::qualify(input, assignment, update)
        } else {
            Ok(BTreeSet::new())
        };
    };
    if !matches!(input.source.observation, SourceObservation::Activity { header: None, scope: None, .. }) {
        return Ok(BTreeSet::new());
    }
    let mut rows = BTreeMap::new();
    for row in &input.rows {
        let TelemetryRecord::Activity(original) = &row.row.record else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };
        if rows.insert(&original.key, row).is_some() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
    }
    let mut refused = BTreeSet::new();
    for episode in &mut update.checkpoint.episodes {
        match general_question(input, assignment, recipes, &rows, episode) {
            Ok(Some((analysis, issue))) => (episode.analysis, episode.issue) = (analysis, Some(issue)),
            Ok(None) => (),
            Err(error) => _ = refused.insert(leave_unplanned(episode, &error)),
        }
    }
    update.step_id = digest(
        &serde_json::to_vec(&("diagnostic-recipe-policy-v1", &update.step_id, recipes, assignment.crowded))
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
    );
    refused.extend(source_read::qualify(input, assignment, update)?);
    Ok(refused)
}

/// Where the general question of an incident stands. None if this sample doesn't change that.
fn general_question(
    input: &DiagnosticInput,
    assignment: &DiagnosticAssignment,
    recipes: &[RecipeDescriptor],
    rows: &BTreeMap<&ActivityKey, &DiagnosticInputRow>,
    episode: &DiagnosticEpisode,
) -> Result<Option<(DiagnosticAnalysisStatus, DiagnosticAnalysisIssue)>> {
    if !matches!(
        episode.signal,
        DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageWait { .. }))
            | DiagnosticSignal::LockWait { .. }
            | DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::RequestMemory { .. }))
            | DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { .. }))
            | DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. }
    ) || !episode.analysis.needs_work()
        || episode.latest.capture_ref() != input.parent
    {
        return Ok(None);
    }
    // The case of a chain can be carried on by another request than the one that opened it.
    let NativeRecordIdentity::Activity(key) = &episode.latest.native_key else {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    };
    let row = rows.get(key).ok_or_else(|| {
        locate_error!(CollectionStop::InvalidPage.error(), "diagnostic.planning.incident_row_present")
    })?;
    if row.reference != episode.latest {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let TelemetryRecord::Activity(original) = &row.row.record else {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    };
    // The state of the incident follows its general question. A question that an engine asks before it has its own
    // result, and leaves this one as it is.
    Ok(match episode.plan_focus(&input.source, original, &row.reference)? {
        DiagnosticFocusPlan::NotRequired => None,
        DiagnosticFocusPlan::Unavailable(issue) => Some((DiagnosticAnalysisStatus::Unresolved, issue)),
        DiagnosticFocusPlan::Ready(focus) => {
            // The poll that sees a wait first can't tell yet. Its follow-up may start right behind it.
            let waited = episode.first.capture_ref() != input.parent;
            let issue = match qualification_issue(recipes, &assignment.subject, &focus) {
                DiagnosticAnalysisIssue::Queued if assignment.crowded && waited => {
                    DiagnosticAnalysisIssue::NoGapBetweenPolls
                }
                // A reason that outlasts polls stays until somebody plans the question anew.
                DiagnosticAnalysisIssue::Queued => episode
                    .issue
                    .clone()
                    .filter(|known| episode.analysis == DiagnosticAnalysisStatus::Deferred && outlasts_polls(known))
                    .unwrap_or(DiagnosticAnalysisIssue::Queued),
                issue => issue,
            };
            Some((DiagnosticAnalysisStatus::Deferred, issue))
        }
    })
}

/// The incident goes on without the step that failed. Its history says why, and the next poll plans the step anew.
fn leave_unplanned(episode: &mut DiagnosticEpisode, error: &Error) -> DiagnosisRefusal {
    let rule = rule_of(error);
    // A read that has begun still brings its result.
    if episode.analysis.needs_work() && episode.analysis != DiagnosticAnalysisStatus::Collecting {
        episode.analysis = DiagnosticAnalysisStatus::Deferred;
        episode.issue = Some(DiagnosticAnalysisIssue::NotPlanned { rule: rule.clone() });
    }
    DiagnosisRefusal::Incident { incident: episode.id.clone(), rule }
}

pub(super) fn qualification_issue(
    recipes: &[RecipeDescriptor],
    subject: &CollectionSubject,
    focus: &DiagnosticFocus,
) -> DiagnosticAnalysisIssue {
    let request = CollectionRequest {
        subject: subject.clone(),
        selection: match focus.activity_selection() {
            Some(selection) => selection,
            None => return DiagnosticAnalysisIssue::Unsupported,
        },
        budget: CollectionBudget::default(),
    };
    let recipe =
        recipes.iter().find(|recipe| recipe.purpose == RecipePurpose::Investigation && recipe.accepts(&request));
    declared_issue(recipe)
}

pub(super) fn declared_issue(recipe: Option<&RecipeDescriptor>) -> DiagnosticAnalysisIssue {
    match recipe.map(|recipe| &recipe.admission) {
        Some(RecipeAdmission::Unqualified) => DiagnosticAnalysisIssue::CostUnqualified,
        // A source-issued receipt still needs independent artifact authentication and the selected authority.
        Some(RecipeAdmission::Measured(_) | RecipeAdmission::BuiltinSafety(_)) => DiagnosticAnalysisIssue::Queued,
        None => DiagnosticAnalysisIssue::Unsupported,
    }
}

/// Records what was planned in the history of each incident. If one can't take it, that incident stays as the sample
/// shows it, and the others go on.
pub(super) fn rebuild_revisions(
    input: &DiagnosticInput,
    update: &mut DiagnosticUpdate,
) -> Result<BTreeSet<DiagnosisRefusal>> {
    let mut refused = BTreeSet::new();
    let mut revisions = std::mem::take(&mut update.revisions)
        .into_iter()
        .map(|revision| (revision.episode.id.clone(), revision))
        .collect::<BTreeMap<_, _>>();
    for episode in &mut update.checkpoint.episodes {
        // Recipe decisions retain the observer's original prerequisites, including paired activity.
        let observed = revisions.remove(&episode.id);
        let originals = observed.iter().flat_map(|revision| &revision.inputs).collect::<Vec<_>>();
        let previous = input.previous_episode(&episode.id);
        let revise = |episode: &DiagnosticEpisode| {
            DiagnosticRevision::with_inputs(previous, episode.clone(), update.analyzed_at.as_str(), &originals)
        };
        let revised = match revise(episode) {
            Ok(revised) => revised,
            Err(error) => {
                let Some(seen) = observed.as_ref().map(|revision| &revision.episode).or(previous) else {
                    return Err(error);
                };
                *episode = seen.clone();
                refused.insert(leave_unplanned(episode, &error));
                revise(episode)?
            }
        };
        if let Some(revision) = revised {
            *episode = revision.episode.clone();
            revisions.insert(episode.id.clone(), revision);
        }
    }
    update.checkpoint.episodes.retain(DiagnosticEpisode::retained_in_checkpoint);
    // Revisions for terminal episodes already omitted by the observer remain in this immutable history.
    update.revisions = revisions.into_values().collect();
    if !update.checkpoint.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(refused)
}

/// Local classification gets one planning pass before completed observation points leave working state.
/// Owed/admitted source-read stages remain retained; every terminal original stays in immutable revisions.
pub(super) fn settle_original_observations(
    input: &DiagnosticInput,
    update: &mut DiagnosticUpdate,
) -> Result<BTreeSet<DiagnosisRefusal>> {
    let mut refused = BTreeSet::new();
    if diagnostic_original_source_kind(&input.source).is_none() {
        return Ok(refused);
    }
    for episode in &mut update.checkpoint.episodes {
        match episode.finish_original_observation_planning() {
            Ok(settled) => *episode = settled,
            Err(error) => _ = refused.insert(leave_unplanned(episode, &error)),
        }
    }
    refused.extend(rebuild_revisions(input, update)?);
    Ok(refused)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_fixtures::current_execution_profile::{ExecutionProfileCase, current_execution_profile_fixture};

    #[test]
    fn only_an_incident_that_waits_for_a_step_says_that_it_is_missing() {
        use DiagnosticAnalysisStatus as Status;
        let fixture = current_execution_profile_fixture(ExecutionProfileCase::Observed);
        let error = locate_error!(CollectionStop::InvalidPage.error(), "fixture.rule");
        let rule = Some("fixture.rule".to_owned());
        let after = |analysis: Status| {
            let mut episode = fixture.episode.clone();
            (episode.analysis, episode.issue) = (analysis, None);
            let refusal = leave_unplanned(&mut episode, &error);
            let expected = DiagnosisRefusal::Incident { incident: fixture.episode.id.clone(), rule: rule.clone() };
            assert_eq!(refusal, expected);
            (episode.analysis, episode.issue.clone())
        };
        for waits in [Status::Pending, Status::Deferred, Status::Partial] {
            let issue = DiagnosticAnalysisIssue::NotPlanned { rule: rule.clone() };
            assert_eq!(after(waits), (Status::Deferred, Some(issue)), "{waits:?}");
        }
        // A read that has begun still brings its result, and the others need no next step.
        for unchanged in [Status::Collecting, Status::Analyzed, Status::Recorded, Status::Unresolved] {
            assert_eq!(after(unchanged), (unchanged, None), "{unchanged:?}");
        }
    }
}
