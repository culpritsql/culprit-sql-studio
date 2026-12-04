//! Recipe declarations explain withheld native questions; they never open a source or grant admission.
use super::*;
use culprit_model::locate_error;
use std::collections::BTreeMap;
pub(super) mod source_read;
pub(crate) use source_read::continuation_due;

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
) -> Result<()> {
    let Some(assignment) = assignment else {
        return Ok(());
    };
    if diagnostic_original_source_kind(&input.source).is_some() {
        if let Some(recipes) = &assignment.recipes {
            for episode in &mut update.checkpoint.episodes {
                if episode.first.capture_ref() != input.parent || episode.analysis != DiagnosticAnalysisStatus::Pending
                {
                    continue;
                }
                if let Some(selector) = episode.signal.recorded_execution_selector()
                    && episode.scope.recorded_execution_selector().as_ref() == Some(&selector)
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
    use culprit_core::facts::EngineFact;
    if let SourceObservation::Snapshot { header: None, scope: Some(scope), .. } = &input.source.observation {
        let native = match scope {
            EngineFact::Mssql(fact) => super::mssql::qualify(fact, input, assignment, update),
            EngineFact::Postgres(fact) => super::postgres::qualify(fact, input, assignment, update),
            EngineFact::Mysql(fact) => super::mysql::qualify(fact, input, assignment, update),
            EngineFact::Yugabyte(fact) => super::yugabyte::qualify(fact, input, assignment, update),
            EngineFact::Sqlite(fact) => super::sqlite::qualify(fact, input, assignment, update),
            EngineFact::Clickhouse(fact) => super::clickhouse::qualify(fact, input, assignment, update),
        };
        if let Some(result) = native {
            return result;
        }
    }
    if input.source.observation.current_request_work_result().is_some() {
        return source_read::qualify(input, assignment, update);
    }
    let Some(recipes) = &assignment.recipes else {
        return if input.source.observation.activity().is_some() {
            source_read::qualify(input, assignment, update)
        } else {
            Ok(())
        };
    };
    if !matches!(input.source.observation, SourceObservation::Activity { header: None, scope: None, .. }) {
        return Ok(());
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
    for episode in &mut update.checkpoint.episodes {
        if !matches!(
            episode.signal,
            DiagnosticSignal::PageWait { .. }
                | DiagnosticSignal::LockWait { .. }
                | DiagnosticSignal::RequestMemory { .. }
                | DiagnosticSignal::CompilationAdmission { .. }
                | DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. }
        ) || !episode.analysis.needs_work()
            || episode.latest.capture_ref() != input.parent
        {
            continue;
        }
        let population =
            matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
                && long_running_question(recipes, &assignment.subject)
                    .is_some_and(|selector| selector.requires_original_population());
        if population && episode.first.capture_ref() != input.parent {
            // This input can update symptom/lifecycle facts. It cannot replace the first frame's question or
            // erase its pending authority because a later point has different token visibility.
            if let Some(original) = input
                .checkpoint
                .iter()
                .flat_map(|checkpoint| &checkpoint.episodes)
                .find(|original| original.id == episode.id && original.first == episode.first)
            {
                episode.analysis = original.analysis;
                episode.issue = original.issue.clone();
            }
            continue;
        }
        let key = episode.signal.activity_key().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        let row = rows.get(key).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        if row.reference != episode.latest {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let TelemetryRecord::Activity(original) = &row.row.record else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };
        let plan = if population {
            episode.plan_page_wait_tasks_focus(&input.activity_frame()?)?
        } else {
            episode.plan_focus(&input.source, original, &row.reference)?
        };
        let issue = match plan {
            DiagnosticFocusPlan::NotRequired => continue,
            DiagnosticFocusPlan::Unavailable(issue) => {
                episode.analysis = DiagnosticAnalysisStatus::Unresolved;
                issue
            }
            DiagnosticFocusPlan::Ready(focus) => {
                episode.analysis = DiagnosticAnalysisStatus::Deferred;
                qualification_issue(recipes, &assignment.subject, &focus)
            }
        };
        episode.issue = Some(issue);
    }
    update.step_id = digest(
        &serde_json::to_vec(&("diagnostic-recipe-policy-v1", &update.step_id, recipes))
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
    );
    source_read::qualify(input, assignment, update)
}

/// A declared narrower request reader is not bypassed because its cost is unqualified or its evidence is
/// temporarily absent. Only explicit catalog absence permits the supported task-population question.
pub(crate) fn long_running_question(
    recipes: &[RecipeDescriptor],
    subject: &CollectionSubject,
) -> Option<RecipeSelector> {
    long_running_selectors().into_iter().find(|selector| {
        recipes.iter().any(|recipe| {
            recipe.purpose == RecipePurpose::Investigation
                && recipe.selector == *selector
                && recipe.subjects.iter().any(|declared| declared.accepts(subject))
        })
    })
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
        Some(RecipeAdmission::Measured(_) | RecipeAdmission::BuiltinSafety(_)) => {
            DiagnosticAnalysisIssue::EvidenceUnavailable
        }
        None => DiagnosticAnalysisIssue::Unsupported,
    }
}

pub(super) fn rebuild_revisions(input: &DiagnosticInput, update: &mut DiagnosticUpdate) -> Result<()> {
    let mut revisions = std::mem::take(&mut update.revisions)
        .into_iter()
        .map(|revision| (revision.episode.id.clone(), revision))
        .collect::<BTreeMap<_, _>>();
    for episode in &mut update.checkpoint.episodes {
        let observed_revision = revisions.remove(&episode.id);
        if let Some(mut revision) =
            DiagnosticRevision::between(input.previous_episode(&episode.id), episode.clone(), &update.analyzed_at)?
        {
            // Recipe wording/status changes do not remove the authenticated native prerequisites already used
            // by the observer, including a paired population's exact first Activity receipt.
            if let Some(observed) = observed_revision {
                for reference in observed.inputs {
                    if !revision.inputs.contains(&reference) {
                        revision.inputs.push(reference);
                    }
                }
            }
            revision.id = revision.expected_id()?;
            if !revision.is_valid() {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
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
    Ok(())
}

/// Local classification gets one planning pass before completed observation points leave working state.
/// Owed/admitted source-read stages remain retained; every terminal original stays in immutable revisions.
pub(super) fn settle_original_observations(input: &DiagnosticInput, update: &mut DiagnosticUpdate) -> Result<()> {
    if diagnostic_original_source_kind(&input.source).is_none() {
        return Ok(());
    }
    for episode in &mut update.checkpoint.episodes {
        *episode = episode.finish_original_observation_planning()?;
    }
    rebuild_revisions(input, update)
}

pub(crate) fn long_running_selectors() -> [RecipeSelector; 2] {
    [RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork), mssql::long_running_population()]
}
