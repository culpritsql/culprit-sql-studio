//! A missing cleanup trigger leaves the task read independently checkable.
//! Missing tasks retain their original positions and cannot contradict a visible counter.
use super::super::operational::native_key;
use super::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_TEMPORARY_ANSWER_TASKS, NativeReadContext, TaskSpaceObservation,
    TaskSpaceRequest, TemporaryResourceAnswer, TemporaryResourceContribution,
};
use crate::{
    read_sources::activity::TASK_SPACE,
    request_work::task_space::report::{checked_request, refused_sessions},
};
use culprit_model::{ObservationBounds, Result, locate_error};
use culprit_protocol::CollectionStop;
use std::collections::BTreeSet;

pub(super) type Task<'a, R> = (&'a DiagnosticEvidenceRef, &'a TaskSpaceObservation<R>);

pub(super) fn checked_contexts<'a, R: TaskSpaceRequest>(
    result: &DiagnosticCaptureRef,
    context: &NativeReadContext,
    declared: u32,
    tasks: &[Task<'a, R>],
) -> Result<Vec<&'a DiagnosticEvidenceRef>> {
    let invalid = || locate_error!(CollectionStop::InvalidPage.error());
    if declared as usize > MAX_TEMPORARY_ANSWER_TASKS
        || tasks.len() > declared as usize
        || !tasks.windows(2).all(|pair| pair[0].0.row_ordinal < pair[1].0.row_ordinal)
        || !DiagnosticEvidenceRef::are_distinct(tasks.iter().map(|(receipt, _)| *receipt))
    {
        return Err(invalid());
    }
    let database = context.target.database().ok_or_else(invalid)?;
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until).ok_or_else(invalid)?;
    let mut keys = BTreeSet::new();
    for &(receipt, task) in tasks {
        if receipt.row_ordinal >= declared
            || task.source != TASK_SPACE.id
            || native_key(receipt, TASK_SPACE.id) != Some(task.key()?.as_str())
            || !receipt.belongs_to(result)
            || !task.is_valid()
            || !task.within_bounds(&bounds)
            || !task.fits_database_capture(&database.database)
            || !keys.insert(&task.task)
        {
            return Err(invalid());
        }
    }
    let refused = refused_sessions(tasks.iter().filter_map(|(_, row)| row.request.as_ref()))?;
    Ok(tasks
        .iter()
        .filter_map(|&(receipt, row)| {
            let request = checked_request(row, &refused)?;
            let statement = row.statement_identity.as_ref()?;
            (request.statement_identity() == Some(statement) && context.request_key(request.key(), statement).is_some())
                .then_some(receipt)
        })
        .collect())
}

impl TemporaryResourceAnswer {
    /// Verify only claims founded on the response. The cleanup and version-protection
    /// observations require the original trigger and are checked by full reconstruction.
    pub fn verify_selection<R: TaskSpaceRequest>(
        &self,
        declared: u32,
        complete: bool,
        tasks: &[Task<'_, R>],
    ) -> Result<()> {
        let invalid = || locate_error!(CollectionStop::InvalidPage.error());
        let all_tasks = tasks.len() == declared as usize;
        if !self.is_valid() || declared != self.observed_tasks || complete && !all_tasks {
            return Err(invalid());
        }
        let checked = checked_contexts(&self.result, &self.result_context, declared, tasks)?;
        let admitted_sessions = tasks
            .iter()
            .filter(|(receipt, _)| self.checked_task_contexts.contains(receipt))
            .filter_map(|(_, task)| Some(&task.request.as_ref()?.key().session))
            .collect::<BTreeSet<_>>();
        let requests = tasks.iter().map(|&(receipt, task)| {
            let eligible = checked.binary_search_by_key(&receipt.row_ordinal, |row| row.row_ordinal).is_ok();
            // An absent row may still refuse its session. It cannot repair a known refusal
            // or disqualify just one checked task of an admitted session generation.
            let admitted =
                task.request.as_ref().is_some_and(|request| admitted_sessions.contains(&request.key().session));
            (receipt, (all_tasks || !eligible || admitted).then_some(eligible))
        });
        if !matches_prefix(declared, self.checked_task_context_count, &self.checked_task_contexts, requests) {
            return Err(invalid());
        }

        for contribution in self.contributions.iter().filter(|row| row.is_task_allocation()) {
            let count = match contribution {
                TemporaryResourceContribution::Observed { observations, .. } => *observations,
                TemporaryResourceContribution::Unresolved { .. } => 0,
            };
            let allocations =
                tasks.iter().map(|&(receipt, row)| (receipt, Some(contribution.mechanism().observed_allocation(row))));
            if !matches_prefix(declared, count, contribution.evidence(), allocations) {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

/// The saved list is the first bounded set of matches, in original order.
/// Every position through its end is decided. Later matches count even when
/// outside the cap, and absent positions can account for at most one match each.
fn matches_prefix<'a>(
    population: u32,
    count: u32,
    prefix: &[DiagnosticEvidenceRef],
    reopened: impl Iterator<Item = (&'a DiagnosticEvidenceRef, Option<bool>)>,
) -> bool {
    let after_prefix = prefix.last().map_or(0, |row| row.row_ordinal + 1);
    let unlisted = count - prefix.len() as u32;
    let mut required = 0;
    let mut excluded = 0;
    for (receipt, selected) in reopened {
        if receipt.row_ordinal < after_prefix {
            let saved = prefix.iter().find(|row| row.row_ordinal == receipt.row_ordinal);
            if saved.is_some_and(|row| row != receipt) || selected.is_some_and(|yes| yes != saved.is_some()) {
                return false;
            }
        } else {
            match selected {
                Some(true) => required += 1,
                Some(false) => excluded += 1,
                None => {}
            }
        }
    }
    required <= unlisted && after_prefix + unlisted + excluded <= population
}
