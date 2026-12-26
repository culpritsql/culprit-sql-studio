//! Finite endpoint selection follows exact native owner/clock/role checks. Ties stay explicitly ambiguous.

use super::*;
use culprit_model::locate_error;
use culprit_protocol::{CollectionTarget, SourcePartition};

/// An entry of the queue's list, with who read it and when.
struct Candidate {
    hint: heads::Hint,
    context: NativeReadContext,
    from: chrono::DateTime<chrono::Utc>,
    until: chrono::DateTime<chrono::Utc>,
}

impl Candidate {
    /// `None` if the anchor has no question for such a capture.
    fn read(hint: heads::Hint, scope: &str, anchor: &Anchor) -> Result<Option<Self>> {
        let hint = listed(hint, scope)?;
        if !dataset(&hint.source).is_some_and(|dataset| anchor.accepts(dataset)) {
            return Ok(None);
        }
        let context = native(&hint.source).filter(|context| owner_matches(context, &anchor.context));
        let context = context.ok_or_else(|| locate_error!(integrity()))?;
        let at = |time: &str| instant(time).ok_or_else(|| locate_error!(integrity()));
        Ok(Some(Self { from: at(&context.observed_from)?, until: at(&context.observed_until)?, hint, context }))
    }
}

pub(super) fn select(conn: &JournalRead<'_>, anchor: &Anchor) -> Result<PointSelection> {
    let Some(database_scope) = scope(&anchor.context)? else {
        return Ok(PointSelection::nothing(Some(SynthesisContextIssue::UnqualifiedPointScope)));
    };
    let in_list =
        |scope: &str| heads::select(conn, scope, &anchor.capture, |hint| Candidate::read(hint, scope, anchor));
    let heads::Listed { entries: mut candidates, mut broken } = in_list(&database_scope)?;
    if let (CollectionTarget::Database(_), SourcePartition::InstanceLocal { member: Some(member), .. }) =
        (&anchor.context.target, &anchor.context.partition)
    {
        let mut shared = anchor.context.clone();
        shared.target = CollectionTarget::Shared(member.clone());
        let shared_scope = scope(&shared)?.ok_or_else(|| locate_error!(integrity()))?;
        let shared = in_list(&shared_scope)?;
        candidates.extend(shared.entries);
        broken.extend(shared.broken);
    }
    let broken = broken.into_iter().map(|broken| broken.refused).collect();
    let candidates = candidates.into_iter().flatten().collect::<Vec<_>>();
    let mut issues = Vec::new();
    if candidates.is_empty() {
        issues.push(SynthesisContextIssue::PointNotRetainedNearObservation);
    }
    let mut grouped = BTreeMap::<String, Vec<Candidate>>::new();
    let mut outside_window = false;
    for candidate in candidates {
        let Candidate { hint, context, .. } = &candidate;
        if !near(context, anchor) {
            outside_window = true;
            continue;
        }
        if !role_matches(&hint.source, context, &anchor.context) {
            add_issue(&mut issues, SynthesisContextIssue::IndependentPointRole);
            continue;
        }
        // The role of statements is settled above, also on a server that has none.
        if anchor.purpose != Purpose::StatementWorkload
            && matches!(context.target, CollectionTarget::Database(_))
            && (context.database_writable.is_none() || context.database_writable != anchor.context.database_writable)
        {
            add_issue(&mut issues, SynthesisContextIssue::IndependentPointRole);
        }
        // Separate selected-DB and shared populations even if a reader uses the same native roster.
        let key = crate::collector::synthesis::synthesis_metadata_key(&(&context.target, &hint.family))?;
        grouped.entry(key).or_default().push(candidate);
    }
    let mut hints = Vec::new();
    for family in grouped.into_values() {
        if choose(family, anchor, &mut hints) {
            add_issue(&mut issues, SynthesisContextIssue::AmbiguousPointContext);
        }
    }
    if outside_window {
        add_issue(&mut issues, SynthesisContextIssue::PointOutsideObservationWindow);
    }
    Ok(PointSelection { hints, broken, issues })
}
fn add_issue(issues: &mut Vec<SynthesisContextIssue>, issue: SynthesisContextIssue) {
    if !issues.contains(&issue) {
        issues.push(issue);
    }
}
/// Whether two of them are so close to each other that none can be chosen.
fn choose(candidates: Vec<Candidate>, anchor: &Anchor, selected: &mut Vec<heads::Hint>) -> bool {
    if anchor.purpose == Purpose::StatementWorkload
        && candidates.first().is_some_and(|candidate| is_statement_counter(&candidate.hint.source))
    {
        return preceding_counters(candidates, anchor, selected);
    }
    let mut before = None;
    let mut after = None;
    let mut overlap = None;
    for (index, &Candidate { from, until, .. }) in candidates.iter().enumerate() {
        if until <= anchor.at {
            update(&mut before, index, until, true);
        } else if from >= anchor.at {
            update(&mut after, index, from, false);
        } else {
            update(&mut overlap, index, until, false);
        }
    }
    let choices = [before, overlap, after];
    let ambiguous = choices.iter().flatten().any(|choice| choice.ambiguous);
    let wanted = choices
        .into_iter()
        .flatten()
        .filter(|choice| !choice.ambiguous)
        .map(|choice| choice.index)
        .collect::<std::collections::BTreeSet<_>>();
    let wanted = candidates.into_iter().enumerate().filter(|(index, _)| wanted.contains(index));
    selected.extend(wanted.map(|(_, candidate)| candidate.hint));
    ambiguous
}
/// Keep only the capture right before. It answers for its own interval, so the two make a comparison. A tie or an overlap
/// breaks it, and so does a capture in between that nobody can use.
fn preceding_counters(mut candidates: Vec<Candidate>, anchor: &Anchor, selected: &mut Vec<heads::Hint>) -> bool {
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.until));
    let mut candidates = candidates.into_iter();
    let Some(Candidate { hint, from, until, .. }) = candidates.next() else { return false };
    if until >= anchor.began || candidates.next().is_some_and(|other| other.until >= from) {
        return true;
    }
    selected.extend(Some(hint).filter(|hint| !hint.is_behind_a_gap));
    false
}

struct Choice {
    index: usize,
    time: chrono::DateTime<chrono::Utc>,
    ambiguous: bool,
}
fn update(choice: &mut Option<Choice>, index: usize, time: chrono::DateTime<chrono::Utc>, latest: bool) {
    match choice {
        Some(current) if time == current.time => current.ambiguous = true,
        Some(current) if (latest && time > current.time) || (!latest && time < current.time) => {
            *current = Choice { index, time, ambiguous: false };
        }
        Some(_) => (),
        None => *choice = Some(Choice { index, time, ambiguous: false }),
    }
}
