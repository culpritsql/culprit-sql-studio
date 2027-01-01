//! Exact native ancestry and bounded catalog hints share the original EOF verifier and cumulative read allowance.

use super::refused::{KeptRefusal, unreadable};
use super::*;
use crate::collector::outbox::repository::JournalRead;
use culprit_core::retained_synthesis::collected_evidence::catalog_policy;
use culprit_evidence::original_projection::{
    admit_records_in, references::RefusedOriginal, usable, validate_native_records,
};
use culprit_model::locate_error;
use culprit_model::time::canonical_time;
use culprit_model::{Engine, Roster};
use culprit_protocol::{CapturedRange, DiagnosticCaptureRef, OutboxCaptureState, SourceWorkState};
use std::collections::BTreeSet;

/// How many entries are looked at, for all captures of one analysis together.
const MAX_CANDIDATES: usize = 64;
/// Beside the judged one. Some can be missing, so more can be named than read.
const MAX_NAMED_CAPTURES: usize = MAX_SYNTHESIS_CONTEXT_CAPTURES * 2;
/// The reads of the machines come on top, at most one for each capture that can have opened an incident. Without its name,
/// an incident would say that there is no such read.
const MAX_NAMED_WITH_MACHINES: usize = MAX_NAMED_CAPTURES + MAX_SYNTHESIS_CONTEXT_CAPTURES;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ContextPlan {
    pub context: Vec<DiagnosticCaptureRef>,
    pub catalogs: Vec<String>,
    pub points: Vec<points::FrozenPoint>,
    pub issues: Vec<SynthesisContextIssue>,
    refused: Vec<KeptRefusal>,
    pub recorded_at: String,
}
impl ContextPlan {
    fn validate(&self) -> Result<()> {
        let mut identities = BTreeSet::new();
        let mut selected_keys = BTreeSet::new();
        if self.context.len() > MAX_SYNTHESIS_CONTEXT_CAPTURES
            || self.issues.len() > MAX_SYNTHESIS_CONTEXT_ISSUES
            || self.context.len() + self.refused.len() > MAX_NAMED_WITH_MACHINES
            || self.refused.iter().any(|one| !one.capture.is_valid() || self.context.contains(&one.capture))
            || canonical_time(&self.recorded_at)? != self.recorded_at
            || self
                .context
                .iter()
                .any(|capture| !capture.is_valid() || !identities.insert(&capture.capture.observation_id))
            || self.catalogs.len() + self.points.len() > self.context.len()
            || self.points.iter().any(|point| !point.is_valid())
            || self.catalogs.iter().chain(self.points.iter().map(|point| &point.point)).any(|key| {
                !selected_keys.insert(key)
                    || !self.context.iter().any(|capture| capture.key().as_ref().is_ok_and(|capture| capture == key))
            })
            || self.issues.iter().any(|issue| match issue {
                SynthesisContextIssue::MissingLocalOriginal { capture }
                | SynthesisContextIssue::UnavailableOriginal { capture }
                | SynthesisContextIssue::NoRoom { capture } => !capture.is_valid(),
                _ => false,
            })
        {
            return Err(locate_error!(integrity()));
        }
        Ok(())
    }
}
pub(super) fn encode_plan(plan: &ContextPlan) -> Result<String> {
    plan.validate()?;
    let encoded = capture_journal::encode(plan)?;
    if encoded.len() > MAX_SYNTHESIS_PLAN_BYTES {
        return Err(locate_error!(storage()));
    }
    Ok(encoded)
}
pub(super) fn decode_plan(value: &str) -> Result<ContextPlan> {
    if value.len() > MAX_SYNTHESIS_PLAN_BYTES {
        return Err(locate_error!(integrity()));
    }
    let plan: ContextPlan = capture_journal::decode(value).map_err(|_| locate_error!(integrity()))?;
    plan.validate()?;
    Ok(plan)
}

enum Availability {
    Ready,
    Missing,
    Unavailable,
}
fn availability(conn: &JournalRead<'_>, original: &DiagnosticCaptureRef) -> Result<Availability> {
    let Some(current) = capture_journal::capture_receipt_columns(conn, &original.capture.observation_id)? else {
        return Ok(Availability::Missing);
    };
    if capture_journal::decode::<OutboxCaptureState>(&current.state)? != OutboxCaptureState::Ready
        || capture_journal::decode::<SourceWorkState>(&current.source_work)? != SourceWorkState::Quiescent
    {
        return Ok(Availability::Unavailable);
    }
    let range: CapturedRange = capture_journal::decode(&current.range_json.ok_or_else(|| locate_error!(integrity()))?)?;
    if current.manifest_sha.as_deref() != Some(&original.manifest_sha256) || range.scope_id != original.source_scope_id
    {
        return Err(locate_error!(integrity()));
    }
    Ok(Availability::Ready)
}

/// What the incidents of a capture refer to. Core checks each link when it explains the incident, so a wrong one costs only
/// that incident.
struct Linked {
    captures: Vec<DiagnosticCaptureRef>,
    limited: bool,
}
fn linked(capture: &SynthesisCapture) -> Result<Linked> {
    let mut captures = Vec::new();
    for row in capture.records() {
        let TelemetryRecord::Operational(sample) = &row.record else { continue };
        let culprit_core::ObservationBody::DiagnosticRevision(revision) = &sample.body else { continue };
        for link in revision.referenced_evidence()? {
            if captures.len() >= culprit_protocol::MAX_DIAGNOSTIC_ANCESTRY_LINKS {
                return Ok(Linked { captures, limited: true });
            }
            captures.push(link.target.capture_ref());
        }
    }
    Ok(Linked { captures, limited: false })
}

enum RetainedContextKind {
    Catalog,
    NativePoint(points::FrozenPoint),
    /// An answer without it is still one, so nothing else has to make room for it.
    Machines(points::FrozenPoint),
}

struct Selection {
    context: Vec<SynthesisCapture>,
    issues: Vec<SynthesisContextIssue>,
    refused: Vec<RefusedOriginal>,
    known: Vec<DiagnosticCaptureRef>,
    catalogs: Vec<String>,
    points: Vec<points::FrozenPoint>,
}
impl Selection {
    fn issue(&mut self, issue: SynthesisContextIssue) {
        if self.issues.contains(&issue) {
            return;
        }
        if self.issues.len() < MAX_SYNTHESIS_CONTEXT_ISSUES - 1 {
            self.issues.push(issue);
        } else if !self.issues.contains(&SynthesisContextIssue::ContextLimit) {
            self.issues.push(SynthesisContextIssue::ContextLimit);
        }
    }
    /// Whatever the reason is, whoever rests on it learns it from here.
    fn refuse(&mut self, refused: RefusedOriginal) {
        let capture = refused.capture.clone();
        self.issue(if refused.had_no_room() {
            SynthesisContextIssue::NoRoom { capture }
        } else {
            SynthesisContextIssue::UnavailableOriginal { capture }
        });
        self.refused.push(refused);
    }
    fn had_no_room_for(&self, capture: &DiagnosticCaptureRef) -> bool {
        self.refused.iter().any(|refused| refused.capture == *capture && refused.had_no_room())
    }
    /// The queue's list can't be right about these, so nobody can say whether one of them belongs here. If one was already
    /// looked at for another reason, the analysis doesn't miss it.
    fn leave_out(&mut self, broken: Vec<RefusedOriginal>, max_named: usize) {
        for one in broken {
            if self.is_new(&one.capture, max_named) {
                self.refuse(one);
            }
        }
    }
    /// An incident can only say that it goes without a read of the machines if it knows when that was.
    fn say_when_machines_were_read(&mut self, chosen: &[points::FrozenPoint]) -> Result<()> {
        for refused in &mut self.refused {
            let key = refused.capture.key()?;
            let read = chosen.iter().find(|point| point.point == key).and_then(points::FrozenPoint::machines_at);
            refused.machines_at = refused.machines_at.take().or_else(|| read.cloned());
        }
        Ok(())
    }
    /// Whether nobody has asked for it yet. Two links can name one capture with two digests. Only reading it shows which of
    /// them is its own, and the wrong one must not cost the right one.
    fn is_new(&mut self, reference: &DiagnosticCaptureRef, max_named: usize) -> bool {
        if self.known.contains(reference) {
            return false;
        }
        if self.known.len() > max_named {
            self.issue(SynthesisContextIssue::ContextLimit);
            return false;
        }
        self.known.push(reference.clone());
        true
    }
}

impl Files {
    pub(super) fn plan_synthesis_context(
        &mut self,
        primary: SynthesisCapture,
        read: &mut CompletedCaptureRead,
        roster: Option<&Roster>,
    ) -> Result<(SynthesisInput, ContextPlan)> {
        let mut selection = Selection {
            context: vec![],
            issues: vec![],
            refused: vec![],
            known: vec![primary.original().clone()],
            catalogs: vec![],
            points: vec![],
        };
        self.check_content(&primary, read, roster)?;
        let Linked { captures: mut pending, limited } = linked(&primary)?;
        if limited {
            selection.issue(SynthesisContextIssue::ContextLimit);
        }
        let mut scanned = 0;
        // Each capture is decoded once. Its direct closed ancestry may add at most the named context allowance.
        while scanned < pending.len() {
            read.check()?;
            let reference = pending[scanned].clone();
            scanned += 1;
            if !selection.is_new(&reference, MAX_NAMED_CAPTURES) {
                continue;
            }
            let Some(capture) = self.read_beside(&reference, &mut selection, read, roster)? else { continue };
            let found = linked(&capture)?;
            if found.limited {
                selection.issue(SynthesisContextIssue::ContextLimit);
            }
            for reference in found.captures {
                if pending.len() >= culprit_protocol::MAX_DIAGNOSTIC_ANCESTRY_LINKS {
                    selection.issue(SynthesisContextIssue::ContextLimit);
                    break;
                }
                pending.push(reference);
            }
            selection.context.push(capture);
        }
        // Catalogs accompany native originals, never the local diagnostic capture's later synthesis clock.
        let anchors = std::iter::once(&primary)
            .chain(&selection.context)
            .filter(|capture| !matches!(capture.source().observation, SourceObservation::Diagnostics(_)))
            .collect::<Vec<_>>();
        let mut hints = Vec::new();
        let (mut unqualified, mut dropped) = (false, false);
        let mut point_hints = Vec::new();
        let mut point_issues = Vec::new();
        let mut broken = Vec::new();
        for anchor in anchors {
            read.check()?;
            let admitted = self.admit_original(anchor, roster)?;
            let points = self.journal.with_conn(|conn| points::select(conn, anchor, admitted))?;
            broken.extend(points.broken);
            for issue in points.issues {
                if !point_issues.contains(&issue) {
                    point_issues.push(issue);
                }
            }
            for (hint, binding) in points.hints {
                if point_hints.len() >= MAX_CANDIDATES {
                    point_issues.push(SynthesisContextIssue::ContextLimit);
                    break;
                }
                if !point_hints.iter().any(|(before, _): &(heads::Hint, _)| before.capture == hint.capture) {
                    point_hints.push((hint, binding));
                }
            }
            let policy = catalog_policy(admitted);
            let found = self.journal.with_conn(|conn| catalog::select(conn, anchor, &policy))?;
            broken.extend(found.broken);
            dropped |= found.dropped;
            unqualified |= found.unqualified;
            for hint in found.catalogs {
                if hints.len() >= MAX_CANDIDATES {
                    break;
                }
                if !hints.iter().any(|before: &catalog::CatalogHint| before.capture == hint.capture) {
                    hints.push(hint);
                }
            }
        }
        // Only the analysis of the files themselves says who used them. An incident has that analysis beside it.
        let is_incident = matches!(primary.source().observation, SourceObservation::Diagnostics(_));
        if !is_incident {
            let used = self.journal.with_conn(|conn| points::storage::select(conn, &primary))?;
            broken.extend(used.broken);
            point_hints.extend(used.hints);
        }
        // Only an incident says what the machines had left. An analysis of one capture has nothing to say it beside.
        let points::FrozenPointSelection { hints: machines, broken: broken_machines, .. } = if is_incident {
            self.journal.with_conn(|conn| points::machines::select(conn, &primary, &selection.context))?
        } else {
            points::FrozenPointSelection::default()
        };
        let reads_of_machines: Vec<_> = machines.iter().map(|(_, binding)| binding.clone()).collect();
        for issue in point_issues {
            selection.issue(issue);
        }
        if unqualified {
            selection.issue(SynthesisContextIssue::UnqualifiedCatalogScope);
        }
        let retained = point_hints
            .into_iter()
            .map(|(hint, binding)| (RetainedContextKind::NativePoint(binding), hint))
            .chain(hints.into_iter().map(|hint| (RetainedContextKind::Catalog, hint)))
            .chain(machines.into_iter().map(|(hint, binding)| (RetainedContextKind::Machines(binding), hint)));
        // Exact ancestry is already selected. Required log endpoints get the remaining finite context slots
        // before optional catalog enrichment; any omitted context still records ContextLimit.
        let mut left_out = Vec::<heads::Hint>::new();
        let mut has_catalog = false;
        for (kind, hint) in retained {
            read.check()?;
            let is_catalog = matches!(kind, RetainedContextKind::Catalog);
            // Whatever becomes of it, one was retained. If it can't be used, the analysis says that and why.
            has_catalog |= is_catalog && !catalog::holds_statements(&hint.source);
            let max_named = match kind {
                RetainedContextKind::Machines(_) => MAX_NAMED_WITH_MACHINES,
                RetainedContextKind::Catalog | RetainedContextKind::NativePoint(_) => MAX_NAMED_CAPTURES,
            };
            if !selection.is_new(&hint.capture, max_named) {
                continue;
            }
            // The newest version comes first. An older one that fits must not pass for the one that didn't.
            if is_catalog && left_out.iter().any(|newer| newer.same_catalog(&hint)) {
                selection.refuse(RefusedOriginal::no_room(hint.capture));
                continue;
            }
            let Some(capture) = self.read_beside(&hint.capture, &mut selection, read, roster)? else {
                if is_catalog && selection.had_no_room_for(&hint.capture) {
                    left_out.push(hint);
                }
                continue;
            };
            if !hint.matches(&capture) {
                // It was chosen for what the queue remembers of it, and it says something else. The memory is what's wrong.
                selection.refuse(unreadable(hint.capture, locate_error!(integrity())));
                continue;
            }
            match kind {
                RetainedContextKind::Catalog => selection.catalogs.push(capture.original().key()?),
                RetainedContextKind::NativePoint(binding) | RetainedContextKind::Machines(binding) => {
                    selection.points.push(binding);
                }
            }
            selection.context.push(capture);
        }
        // Those of the machines come first, because only they say when they were read.
        selection.leave_out(broken_machines, MAX_NAMED_WITH_MACHINES);
        selection.leave_out(broken, MAX_NAMED_CAPTURES);
        selection.say_when_machines_were_read(&reads_of_machines)?;
        if dropped {
            selection.issue(SynthesisContextIssue::CatalogDropped);
        } else if !has_catalog {
            selection.issue(SynthesisContextIssue::CatalogNotRetainedAsOf);
        }
        let plan = ContextPlan {
            context: selection.context.iter().map(|capture| capture.original().clone()).collect(),
            catalogs: selection.catalogs,
            points: selection.points,
            issues: selection.issues,
            refused: selection.refused.iter().map(KeptRefusal::from).collect(),
            recorded_at: canonical_time(&culprit_collector::clock::now().to_rfc3339())?,
        };
        plan.validate()?;
        let input = SynthesisInput::new_with_context_issues(
            primary,
            selection.context,
            plan.recorded_at.clone(),
            plan.issues.clone(),
        )?;
        Ok((input.with_refused(selection.refused), plan))
    }

    pub(super) fn replay_synthesis_plan(
        &mut self,
        primary: SynthesisCapture,
        plan: &ContextPlan,
        read: &mut CompletedCaptureRead,
        roster: Option<&Roster>,
    ) -> Result<SynthesisInput> {
        plan.validate()?;
        let mut selection = Selection {
            context: Vec::with_capacity(plan.context.len()),
            issues: plan.issues.clone(),
            refused: plan.refused.iter().map(RefusedOriginal::from).collect(),
            known: vec![],
            catalogs: vec![],
            points: vec![],
        };
        for reference in &plan.context {
            match self.original_beside(reference, read)? {
                Ok(capture) => selection.context.push(capture),
                Err(refused) => selection.refuse(refused),
            }
        }
        // A plan that is wrong is found before anybody says whose captures these are.
        self.keep_chosen(plan, &primary, &mut selection, roster)?;
        self.check_content(&primary, read, roster)?;
        for capture in std::mem::take(&mut selection.context) {
            match self.with_checked_content(capture, read, roster)? {
                Ok(capture) => selection.context.push(capture),
                Err(refused) => selection.refuse(refused),
            }
        }
        self.keep_chosen(plan, &primary, &mut selection, roster)?;
        selection.say_when_machines_were_read(&plan.points)?;
        let Selection { context, issues, refused, .. } = selection;
        let input = SynthesisInput::new_with_context_issues(primary, context, plan.recorded_at.clone(), issues)?;
        for point in &plan.points {
            let Some(anchor) = input.captures().find(|capture| capture.original() == &point.anchor) else { continue };
            if !point.matches_native_purpose(anchor, self.admit_original(anchor, roster)?)? {
                return Err(locate_error!(integrity()));
            }
        }
        Ok(input.with_refused(refused))
    }

    /// Whatever was chosen only for a capture that is refused goes with it. Without such a capture, one that nothing asks for
    /// means that the plan is wrong.
    fn keep_chosen(
        &self,
        plan: &ContextPlan,
        primary: &SynthesisCapture,
        selection: &mut Selection,
        roster: Option<&Roster>,
    ) -> Result<()> {
        loop {
            let chosen = self.chosen(plan, primary, &selection.context, roster)?;
            if chosen.iter().all(|is_chosen| *is_chosen) {
                return Ok(());
            }
            if selection.context.len() == plan.context.len() {
                return Err(locate_error!(integrity()));
            }
            let mut chosen = chosen.into_iter();
            selection.context.retain(|_| chosen.next().unwrap_or_default());
        }
    }

    /// For each of these captures, whether the plan has a reason for it that still holds.
    fn chosen(
        &self,
        plan: &ContextPlan,
        primary: &SynthesisCapture,
        context: &[SynthesisCapture],
        roster: Option<&Roster>,
    ) -> Result<Vec<bool>> {
        let captures = || std::iter::once(primary).chain(context);
        let links = captures().map(linked).collect::<Result<Vec<_>>>()?;
        let is_chosen = |capture: &SynthesisCapture| -> Result<bool> {
            let is_linked = links.iter().any(|linked| linked.captures.contains(capture.original()));
            let key = capture.original().key()?;
            if plan.catalogs.contains(&key) {
                let policy = catalog_policy(self.admit_original(capture, roster)?);
                return Ok(captures().any(|anchor| {
                    anchor.original() != capture.original()
                        && !matches!(anchor.source().observation, SourceObservation::Diagnostics(_))
                        && catalog::matches_anchor(capture, anchor, &policy)
                }));
            }
            let Some(point) = plan.points.iter().find(|point| point.point == key) else { return Ok(is_linked) };
            match captures().find(|anchor| anchor.original() == &point.anchor) {
                Some(anchor) if point.matches_structure(capture, anchor)? => Ok(true),
                None if plan.context.contains(&point.anchor) => Ok(false),
                _ => Err(locate_error!(integrity())),
            }
        };
        context.iter().map(is_chosen).collect()
    }

    /// Whether the queue has the capture that this names, so that it can be read. If not, the analysis says so.
    fn is_there(&mut self, reference: &DiagnosticCaptureRef, selection: &mut Selection) -> Result<bool> {
        let capture = reference.clone();
        match usable(self.journal.with_conn(|conn| availability(conn, reference)))? {
            Ok(Availability::Ready) => return Ok(true),
            Ok(Availability::Missing) => selection.issue(SynthesisContextIssue::MissingLocalOriginal { capture }),
            Ok(Availability::Unavailable) => selection.issue(SynthesisContextIssue::UnavailableOriginal { capture }),
            Err(why) => selection.refuse(unreadable(capture, why)),
        }
        Ok(false)
    }

    /// Reads a capture beside the judged one. If nobody can read what the reference names, that costs only this capture. An
    /// error of the store or a stop says nothing about it, so that ends the analysis, and it's tried again.
    fn original_beside(
        &mut self,
        reference: &DiagnosticCaptureRef,
        read: &mut CompletedCaptureRead,
    ) -> Result<Result<SynthesisCapture, RefusedOriginal>> {
        let capture = read.select_synthesis_reference(reference.clone()).and_then(|()| self.synthesis_capture(read));
        Ok(usable(capture)?.map_err(|why| unreadable(reference.clone(), why)))
    }

    /// The same rule for what it says. It is what the reference names, so only its content can be wrong.
    fn with_checked_content(
        &self,
        capture: SynthesisCapture,
        read: &CompletedCaptureRead,
        roster: Option<&Roster>,
    ) -> Result<Result<SynthesisCapture, RefusedOriginal>> {
        Ok(match usable(self.check_content(&capture, read, roster))? {
            Ok(()) => Ok(capture),
            Err(why) => Err(capture.refused(why)),
        })
    }

    /// The one way to read another capture for the analysis, whoever asked for it. If there is none, the selection says why:
    /// the queue doesn't have it, nothing has room for it, or it can't be used.
    fn read_beside(
        &mut self,
        reference: &DiagnosticCaptureRef,
        selection: &mut Selection,
        read: &mut CompletedCaptureRead,
        roster: Option<&Roster>,
    ) -> Result<Option<SynthesisCapture>> {
        if !self.is_there(reference, selection)? {
            return Ok(None);
        }
        let has_place = selection.context.len() < MAX_SYNTHESIS_CONTEXT_CAPTURES;
        let has_room = match usable(self.has_room_for(read, reference))? {
            Ok(has_room) => has_place && has_room,
            Err(why) => {
                selection.refuse(unreadable(reference.clone(), why));
                return Ok(None);
            }
        };
        if !has_room {
            selection.refuse(RefusedOriginal::no_room(reference.clone()));
            return Ok(None);
        }
        match self.usable_beside(reference, read, roster)? {
            Ok(capture) => Ok(Some(capture)),
            Err(refused) => {
                selection.refuse(refused);
                Ok(None)
            }
        }
    }

    fn usable_beside(
        &mut self,
        reference: &DiagnosticCaptureRef,
        read: &mut CompletedCaptureRead,
        roster: Option<&Roster>,
    ) -> Result<Result<SynthesisCapture, RefusedOriginal>> {
        match self.original_beside(reference, read)? {
            Ok(capture) => self.with_checked_content(capture, read, roster),
            Err(refused) => Ok(Err(refused)),
        }
    }

    fn check_content(
        &self,
        capture: &SynthesisCapture,
        read: &CompletedCaptureRead,
        roster: Option<&Roster>,
    ) -> Result<()> {
        read.check()?;
        // An answer is no evidence for another one.
        if capture.source().observation.collection() == TelemetryCollection::DerivedDiagnosis {
            return Err(locate_error!(integrity()));
        }
        if let Some(roster) = roster {
            validate_native_records(capture.source(), capture.records())?;
            admit_records_in(capture.source(), capture.records(), roster)?;
        }
        let owner = self.admit_original(capture, roster)?;
        if !matches!(capture.source().observation, SourceObservation::Diagnostics(_)) {
            points::check(capture, owner)?;
        }
        linked(capture).map(|_| ())
    }

    fn has_room_for(&self, read: &CompletedCaptureRead, reference: &DiagnosticCaptureRef) -> Result<bool> {
        let id = &reference.capture.observation_id;
        let rows = self.journal.with_conn(|conn| capture_journal::rows_of(conn, id))?;
        let recorded = self.journal.capture(id)?;
        Ok(read.has_room_for(rows, recorded.charged_bytes))
    }

    fn admit_original(&self, capture: &SynthesisCapture, roster: Option<&Roster>) -> Result<Engine> {
        let id = capture.source().target.engine();
        let owner = match roster {
            Some(roster) => roster.require(&id),
            None => self.capture_admission.require(&id),
        }?;
        if owner.id() != id {
            return Err(locate_error!(integrity()));
        }
        Ok(owner)
    }
}

#[cfg(test)]
mod tests;
