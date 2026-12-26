//! Exact native ancestry and bounded catalog hints share the original EOF verifier and cumulative read allowance.

use super::*;
use crate::collector::outbox::repository::JournalRead;
use culprit_core::retained_synthesis::collected_evidence::catalog_policy;
use culprit_model::locate_error;
use culprit_model::time::canonical_time;
use culprit_model::{Engine, Roster};
use culprit_protocol::DiagnosticAncestryTarget;
use culprit_protocol::{
    CapturedRange, DiagnosticCaptureRef, DiagnosticEvidenceRef, OutboxCaptureState, SourceWorkState,
};
use std::collections::{BTreeMap, BTreeSet};

/// How many entries are looked at, for all captures of one analysis together.
const MAX_CANDIDATES: usize = 64;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ContextPlan {
    pub context: Vec<DiagnosticCaptureRef>,
    pub catalogs: Vec<String>,
    pub points: Vec<points::FrozenPoint>,
    pub issues: Vec<SynthesisContextIssue>,
    pub recorded_at: String,
}
impl ContextPlan {
    fn validate(&self) -> Result<()> {
        let mut identities = BTreeSet::new();
        let mut selected_keys = BTreeSet::new();
        if self.context.len() > MAX_SYNTHESIS_CONTEXT_CAPTURES
            || self.issues.len() > MAX_SYNTHESIS_CONTEXT_ISSUES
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
                | SynthesisContextIssue::CatalogOverLimit { capture } => !capture.is_valid(),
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
    let bytes = crate::collector::durable_fs::json_bytes(plan, MAX_SYNTHESIS_PLAN_BYTES)
        .map_err(|_| locate_error!(storage()))?;
    String::from_utf8(bytes).map_err(|_| locate_error!(integrity()))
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

/// Structural enumeration is Core-owned. Every retained row link is independently checked against the
/// canonical body at its original stream ordinal; an unavailable original is an explicit context gap.
struct ReferencedTargets<'a> {
    values: Vec<DiagnosticAncestryTarget<'a>>,
    limited: bool,
}
fn references(capture: &SynthesisCapture) -> Result<ReferencedTargets<'_>> {
    let mut references = Vec::new();
    for row in capture.records() {
        let TelemetryRecord::Operational(sample) = &row.record else { continue };
        let culprit_core::ObservationBody::DiagnosticRevision(revision) = &sample.body else { continue };
        for reference in revision.referenced_evidence()? {
            if references.len() >= culprit_protocol::MAX_DIAGNOSTIC_ANCESTRY_LINKS {
                return Ok(ReferencedTargets { values: references, limited: true });
            }
            references.push(reference.target);
        }
    }
    Ok(ReferencedTargets { values: references, limited: false })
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
    known: BTreeMap<String, DiagnosticCaptureRef>,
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
    fn register_reference(&mut self, reference: &DiagnosticCaptureRef) -> Result<bool> {
        let id = &reference.capture.observation_id;
        if let Some(previous) = self.known.get(id) {
            if previous != reference {
                return Err(locate_error!(integrity()));
            }
            return Ok(false);
        }
        if self.context.len() >= MAX_SYNTHESIS_CONTEXT_CAPTURES || self.known.len() > MAX_SYNTHESIS_CONTEXT_CAPTURES * 2
        {
            self.issue(SynthesisContextIssue::ContextLimit);
            return Ok(false);
        }
        self.known.insert(id.clone(), reference.clone());
        Ok(true)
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
            known: [(primary.original().capture.observation_id.clone(), primary.original().clone())].into(),
            catalogs: vec![],
            points: vec![],
        };
        let primary_references = references(&primary)?;
        if primary_references.limited {
            selection.issue(SynthesisContextIssue::ContextLimit);
        }
        let mut pending = primary_references.values.into_iter().map(owned_target).collect::<Vec<_>>();
        let mut scanned = 0;
        // Each capture is decoded once. Its direct closed ancestry may add at most the named context allowance.
        while scanned < pending.len() {
            read.check()?;
            let reference = pending[scanned].capture();
            scanned += 1;
            if !selection.register_reference(&reference)? {
                continue;
            }
            match self.journal.with_conn(|conn| availability(conn, &reference))? {
                Availability::Missing => {
                    selection.issue(SynthesisContextIssue::MissingLocalOriginal { capture: reference });
                    continue;
                }
                Availability::Unavailable => {
                    selection.issue(SynthesisContextIssue::UnavailableOriginal { capture: reference });
                    continue;
                }
                Availability::Ready => (),
            }
            read.select_synthesis_reference(reference)?;
            let capture = self.synthesis_capture(read)?;
            if capture.source().observation.collection() == TelemetryCollection::DerivedDiagnosis {
                return Err(locate_error!(integrity()));
            }
            let found = references(&capture)?;
            if found.limited {
                selection.issue(SynthesisContextIssue::ContextLimit);
            }
            for reference in found.values {
                if pending.len() >= culprit_protocol::MAX_DIAGNOSTIC_ANCESTRY_LINKS {
                    selection.issue(SynthesisContextIssue::ContextLimit);
                    break;
                }
                pending.push(owned_target(reference));
            }
            selection.context.push(capture);
        }
        validate_row_links(&primary, &selection.context, &pending)?;
        admit_originals(std::iter::once(&primary).chain(&selection.context), read, roster)?;
        // Catalogs accompany native originals, never the local diagnostic capture's later synthesis clock.
        let anchors = std::iter::once(&primary)
            .chain(&selection.context)
            .filter(|capture| !matches!(capture.source().observation, SourceObservation::Diagnostics(_)))
            .collect::<Vec<_>>();
        let exact_ancestry = selection.context.len();
        let mut hints = Vec::new();
        let (mut unqualified, mut dropped) = (false, false);
        let mut point_hints = Vec::new();
        let mut point_issues = Vec::new();
        for anchor in anchors {
            read.check()?;
            let admitted = self.admit_original(anchor, roster)?;
            let points = self.journal.with_conn(|conn| points::select(conn, anchor, admitted))?;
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
        // Only an incident says what the machines had left. An analysis of one capture has nothing to say it beside.
        let machines = if matches!(primary.source().observation, SourceObservation::Diagnostics(_)) {
            self.journal.with_conn(|conn| points::machines::select(conn, &primary, &selection.context))?
        } else {
            Vec::new()
        };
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
            if !selection.register_reference(&hint.capture)? {
                continue;
            }
            if !matches!(self.journal.with_conn(|conn| availability(conn, &hint.capture))?, Availability::Ready) {
                selection.issue(SynthesisContextIssue::UnavailableOriginal { capture: hint.capture });
                continue;
            }
            // The newest version comes first. An older one that fits must not pass for the one that didn't.
            if matches!(kind, RetainedContextKind::Catalog)
                && (left_out.iter().any(|newer| newer.same_catalog(&hint)) || !self.has_room_for(read, &hint)?)
            {
                selection.issue(SynthesisContextIssue::CatalogOverLimit { capture: hint.capture.clone() });
                has_catalog |= !catalog::holds_statements(&hint.source);
                left_out.push(hint);
                continue;
            }
            if matches!(kind, RetainedContextKind::Machines(_)) && !self.has_room_for(read, &hint)? {
                selection.issue(SynthesisContextIssue::ContextLimit);
                continue;
            }
            read.select_synthesis_reference(hint.capture.clone())?;
            let capture = self.synthesis_capture(read)?;
            if !hint.matches(&capture) {
                return Err(locate_error!(integrity()));
            }
            match kind {
                RetainedContextKind::Catalog => {
                    has_catalog |= !catalog::holds_statements(&hint.source);
                    selection.catalogs.push(capture.original().key()?);
                }
                RetainedContextKind::NativePoint(binding) | RetainedContextKind::Machines(binding) => {
                    selection.points.push(binding);
                }
            }
            selection.context.push(capture);
        }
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
            recorded_at: canonical_time(&culprit_collector::clock::now().to_rfc3339())?,
        };
        plan.validate()?;
        let input = SynthesisInput::new_with_context_issues(
            primary,
            selection.context,
            plan.recorded_at.clone(),
            plan.issues.clone(),
        )?;
        admit_originals(input.context()[exact_ancestry..].iter(), read, roster)?;
        Ok((input, plan))
    }

    pub(super) fn replay_synthesis_plan(
        &mut self,
        primary: SynthesisCapture,
        plan: &ContextPlan,
        read: &mut CompletedCaptureRead,
        roster: Option<&Roster>,
    ) -> Result<SynthesisInput> {
        plan.validate()?;
        let mut context = Vec::with_capacity(plan.context.len());
        for reference in &plan.context {
            read.select_synthesis_reference(reference.clone())?;
            context.push(self.synthesis_capture(read)?);
        }
        let references = std::iter::once(&primary)
            .chain(&context)
            .map(references)
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flat_map(|found| found.values)
            .map(owned_target)
            .collect::<Vec<_>>();
        validate_row_links(&primary, &context, &references)?;
        for capture in &context {
            let key = capture.original().key()?;
            let point = plan.points.iter().find(|point| point.point == key);
            let linked = references.iter().any(|reference| reference.capture() == *capture.original());
            if !linked && !plan.catalogs.contains(&key) && point.is_none() {
                return Err(locate_error!(integrity()));
            }
            if plan.catalogs.contains(&key) {
                let policy = catalog_policy(self.admit_original(capture, roster)?);
                if !std::iter::once(&primary).chain(&context).any(|anchor| {
                    anchor.original() != capture.original()
                        && !matches!(anchor.source().observation, SourceObservation::Diagnostics(_))
                        && catalog::matches_anchor(capture, anchor, &policy)
                }) {
                    return Err(locate_error!(integrity()));
                }
            }
            if let Some(point) = point {
                let anchor = frozen_anchor(point, &primary, &context)?;
                if !point.matches_structure(capture, anchor)? {
                    return Err(locate_error!(integrity()));
                }
            }
        }
        let input =
            SynthesisInput::new_with_context_issues(primary, context, plan.recorded_at.clone(), plan.issues.clone())?;
        admit_originals(input.captures(), read, roster)?;
        for point in &plan.points {
            let anchor = frozen_anchor(point, input.primary(), input.context())?;
            if !point.matches_native_purpose(anchor, self.admit_original(anchor, roster)?)? {
                return Err(locate_error!(integrity()));
            }
        }
        Ok(input)
    }

    fn has_room_for(&self, read: &CompletedCaptureRead, catalog: &heads::Hint) -> Result<bool> {
        let id = &catalog.capture.capture.observation_id;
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

fn admit_originals<'a>(
    originals: impl Iterator<Item = &'a SynthesisCapture> + Clone,
    read: &CompletedCaptureRead,
    roster: Option<&Roster>,
) -> Result<()> {
    read.check()?;
    if let Some(roster) = roster {
        use culprit_evidence::original_projection::{admit_records_in, validate_native_records};
        for original in originals.clone() {
            read.check()?;
            validate_native_records(original.source(), original.records())?;
        }
        for original in originals {
            read.check()?;
            admit_records_in(original.source(), original.records(), roster)?;
        }
    }
    Ok(())
}

fn frozen_anchor<'a>(
    point: &points::FrozenPoint,
    primary: &'a SynthesisCapture,
    context: &'a [SynthesisCapture],
) -> Result<&'a SynthesisCapture> {
    std::iter::once(primary)
        .chain(context)
        .find(|capture| capture.original() == &point.anchor)
        .ok_or_else(|| locate_error!(integrity()))
}

enum RequiredTarget {
    Capture(DiagnosticCaptureRef),
    Row(Box<DiagnosticEvidenceRef>),
}
impl RequiredTarget {
    fn capture(&self) -> DiagnosticCaptureRef {
        match self {
            Self::Capture(capture) => capture.clone(),
            Self::Row(row) => row.capture_ref(),
        }
    }
}
fn owned_target(reference: DiagnosticAncestryTarget<'_>) -> RequiredTarget {
    match reference {
        DiagnosticAncestryTarget::Capture(capture) => RequiredTarget::Capture(capture.clone()),
        DiagnosticAncestryTarget::Record(row) => RequiredTarget::Row(Box::new(row.clone())),
    }
}
fn validate_row_links(
    primary: &SynthesisCapture,
    context: &[SynthesisCapture],
    required: &[RequiredTarget],
) -> Result<()> {
    let mut authenticated = BTreeSet::new();
    for capture in std::iter::once(primary).chain(context) {
        for reference in capture.row_references() {
            authenticated.insert(reference?.proof()?);
        }
    }
    for target in required {
        let RequiredTarget::Row(row) = target else { continue };
        if std::iter::once(primary).chain(context).any(|capture| capture.original() == &row.capture_ref())
            && !authenticated.contains(&row.proof()?)
        {
            return Err(locate_error!(integrity()));
        }
    }
    Ok(())
}
