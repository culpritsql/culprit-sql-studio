//! Resolve verification selectors against both admitted scans, then publish their original aliases.

use crate::presentation::mask::{IdentityMasker, mask_finding_id_for_redaction, unique_finding_match};
use culprit_core::Report;
use culprit_model::Engine;
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::i18n::ReportText;
use culprit_model::redact::public;
use culprit_model::reports::verification::{Verification, VerifiedFinding, VerifyStatus};
use std::collections::BTreeMap;

pub struct VerificationIdentities {
    /// The engine of both scans, whose grammar tells the values in their sentences from the names.
    pub(super) owner: Engine,
    pub(super) finding_ids: BTreeMap<String, String>,
    pub(super) before_owned: bool,
    /// One of the two scans also holds a plan of another engine, which no grant for this one covers.
    pub(super) holds_another_engine: bool,
}

impl VerificationIdentities {
    pub(crate) fn resolve(
        owner: Engine,
        before: &Report,
        after: &Report,
        requested: &[String],
        allows_original: bool,
    ) -> (Self, Vec<String>) {
        let baseline = IdentityMasker::for_report(before);
        let current = IdentityMasker::for_report(after);
        let findings = before
            .findings
            .iter()
            .map(|finding| (finding, &baseline))
            .chain(after.findings.iter().map(|finding| (finding, &current)));
        let resolved = requested
            .iter()
            .map(|id| {
                unique_finding_match(findings.clone().map(|(finding, _)| finding), id)
                    .map(|(_, finding)| finding.id.to_string())
                    .unwrap_or_else(|| if allows_original { id.clone() } else { "[unknown]".to_owned() })
            })
            .collect();

        // Keep the baseline link for an existing finding. The fresh scan supplies links
        // only for new findings. It cannot confer ownership on an imported baseline.
        let mut finding_ids = BTreeMap::new();
        for (finding, masker) in findings {
            finding_ids.entry(finding.id.to_string()).or_insert_with(|| mask_finding_id_for_redaction(finding, masker));
        }
        let identities = Self {
            owner,
            finding_ids,
            before_owned: before.snapshot.redaction_stamps.is_some(),
            holds_another_engine: [before, after].into_iter().any(super::holds_another_engine),
        };
        (identities, resolved)
    }
}

/// One shared disclosure projection for [`Verification`] across MCP, CLI, and Markdown export.
pub fn verification(
    verification: &mut Verification,
    identities: Option<&VerificationIdentities>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    if policy.allows_original() && !identities.is_some_and(|scans| scans.holds_another_engine) {
        return;
    }
    redact_verification(verification, identities, masker);
}

/// Redact a [`Verification`] unconditionally (used by [`verification`] and redacted Markdown export). Without the scans
/// nothing says whose grammar the sentences follow, so they stay hidden.
pub fn redact_verification(
    verification: &mut Verification,
    identities: Option<&VerificationIdentities>,
    masker: &IdentityMasker<'_>,
) {
    use culprit_model::REDACTED_PLACEHOLDER;

    let opaque = |value: &mut String| {
        if !value.is_empty() {
            *value = "…".to_owned();
        }
    };
    let policy = identities.map(|scans| SqlDisclosure::redacted(scans.owner));
    let share = |text: &mut ReportText| {
        *text = match policy {
            Some(policy) => policy.report_text(text),
            None if text.is_empty() => return,
            None => ReportText::display_only("…"),
        };
    };
    let Verification {
        connection,
        before_report_id,
        after_report_id,
        before_taken_at,
        after_taken_at,
        summary,
        findings,
        new_findings,
    } = verification;
    public(connection);
    if let Some(id) = before_report_id {
        if identities.is_some_and(|links| links.before_owned) {
            masker.mask_scan_id(id);
        } else {
            IdentityMasker::unstamped().mask_scan_id(id);
        }
    }
    if let Some(id) = after_report_id {
        masker.mask_scan_id(id);
    }
    let public_id = |id: &str| {
        identities.and_then(|links| links.finding_ids.get(id)).cloned().unwrap_or_else(|| "[unknown]".into())
    };
    for taken_at in [before_taken_at, after_taken_at] {
        if culprit_model::parse_utc_instant(taken_at).is_err() {
            opaque(taken_at);
        }
    }
    for finding in findings.iter_mut() {
        let VerifiedFinding { id, title, status, before, after, note } = finding;
        if *status == VerifyStatus::Unknown && before.is_none() && after.is_none() {
            // The title repeats what was asked for.
            *id = "[unknown]".into();
            *title = ReportText::display_only(REDACTED_PLACEHOLDER);
            note.iter_mut().for_each(share);
            continue;
        }
        *id = public_id(id);
        [Some(title), before.as_mut(), after.as_mut(), note.as_mut()].into_iter().flatten().for_each(share);
    }
    for finding in new_findings.iter_mut() {
        let VerifiedFinding { id, title, status, before, after, note } = finding;
        public(status);
        *id = public_id(id);
        [Some(title), before.as_mut(), after.as_mut(), note.as_mut()].into_iter().flatten().for_each(share);
    }
    *summary = culprit_model::reports::verification::summary(findings, new_findings.len());
}
