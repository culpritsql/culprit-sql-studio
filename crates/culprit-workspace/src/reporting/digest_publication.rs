//! A digest compares private finding keys but publishes only the selectors a reader may use.
//! Keep raw keys through grouping, advisor linkage, and detail lookup. Translate once at publication.

use crate::presentation::{
    disclosure::digest_advice,
    mask::{IdentityMasker, mask_finding_id_for_redaction, unique_finding_match},
};
use culprit_core::{Digest, DigestFinding, Report};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::{
    ResolvedEngine,
    error::{Error, Result},
    t,
};
use std::collections::{BTreeMap, BTreeSet};

fn invalid() -> Error {
    Error::invalid(t!("collection.invalid_source"))
}

/// An earlier digest can identify an existing private subject only by a matching scoped token.
/// Repeated placeholders have no identity, even when both scans happen to assign the same ordinal.
pub(super) fn resolve_prior_ids(
    previous: &mut Digest,
    report: &Report,
    published: &culprit_core::SnapshotDraft,
    keyed: Option<&IdentityMasker<'_>>,
) -> Result<()> {
    let Some(masker) = keyed else {
        previous.identity = None;
        return Ok(());
    };
    if !previous.comparison(published).allows_comparison() {
        return Ok(());
    }
    let mut resolved = BTreeSet::new();
    for row in &mut previous.findings {
        let eligible = report.findings.iter().filter(|f| f.check.as_str() == row.check);
        if let Some((_, current)) = unique_finding_match(eligible, &row.id, false, masker) {
            row.id = current.id.to_string();
        } else if report.findings.iter().any(|f| f.id == row.id.as_str()) {
            // A submitted raw subject or mismatched check must never join a current finding.
            return Err(invalid());
        }
        if !resolved.insert(row.id.as_str()) {
            return Err(invalid());
        }
    }
    Ok(())
}

struct PublicIds<'a>(BTreeMap<&'a str, String>);

impl<'a> PublicIds<'a> {
    fn for_report(report: &'a Report, keyed: Option<&IdentityMasker<'_>>) -> Self {
        let local;
        let masker = match keyed {
            Some(masker) => masker,
            None => {
                local = IdentityMasker::unstamped().with_findings(&report.findings);
                &local
            }
        };
        Self(
            report
                .findings
                .iter()
                .map(|finding| (finding.id.as_str(), mask_finding_id_for_redaction(finding, masker)))
                .collect(),
        )
    }

    fn publish_id(&self, id: &mut String) -> Result<()> {
        *id = self.0.get(id.as_str()).cloned().ok_or_else(invalid)?;
        Ok(())
    }

    fn rows(&self, rows: &mut [DigestFinding]) -> Result<()> {
        rows.iter_mut().try_for_each(|row| self.publish_id(&mut row.id))
    }

    fn link(&self, finding: &mut Option<String>) {
        *finding = finding.as_deref().and_then(|id| self.0.get(id)).cloned();
    }
}

pub(super) fn project(
    digest: &mut Digest,
    report: &Report,
    owner: ResolvedEngine,
    keyed: Option<&IdentityMasker<'_>>,
    previous: Option<&Report>,
) -> Result<()> {
    let ids = PublicIds::for_report(report, keyed);
    ids.rows(&mut digest.findings)?;
    ids.rows(&mut digest.top)?;
    if let Some(changes) = &mut digest.since {
        ids.rows(&mut changes.new)?;
        ids.rows(&mut changes.worse)?;
        ids.rows(&mut changes.again)?;
        // Fixed rows from an imported digest use local check labels in digest_baseline.
        if let Some(previous) = previous {
            PublicIds::for_report(previous, keyed).rows(&mut changes.fixed)?;
        }
    }
    for query in &mut digest.top_queries {
        for id in &mut query.findings {
            ids.publish_id(id)?;
        }
    }
    if let Some(advice) = &mut digest.index_advice {
        digest_advice(advice, SqlDisclosure::redacted(owner))?;
        for create in &mut advice.create {
            ids.link(&mut create.finding);
        }
        for drop in &mut advice.drop {
            ids.link(&mut drop.finding);
        }
    }
    Ok(())
}
