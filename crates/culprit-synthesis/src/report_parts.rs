//! The union assembles these checked parts into its concrete report.
use culprit_check_kit::{Contributions, Scan};
use culprit_model::{GenericSection, Result, Roster, SnapshotBase, finding::Finding, roster};
pub use culprit_protocol::{ReportInput, ReportParts, assemble_report};

pub struct ScanReport {
    pub findings: Vec<Finding>,
    pub sections: Vec<GenericSection>,
}

pub(crate) fn open_scan<'a>(
    roster: &Roster,
    base: &'a SnapshotBase,
    contributions: &'a Contributions,
) -> Result<Scan<'a>> {
    let claims = roster::collect_claims(base)?;
    roster::collect_claims(contributions)?;
    Scan::check_origins(base, contributions)?;
    let owner = crate::retained_access::RetainedAccess::resolve(roster, &base.fields().server.engine)?.owner();
    roster::admit_claims(claims, |id| roster.resolve(id).map(drop))?;
    Scan::open(base, owner, contributions)
}

pub(crate) fn rank_findings(findings: &mut [Finding]) {
    findings.sort_by(|left, right| {
        left.actionability
            .cmp(&right.actionability)
            .then(left.inactive.cmp(&right.inactive))
            .then(right.severity.cmp(&left.severity))
            .then(right.impact.score.total_cmp(&left.impact.score))
    });
}
