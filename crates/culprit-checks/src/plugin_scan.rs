//! The pure analysis edge for a replay, remote receipt, or embedded check.

use culprit_check_kit::{Check, Contributions, Scan};
use culprit_model::{Result, Roster, SnapshotBase, finding::Finding, roster::collect_claims};

/// The host authenticates the original, reconstructs the base, and attaches only proven contributions.
pub fn open_scan<'s>(roster: &Roster, base: &'s SnapshotBase, contributions: &'s Contributions) -> Result<Scan<'s>> {
    // Preflight both typed inputs before any roster lookup. Scan checks each contribution's exact origin.
    let claims = collect_claims(base)?;
    collect_claims(contributions)?;
    Scan::check_origins(base, contributions)?;
    let owner = roster.require(&base.fields().server.engine)?;
    culprit_model::roster::admit_claims(claims, |id| roster.resolve(id).map(drop))?;
    Scan::open(base, owner, contributions)
}

/// A complete scan admitted against the roster that will validate each diagnosis.
/// Borrowing the scan keeps its base and contributions immutable for the whole run.
pub struct AdmittedScan<'s> {
    scan: &'s Scan<'s>,
    roster: &'s Roster,
}

impl<'s> AdmittedScan<'s> {
    pub fn open(scan: &'s Scan<'s>, roster: &'s Roster) -> Result<Self> {
        roster.admit_value(scan.base())?;
        let owner = roster.require(&scan.server().engine)?;
        if !std::ptr::eq(owner.spec(), scan.engine().spec()) {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        Ok(Self { scan, roster })
    }

    pub fn scan(&self) -> &'s Scan<'s> {
        self.scan
    }

    /// Check the owner before running foreign code and its findings before another check starts.
    pub fn evaluate(&self, check: &dyn Check) -> Result<Vec<Finding>> {
        if !check.declaration().applies(self.scan.engine()) {
            return Ok(Vec::new());
        }
        let returned = check.run(self.scan)?;
        self.roster.admit_value(&returned)?;
        Ok(returned)
    }
}

/// Run the composition's ordered registry for a portable scan. The first registration of each ID owns its slot.
pub fn analyze(scan: &Scan<'_>, roster: &Roster, checks: &[&dyn Check]) -> Result<Vec<Finding>> {
    let admitted = AdmittedScan::open(scan, roster)?;
    let mut findings = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for check in checks {
        if ids.insert(&check.declaration().id) {
            findings.extend(admitted.evaluate(*check)?);
        }
    }
    Ok(findings)
}

/// Order portable and concrete findings with the same stable comparison, after refinement.
pub fn rank_findings<Facts>(findings: &mut [culprit_model::finding::Finding<Facts>]) {
    rank_by(findings, |finding| finding);
}

/// Rank host records by the same portable evidence used by a standalone check.
pub fn rank_by<T, Facts>(findings: &mut [T], portable: impl Fn(&T) -> &Finding<Facts>) {
    findings.sort_by(|a, b| compare_findings(portable(a), portable(b)));
}

fn compare_findings<Facts>(
    a: &culprit_model::finding::Finding<Facts>,
    b: &culprit_model::finding::Finding<Facts>,
) -> std::cmp::Ordering {
    a.actionability
        .cmp(&b.actionability)
        .then(a.inactive.cmp(&b.inactive))
        .then(b.severity.cmp(&a.severity))
        .then(b.impact.score.total_cmp(&a.impact.score))
}
