//! Portable verification outcomes for two exact scans and the summary of the published selection.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{format, t};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum VerifyStatus {
    /// In the earlier scan, gone from the new one, and the check ran.
    Fixed,
    /// Still reported by the new scan.
    StillPresent,
    /// The check couldn't run in the new scan, or the id is in neither scan.
    Unknown,
    /// Only the new scan reports it.
    New,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct VerifiedFinding {
    pub id: String,
    pub title: String,
    pub status: VerifyStatus,
    /// Impact in the earlier scan ("31% of database time"), when it was there.
    pub before: Option<String>,
    /// Impact in the new scan, when it is still there.
    pub after: Option<String>,
    /// What to make of it: why a fixed query can still show up, what couldn't be checked.
    pub note: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Verification {
    pub connection: String,
    /// Exact saved inputs, when they have report IDs. Clients must not substitute a newer cache entry.
    pub before_report_id: Option<String>,
    pub after_report_id: Option<String>,
    pub before_taken_at: String,
    pub after_taken_at: String,
    /// One sentence: "2 of 3 fixed; 1 still present. 1 new finding."
    pub summary: String,
    pub findings: Vec<VerifiedFinding>,
    /// Findings only the new scan has (a new index that isn't used yet, a regression the change caused).
    pub new_findings: Vec<VerifiedFinding>,
}

pub fn summary(findings: &[VerifiedFinding], new: usize) -> String {
    let n = |s: VerifyStatus| findings.iter().filter(|f| f.status == s).count();
    let (fixed, still, unknown) = (n(VerifyStatus::Fixed), n(VerifyStatus::StillPresent), n(VerifyStatus::Unknown));
    let mut out = if findings.len() == 1 {
        match findings[0].status {
            VerifyStatus::Fixed => t!("model.verify.one_fixed"),
            VerifyStatus::StillPresent => t!("model.verify.one_still_present"),
            _ => t!("model.verify.one_unknown"),
        }
    } else {
        t!(
            "model.verify.several",
            fixed = fixed,
            total = format::digits(findings.len().to_string()),
            still = still,
            unknown = unknown
        )
    };
    if new > 0 {
        out.push(' ');
        out.push_str(&t!("model.verify.new_findings", n = new, count = format::digits(new.to_string())));
    }
    out
}
