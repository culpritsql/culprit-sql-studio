//! Portable verification outcomes for two exact scans and the summary of the published selection.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    format,
    i18n::{Recording, ReportText},
    t,
};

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
    #[ts(as = "String")]
    pub title: ReportText,
    pub status: VerifyStatus,
    /// Impact in the earlier scan ("31% of database time"), when it was there.
    #[ts(as = "Option<String>")]
    pub before: Option<ReportText>,
    /// Impact in the new scan, when it is still there.
    #[ts(as = "Option<String>")]
    pub after: Option<ReportText>,
    /// What to make of it: why a fixed query can still show up, what couldn't be checked.
    #[ts(as = "Option<String>")]
    pub note: Option<ReportText>,
}

impl VerifiedFinding {
    fn texts(&mut self) -> impl Iterator<Item = &mut ReportText> {
        let Self { title, before, after, note, .. } = self;
        std::iter::once(title).chain([before, after, note].into_iter().flatten())
    }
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
    #[ts(as = "String")]
    pub summary: ReportText,
    pub findings: Vec<VerifiedFinding>,
    /// Findings only the new scan has (a new index that isn't used yet, a regression the change caused).
    pub new_findings: Vec<VerifiedFinding>,
}

impl Verification {
    /// Every sentence of the outcome.
    pub fn texts(&mut self) -> impl Iterator<Item = &mut ReportText> {
        let findings = self.findings.iter_mut().chain(&mut self.new_findings);
        std::iter::once(&mut self.summary).chain(findings.flat_map(VerifiedFinding::texts))
    }

    /// Take the recipe of each sentence from the same outcome worded during a recording.
    pub fn keep_recipes(&mut self, mut recorded: Self, recording: &Recording) {
        for (text, recorded) in self.texts().zip(recorded.texts()) {
            text.keep(recorded, recording);
        }
    }
}

pub fn summary(findings: &[VerifiedFinding], new: usize) -> ReportText {
    ReportText::worded(|| summary_words(findings, new))
}

fn summary_words(findings: &[VerifiedFinding], new: usize) -> String {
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
