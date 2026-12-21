//! Live scan coverage and optional evidence come from the same source declaration.

use culprit_protocol::scan_sources::{OptionalSources, ScanSources};

pub trait NativeScan: Send + Sync {
    /// The same declaration accounts for the live scan and archived coverage.
    fn sources(&self) -> &'static ScanSources<&'static [&'static str]>;

    fn opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        opt_in.sources(&self.sources().optional)
    }

    /// Whether the engine's typed snapshot evidence accounts for this request without a top-level source outcome.
    fn has_evidence(&self, _opt_in: crate::SnapshotOptIn, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }
}

impl NativeScan for super::Portable {
    fn sources(&self) -> &'static ScanSources<&'static [&'static str]> {
        &ScanSources { archive: &[], retained_plans: None, optional: OptionalSources::NONE }
    }
}
