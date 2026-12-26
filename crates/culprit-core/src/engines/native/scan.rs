//! Live scan coverage and optional evidence come from the same source declaration.

use culprit_protocol::scan_sources::{OptionalSources, ScanSources};

pub trait NativeScan: Send + Sync {
    /// The same declaration accounts for the live scan and archived coverage.
    fn sources(&self) -> &'static ScanSources;

    fn opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        opt_in.sources(&self.sources().optional)
    }

    /// Whether the engine's typed snapshot evidence accounts for this request without a top-level source outcome.
    fn has_evidence(&self, _opt_in: crate::SnapshotOptIn, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }
}

impl dyn NativeScan {
    /// What each built-in engine declares.
    pub(crate) fn every_engine() -> impl Iterator<Item = &'static ScanSources> {
        super::registry::builtin().entries().map(|owner| owner.spec.scan().sources())
    }
}

impl NativeScan for super::Portable {
    fn sources(&self) -> &'static ScanSources {
        &ScanSources {
            described: &[],
            archive: &[],
            others: &[],
            retained_plans: None,
            query_history: None,
            optional: OptionalSources::NONE,
            in_app: &[],
        }
    }
}
