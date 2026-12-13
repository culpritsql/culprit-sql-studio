//! Shared facts from one checked native activity frame. Views borrow the original participant index
//! and its receipt map so every relationship has the same session-generation authority.
use culprit_model::ActivityKey;
use culprit_protocol::{
    ActivitySnapshotDescription, DiagnosticEvidenceRef, NativeReadContext, activity::ActivityIndex,
};
use std::collections::BTreeMap;

pub struct ActivityRead<'frame, 'source, Row> {
    pub source: &'source str,
    pub native: &'source ActivitySnapshotDescription,
    pub context: NativeReadContext,
    pub qualified: bool,
    pub read_complete: bool,
    pub index: &'frame ActivityIndex<'source, Row>,
    pub references: &'frame BTreeMap<ActivityKey, &'source DiagnosticEvidenceRef>,
}

impl<Row: culprit_protocol::activity::ActivityFrameEntry> ActivityRead<'_, '_, Row> {
    /// Read gaps qualify the available population without replacing a native refusal.
    pub fn outcome(&self) -> culprit_model::Result<culprit_model::SourceOutcome> {
        culprit_model::coverage::read_outcome(&self.native.coverage, self.index.by_key().len(), self.read_complete)
    }
}
