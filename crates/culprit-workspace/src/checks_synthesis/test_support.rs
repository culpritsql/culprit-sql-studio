//! One controlled plugin check serves both authenticated intake adapters.

use super::*;
use culprit_core::SnapshotDraft;
use culprit_model::finding::Finding as PortableFinding;
use culprit_model::{
    Severity,
    finding::{Actionability, Category, CheckInfo, Confidence, Impact, Subject, SubjectKind, VerificationBasis},
};

pub(super) const CAPTURE_CHECK: &str = "controlled-capture";

pub(super) struct CaptureFinding {
    /// It reports two that are each too large to be saved.
    pub too_large: bool,
}
impl Check for CaptureFinding {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        CheckInfo {
            id: culprit_model::CheckId::parse(CAPTURE_CHECK).expect("declared check ID"),
            title: "Controlled capture".into(),
            category: Category::Queries,
            engines: engines.ids(),
            requires: vec![],
            description: "Controlled source-free pipeline assertion".into(),
        }
    }
    fn run_in(
        &self,
        _: &SnapshotDraft,
        _engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        let check = culprit_model::CheckId::parse(CAPTURE_CHECK).expect("declared check ID");
        (0..if self.too_large { 2 } else { 1 })
            .map(|number| Finding {
                base: PortableFinding {
                    id: culprit_model::FindingId::new(&check, &number.to_string()).expect("fixture finding ID"),
                    check: check.clone(),
                    category: Category::Queries,
                    severity: Severity::Low,
                    actionability: Actionability::Information,
                    confidence: Confidence::High,
                    title: "Selected capture analyzed".into(),
                    summary: "Selected original evaluated".into(),
                    subject: Subject { kind: SubjectKind::Database, name: "Selected database".into() },
                    impact: Impact::default(),
                    metrics: vec![],
                    queries: vec![],
                    fix: None,
                    // The saved copy withholds an unknown check's words, so only their number can make it too large.
                    verify: vec!["Compare originals".into(); if self.too_large { 25_000 } else { 1 }],
                    verification_basis: VerificationBasis::Rescan,
                    caveats: vec![],
                    last_seen: None,
                    inactive: false,
                    facts: Default::default(),
                },
            })
            .collect()
    }
}

/// A check that reports whatever this makes of its one finding.
pub(super) struct Reports(pub fn(Finding) -> Vec<Finding>);
impl Check for Reports {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        CaptureFinding { too_large: false }.responsible()
    }

    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        CaptureFinding { too_large: false }.info_in(engines)
    }
    fn run_in(
        &self,
        snapshot: &SnapshotDraft,
        engine: culprit_model::engine_access::EngineAccess,
        plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        CaptureFinding { too_large: false }.run_in(snapshot, engine, plans).into_iter().flat_map(self.0).collect()
    }
}
