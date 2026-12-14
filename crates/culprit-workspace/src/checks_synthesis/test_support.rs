//! One controlled plugin check serves both authenticated intake adapters.

use super::*;
use culprit_core::SnapshotDraft;
use culprit_model::finding::Finding as PortableFinding;
use culprit_model::{
    Severity,
    finding::{Actionability, Category, CheckInfo, Confidence, Impact, Subject, SubjectKind, VerificationBasis},
};

const CAPTURE_CHECK: &str = "controlled-capture";

pub(super) struct CaptureFinding {
    pub many: bool,
}
impl Check for CaptureFinding {
    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        CheckInfo {
            id: culprit_model::CheckId::parse(CAPTURE_CHECK).expect("declared check ID"),
            title: "Controlled capture".into(),
            category: Category::Queries,
            engines: engines.where_supported(|_| true),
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
        (0..if self.many { 150 } else { 1 })
            .map(|number| Finding {
                base: PortableFinding {
                    id: culprit_model::FindingId::new(&check, &number.to_string()).expect("fixture finding ID"),
                    check: check.clone(),
                    category: Category::Queries,
                    severity: Severity::Low,
                    actionability: Actionability::Information,
                    confidence: Confidence::High,
                    title: "Selected capture analyzed".into(),
                    summary: if self.many {
                        "bounded output ".repeat(10_000)
                    } else {
                        "Selected original evaluated".into()
                    },
                    subject: Subject { kind: SubjectKind::Database, name: "Selected database".into() },
                    impact: Impact::default(),
                    metrics: vec![],
                    queries: vec![],
                    fix: None,
                    verify: vec!["Compare originals".into()],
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
