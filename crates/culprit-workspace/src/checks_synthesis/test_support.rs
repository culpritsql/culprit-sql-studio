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

pub(in crate::checks_synthesis) mod mssql_explanations {
    use culprit_core::evidence::NativeProjection;
    use culprit_core::retained_synthesis::checks_synthesis::explanations::Explanation;
    use culprit_evidence::original_projection::{
        admit_records_in,
        state::{CapturedRows, SnapshotEnvelope},
    };
    use culprit_model::{Engine, Result, Roster, error_detail::DeliveryProblem, locate_error};
    use culprit_mssql::request_work::{compiler::report as compiler, memory, page_waits::report::incident};

    fn operational_point<'a>(
        original: &'a NativeProjection<'a>,
        position: usize,
    ) -> Result<&'a culprit_core::Observation> {
        original
            .records()
            .get(position)
            .and_then(|row| row.row().record.operational())
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }

    pub fn request_memory(
        original: &NativeProjection<'_>,
        position: usize,
        owner: Engine,
        roster: &Roster,
    ) -> Result<Explanation> {
        let description = original.source();
        admit_records_in(description, original.records().iter().map(|record| record.row()), roster)?;
        let access = description.admitted_access(owner, roster)?;
        let (_, coverage) = description.sole_source()?;
        let entries = CapturedRows::<culprit_core::Observation>::verified_receipts(original)?;
        let point = operational_point(original, position)?;
        memory::incident::explain_recorded(
            description,
            &point.key,
            coverage,
            original.is_read_complete(),
            &entries,
            access,
        )
    }

    pub fn compilation(original: &NativeProjection<'_>, position: usize) -> Result<Explanation> {
        let point = operational_point(original, position)?;
        let (outcome, observations) =
            CapturedRows::<culprit_core::Observation>::verified_observations(original, &point.source)?;
        let context = original.source().snapshot_read_context()?;
        compiler::explain_recorded_point(
            point,
            &context,
            &observations,
            &outcome,
            &original.reference(position)?,
            culprit_checks::blocking::code_note,
        )
    }

    pub fn writers(original: &NativeProjection<'_>, position: usize, owner: Engine) -> Result<Explanation> {
        let input = CapturedRows::<culprit_core::Observation>::from_single_original(original)?;
        incident::recorded_writers(
            original.source(),
            input.focused_point(position)?,
            &input.outcome()?,
            owner,
            &original.reference(position)?,
        )
    }

    pub fn holders(original: &NativeProjection<'_>, position: usize) -> Result<Explanation> {
        let input = CapturedRows::<culprit_core::Observation>::from_single_original(original)?;
        incident::recorded_holders(
            original.source(),
            input.focused_point(position)?,
            &input.outcome()?,
            &original.reference(position)?,
        )
    }
}
