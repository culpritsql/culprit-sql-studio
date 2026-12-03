//! One boundary for replaying a report without turning its prepared view into collected evidence.

use std::sync::Arc;

use culprit_core::{
    AnalysisOrigin, BaselineReference, ChangeEvent, Check, CollectionProvenance, ComponentVersion, Report, Snapshot,
};

pub(crate) struct Input {
    pub snapshot: Box<Snapshot>,
    pub collected: Option<Box<Snapshot>>,
    pub recorded_changes: Vec<ChangeEvent>,
    pub collection: Option<CollectionProvenance>,
    pub origin: AnalysisOrigin,
    pub baselines: Vec<BaselineReference>,
    last_analyzer: Option<ComponentVersion>,
    previous_analyzer: Option<ComponentVersion>,
}

impl From<Box<Snapshot>> for Input {
    fn from(snapshot: Box<Snapshot>) -> Self {
        Self {
            snapshot,
            collected: None,
            recorded_changes: Vec::new(),
            collection: None,
            origin: AnalysisOrigin::Snapshot,
            baselines: Vec::new(),
            last_analyzer: None,
            previous_analyzer: None,
        }
    }
}

impl From<Snapshot> for Input {
    fn from(snapshot: Snapshot) -> Self {
        Self::from(Box::new(snapshot))
    }
}

impl From<Report> for Input {
    fn from(report: Report) -> Self {
        let Report { snapshot, evidence, provenance, .. } = report;
        let input = match evidence {
            Some(evidence) => Self::retained(evidence),
            None => Self::prepared(Box::new(snapshot)),
        };
        input.with_provenance(provenance)
    }
}

impl Input {
    pub(crate) fn retained(evidence: culprit_core::ReportEvidence) -> Self {
        let mut input = Self::from(evidence.input);
        input.collected = evidence.collected;
        input.recorded_changes = evidence.recorded_changes;
        input.origin = AnalysisOrigin::RetainedInput;
        input
    }

    pub(crate) fn prepared(snapshot: Box<Snapshot>) -> Self {
        let mut input = Self::from(snapshot);
        input.origin = AnalysisOrigin::PreparedReport;
        input
    }

    pub(crate) fn with_provenance(mut self, provenance: Option<culprit_core::AnalysisProvenance>) -> Self {
        if let Some(p) = provenance {
            self.collection = p.collection;
            self.last_analyzer = Some(p.analyzer);
            self.previous_analyzer = p.previous_analyzer;
            self.baselines = p.baselines;
        }
        self
    }
}

pub(crate) fn reread(input: Input, extra: &[Arc<dyn Check>]) -> Report {
    run(input, extra)
}

pub(crate) fn admitted(
    input: Input,
    extra: &[Arc<dyn Check>],
    roster: &culprit_core::Roster,
    engine: culprit_core::ResolvedEngine,
) -> culprit_core::Result<Report> {
    if let Some(collected) = &input.collected {
        crate::reporting::resolve_snapshot(collected, roster)?;
    }
    run_with(input, |snapshot| culprit_checks::analyze_admitted(snapshot, extra, roster, engine))
}

pub(crate) fn shared(input: Input, extra: &[Arc<dyn Check>]) -> Report {
    let redacted = culprit_core::redact::redact_snapshot(&input.snapshot);
    run(share_input(input, redacted), extra)
}

pub(crate) fn shared_in(
    input: Input,
    extra: &[Arc<dyn Check>],
    roster: &culprit_core::Roster,
    engine: culprit_core::ResolvedEngine,
) -> culprit_core::Result<Report> {
    crate::reporting::require_plan_owners(&input.snapshot, roster)?;
    let snapshot = culprit_core::ResolvedSnapshot::open(&input.snapshot, roster, engine)?;
    let redacted = culprit_core::redact::redact_snapshot_in(&snapshot)?;
    admitted(share_input(input, redacted), extra, roster, engine)
}

fn share_input(mut input: Input, redacted: Snapshot) -> Input {
    // Retaining the unredacted collection would bypass the redaction boundary.
    *input.snapshot = redacted;
    input.collected = None;
    input.recorded_changes.clear();
    for reference in &mut input.baselines {
        culprit_core::redact::redact_baseline(reference);
    }
    input
}

impl Input {
    pub(crate) fn collected(
        snapshot: Snapshot,
        collected: Snapshot,
        collection: CollectionProvenance,
        recorded_changes: Vec<ChangeEvent>,
        history_inputs: Vec<BaselineReference>,
    ) -> Self {
        let mut input = Self::from(snapshot);
        input.collected = Some(Box::new(collected));
        input.collection = Some(collection);
        input.recorded_changes = recorded_changes;
        input.origin = AnalysisOrigin::Collected;
        input.baselines = history_inputs;
        input
    }
}

fn run(input: Input, extra: &[Arc<dyn Check>]) -> Report {
    run_with(input, |snapshot| Ok(culprit_checks::analyze_with(snapshot, extra)))
        .expect("legacy analysis has no admission to invalidate")
}

fn run_with(
    input: Input,
    analyze: impl FnOnce(Snapshot) -> culprit_core::Result<Report>,
) -> culprit_core::Result<Report> {
    let mut report = analyze(*input.snapshot)?;
    if let Some(p) = &mut report.provenance {
        p.origin = input.origin;
        p.collection = input.collection;
        // Replaying twice with the same build does not erase the last different analyzer or grow a version chain.
        p.previous_analyzer = if input.last_analyzer.as_ref() == Some(&p.analyzer) {
            input.previous_analyzer
        } else {
            input.last_analyzer
        };
        // Numeric baselines and workload history are rebuilt from the actual input. Index-age evidence belongs to
        // the engine's historical events, retained separately because checks consume the dates they established.
        for reference in input.baselines.into_iter().filter(|r| r.purpose == culprit_core::BaselinePurpose::IndexAge) {
            if !p.baselines.contains(&reference) {
                p.baselines.push(reference);
            }
        }
    }
    if let Some(e) = &mut report.evidence {
        e.collected = input.collected;
        e.recorded_changes = input.recorded_changes;
    }
    Ok(report)
}
