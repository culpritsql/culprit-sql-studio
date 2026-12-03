//! One boundary for replaying a report without turning its prepared view into collected evidence.

use std::sync::Arc;

use culprit_core::{
    AnalysisOrigin, BaselineReference, ChangeEvent, Check, CollectionProvenance, ComponentVersion, Report, Snapshot,
};

pub(crate) struct Input {
    pub snapshot: Box<Snapshot>,
    pub retained: RetainedReplay,
    pub origin: AnalysisOrigin,
    last_analyzer: Option<ComponentVersion>,
    previous_analyzer: Option<ComponentVersion>,
}

#[derive(Default)]
pub(crate) struct RetainedReplay {
    pub collected: Option<Box<Snapshot>>,
    recorded_changes: Vec<ChangeEvent>,
    collection: Option<CollectionProvenance>,
    baselines: Vec<BaselineReference>,
}

impl RetainedReplay {
    fn admit(&self, roster: &culprit_core::Roster, engine: culprit_core::ResolvedEngine) -> culprit_core::Result<()> {
        if let Some(collected) = &self.collected {
            culprit_core::ResolvedSnapshot::open(collected, roster, engine)?;
        }
        roster.admit_value(&(&self.collection, &self.baselines, &self.recorded_changes))?;
        Ok(())
    }

    fn attach(self, report: &mut Report) {
        if let Some(provenance) = &mut report.provenance {
            provenance.collection = self.collection;
            // Index-age evidence comes from historical events. The pipeline rebuilds other baselines from the input.
            for reference in self.baselines.into_iter().filter(|r| r.purpose == culprit_core::BaselinePurpose::IndexAge)
            {
                if !provenance.baselines.contains(&reference) {
                    provenance.baselines.push(reference);
                }
            }
        }
        if let Some(evidence) = &mut report.evidence {
            evidence.collected = self.collected;
            evidence.recorded_changes = self.recorded_changes;
        }
    }
}

impl From<Box<Snapshot>> for Input {
    fn from(snapshot: Box<Snapshot>) -> Self {
        Self {
            snapshot,
            retained: RetainedReplay::default(),
            origin: AnalysisOrigin::Snapshot,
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
        input.retained.collected = evidence.collected;
        input.retained.recorded_changes = evidence.recorded_changes;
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
            self.retained.collection = p.collection;
            self.last_analyzer = Some(p.analyzer);
            self.previous_analyzer = p.previous_analyzer;
            self.retained.baselines = p.baselines;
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
    input.retained.admit(roster, engine)?;
    run_with(input, |snapshot| culprit_checks::analyze_admitted(snapshot, extra, roster, engine), |_, _| Ok(()))
        .map(|(report, ())| report)
}

pub(crate) fn admitted_selection<T>(
    input: Input,
    extra: &[Arc<dyn Check>],
    roster: &culprit_core::Roster,
    engine: culprit_core::ResolvedEngine,
    select: impl FnOnce(crate::ReportSelection<'_>) -> culprit_core::Result<T>,
) -> culprit_core::Result<(Report, T)> {
    run_with(
        input,
        |snapshot| culprit_checks::analyze_admitted(snapshot, extra, roster, engine),
        |report, retained| {
            // A missing selection wins over retained evidence that cannot affect which finding or query is selected.
            let selected = select(crate::ReportSelection::new(report))?;
            retained.admit(roster, engine)?;
            Ok(selected)
        },
    )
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
    input.retained.collected = None;
    input.retained.recorded_changes.clear();
    for reference in &mut input.retained.baselines {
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
        input.retained.collected = Some(Box::new(collected));
        input.retained.collection = Some(collection);
        input.retained.recorded_changes = recorded_changes;
        input.origin = AnalysisOrigin::Collected;
        input.retained.baselines = history_inputs;
        input
    }
}

fn run(input: Input, extra: &[Arc<dyn Check>]) -> Report {
    run_with(input, |snapshot| Ok(culprit_checks::analyze_with(snapshot, extra)), |_, _| Ok(()))
        .expect("legacy analysis has no admission to invalidate")
        .0
}

fn run_with<T>(
    input: Input,
    analyze: impl FnOnce(Snapshot) -> culprit_core::Result<Report>,
    before_attach: impl FnOnce(&Report, &RetainedReplay) -> culprit_core::Result<T>,
) -> culprit_core::Result<(Report, T)> {
    let mut report = analyze(*input.snapshot)?;
    if let Some(p) = &mut report.provenance {
        p.origin = input.origin;
        // Replaying twice with the same build does not erase the last different analyzer or grow a version chain.
        p.previous_analyzer = if input.last_analyzer.as_ref() == Some(&p.analyzer) {
            input.previous_analyzer
        } else {
            input.last_analyzer
        };
    }
    let selected = before_attach(&report, &input.retained)?;
    input.retained.attach(&mut report);
    Ok((report, selected))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{BaselinePurpose, Engine, Roster, ScanReference};

    #[test]
    fn admitted_replay_refuses_an_excluded_baseline_outside_both_snapshots() {
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/sqlite-demo.json")).unwrap();
        let roster = Roster::new([Engine::Sqlite]).unwrap();
        let engine = roster.require(&Engine::Sqlite).unwrap();
        let baseline = BaselineReference {
            purpose: BaselinePurpose::IndexAge,
            scan: ScanReference::of(&snapshot),
            measurement: None,
        };
        let mut input = Input::from(snapshot.clone());
        input.retained.collected = Some(Box::new(snapshot.clone()));
        input.retained.baselines.push(baseline.clone());
        let report = admitted(input, &[], &roster, engine).unwrap();
        assert!(report.provenance.unwrap().baselines.contains(&baseline));

        let mut input = Input::from(snapshot.clone());
        input.retained.collected = Some(Box::new(snapshot));
        let mut excluded = baseline;
        excluded.scan.database =
            Some(culprit_core::DatabaseIdentity::server(Engine::Mysql, "shop", "fixture.test", 3306, None));
        input.retained.baselines.push(excluded);
        let Err(error) = admitted(input, &[], &roster, engine) else {
            panic!("excluded replay baseline must refuse");
        };
        assert_eq!(error.hint.as_deref(), Some("mysql"));
    }

    #[test]
    fn admitted_replay_rejects_collected_evidence_owned_by_another_engine() {
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/sqlite-demo.json")).unwrap();
        let collected: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mysql-demo.json")).unwrap();
        let roster = culprit_core::builtin_roster();
        let engine = roster.require(&Engine::Sqlite).unwrap();
        let mut input = Input::from(snapshot);
        input.retained.collected = Some(Box::new(collected));
        let Err(error) = admitted(input, &[], &roster, engine) else {
            panic!("the collected copy must share the replay owner");
        };
        assert_eq!(error.message, culprit_core::t!("collection.invalid_source"));
        assert!(error.hint.is_none());
    }

    #[test]
    fn admitted_replay_checks_native_owners_in_recorded_changes() {
        use culprit_core::{
            EventKind, EventSource, JobAcquisitionReference, JobExecutionEvent, JobExecutionIdentity,
            JobExecutionReference, JobExecutionStatus,
        };

        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/sqlite-demo.json")).unwrap();
        let roster = Roster::new([Engine::Sqlite]).unwrap();
        let engine = roster.require(&Engine::Sqlite).unwrap();
        let at = "2026-11-01T10:00:00Z";
        let mut change = ChangeEvent::new(EventKind::JobExecution, EventSource::Database, "refresh", at, "Refresh");
        change.job_execution = Some(JobExecutionEvent {
            reference: JobExecutionReference {
                acquisition: JobAcquisitionReference {
                    target_id: "a".repeat(64),
                    member_id: None,
                    process_generation: None,
                    namespace: "b".repeat(64),
                    observed_from: at.into(),
                    observed_until: "2026-11-01T10:01:00Z".into(),
                },
                source: "fixture-jobs".into(),
                observation_key: "c".repeat(64),
                native: JobExecutionIdentity::MssqlAgentHistory {
                    job_id: "refresh".into(),
                    history_id: "12".into(),
                    step_id: "0".into(),
                    run_date: "20261101".into(),
                    run_time: "100000".into(),
                },
            },
            status: JobExecutionStatus::Succeeded,
        });
        let mut input = Input::from(snapshot);
        input.retained.recorded_changes.push(change);
        let Err(error) = admitted(input, &[], &roster, engine) else {
            panic!("excluded native job history must refuse");
        };
        assert_eq!(error.hint.as_deref(), Some("mssql"));
    }
}
