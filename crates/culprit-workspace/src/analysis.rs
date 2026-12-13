//! One boundary for replaying a report without turning its prepared view into collected evidence.

#[cfg(test)]
use culprit_portable_roster::engine_ids;
use std::sync::Arc;

use culprit_core::{ChangeEvent, Check, Report, SnapshotDraft as Snapshot};
use culprit_model::{
    ComponentVersion, EngineRefusal, OwnerVisitor, OwnerWalkError,
    analysis_provenance::{AnalysisOrigin, CollectionProvenance},
    identity::{BaselinePurpose, BaselineReference},
    parse_utc_instant,
    time::ObservationBounds,
};

pub(crate) struct Input {
    pub snapshot: Box<Snapshot>,
    pub retained: RetainedReplay,
    pub origin: AnalysisOrigin,
    last_analyzer: Option<ComponentVersion>,
    previous_analyzer: Option<ComponentVersion>,
    // Workspace-only. Never passed to Core, persisted or carried across a detach.
    finding_ingress: Option<crate::redaction_ingress::RedactionIngress>,
}

#[derive(Default)]
pub(crate) struct RetainedReplay {
    pub collected: Option<Box<Snapshot>>,
    rejected_binding: bool,
    recorded_changes: Vec<ChangeEvent>,
    collection: Option<CollectionProvenance>,
    baselines: Vec<BaselineReference>,
}

impl RetainedReplay {
    fn validate_binding(&self, snapshot: &Snapshot) -> culprit_model::error::Result<()> {
        if self.rejected_binding
            || self
                .collected
                .as_deref()
                .is_some_and(|collected| !Acquisition::from(collected).matches(&Acquisition::from(snapshot)))
            || self.collection.as_ref().is_some_and(|collection| !collection_matches(collection, snapshot))
        {
            return Err(EngineRefusal::InvalidSource.into());
        }
        if let Some(collected) = &self.collected {
            OwnerVisitor::walk(collected, &mut |_| true).map_err(|error| match error {
                OwnerWalkError::DepthLimit => EngineRefusal::DepthLimit,
                OwnerWalkError::Refused | OwnerWalkError::InvalidContext | OwnerWalkError::ClaimLimit => {
                    EngineRefusal::InvalidSource
                }
            })?;
        }
        validate_recorded_changes(snapshot, &self.recorded_changes)?;
        self.validate_baselines(snapshot)
    }

    fn validate_baselines(&self, snapshot: &Snapshot) -> culprit_model::error::Result<()> {
        let database = snapshot.database_identity();
        let taken_at = clock(&snapshot.taken_at);
        for reference in self.index_age_baselines() {
            let databases = reference.scan.database.iter().chain(reference.measurement.iter().map(|m| &m.database));
            let historical =
                clock(&reference.scan.taken_at).zip(taken_at).is_some_and(|(before, after)| before <= after)
                    && reference.scan.id.as_deref() != Some(snapshot.id.as_str());
            let identified = reference.scan.database.is_some() || reference.measurement.is_some();
            if !historical
                || !identified
                || databases.into_iter().any(|basis| !basis.comparison(&database).allows_comparison())
            {
                return Err(EngineRefusal::InvalidSource.into());
            }
        }
        Ok(())
    }

    fn index_age_baselines(&self) -> impl Iterator<Item = &BaselineReference> {
        self.baselines.iter().filter(|reference| reference.purpose == BaselinePurpose::IndexAge)
    }

    fn admit(
        &self,
        roster: &culprit_model::Roster,
        engine: culprit_model::ResolvedEngine,
    ) -> culprit_model::error::Result<()> {
        if let Some(collected) = &self.collected {
            culprit_core::ResolvedSnapshot::open(collected, roster, engine)?;
        }
        roster.admit_value(&(&self.collection, &self.recorded_changes))?;
        for reference in self.index_age_baselines() {
            roster.admit_value(reference)?;
        }
        Ok(())
    }

    fn attach(self, report: &mut Report) {
        if let Some(provenance) = &mut report.provenance {
            provenance.collection = self.collection;
            // Index-age evidence comes from historical events. The pipeline rebuilds other baselines from the input.
            for reference in self.baselines.into_iter().filter(|r| r.purpose == BaselinePurpose::IndexAge) {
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

pub(crate) fn requires_native_job_receipt(change: &ChangeEvent) -> bool {
    change.kind == culprit_model::events::EventKind::JobExecution || change.job_execution.is_some()
}

pub(crate) fn validate_recorded_changes(
    snapshot: &Snapshot,
    changes: &[ChangeEvent],
) -> culprit_model::error::Result<()> {
    if OwnerVisitor::walk(changes, &mut |id| *id == snapshot.server.engine).is_err() {
        return Err(EngineRefusal::InvalidSource.into());
    }
    let jobs: Vec<_> = changes.iter().filter(|change| requires_native_job_receipt(change)).collect();
    if !culprit_core::analysis::jobs::recorded_executions_match(snapshot, &jobs).unwrap_or(false) {
        return Err(EngineRefusal::InvalidSource.into());
    }
    Ok(())
}

fn clock(value: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    parse_utc_instant(value).ok()
}

fn collection_matches(collection: &CollectionProvenance, snapshot: &Snapshot) -> bool {
    clock(&collection.started_at).zip(clock(&snapshot.taken_at)).is_some_and(|(start, scan)| start == scan)
        && collection
            .completed_at
            .as_deref()
            .is_none_or(|completed| ObservationBounds::new(&collection.started_at, completed).is_some())
}

/// The fields that bind retained observations to the acquisition that produced them.
pub(crate) struct Acquisition<'a> {
    pub id: &'a str,
    pub taken_at: &'a str,
    pub engine: &'a culprit_model::EngineId,
    pub database: &'a str,
    pub identity: Option<&'a culprit_model::identity::DatabaseIdentity>,
    pub requested_population: Option<&'a culprit_model::identity::NativeIdentity>,
    pub observed_population: Option<&'a culprit_model::identity::NativeIdentity>,
}

impl Acquisition<'_> {
    pub fn identity_matches(&self) -> bool {
        self.identity.is_none_or(|identity| &identity.engine == self.engine && identity.database == self.database)
    }

    pub fn matches(&self, other: &Self) -> bool {
        if self.id != other.id
            || self.engine != other.engine
            || self.database != other.database
            || !self.identity_matches()
            || !other.identity_matches()
            || !clock(self.taken_at).zip(clock(other.taken_at)).is_some_and(|(a, b)| a == b)
            || self.requested_population != other.requested_population
            || self.observed_population != other.observed_population
        {
            return false;
        }
        match (self.identity, other.identity) {
            (Some(a), Some(b)) => a == b,
            (Some(identity), None) | (None, Some(identity)) => {
                identity.location == culprit_model::identity::DatabaseLocation::Unknown
                    && identity.incarnation.is_none()
            }
            (None, None) => true,
        }
    }
}

impl<'a> From<&'a Snapshot> for Acquisition<'a> {
    fn from(snapshot: &'a Snapshot) -> Self {
        Self {
            id: &snapshot.id,
            taken_at: &snapshot.taken_at,
            engine: &snapshot.server.engine,
            database: &snapshot.server.database,
            identity: snapshot.identity.as_ref(),
            requested_population: snapshot.options.as_ref().and_then(|options| options.workload_population.as_ref()),
            observed_population: snapshot.workload.as_ref().and_then(|workload| workload.population.as_ref()),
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
            finding_ingress: None,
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
    /// A saved owner authorizes both the snapshot and the findings that a fresh replay produces.
    pub(crate) fn bind_saved_owner(&mut self, ingress: Option<crate::redaction_ingress::RedactionIngress>) {
        self.bind_redaction_tokens(ingress.as_ref());
        self.finding_ingress = ingress;
    }

    /// Only stamps derived at this boundary may authorize a replay. Wire metadata, including a
    /// claimed shared copy, cannot establish where any identity token was minted.
    pub(crate) fn bind_redaction_tokens(&mut self, ingress: Option<&crate::redaction_ingress::RedactionIngress>) {
        self.detach_redaction_tokens();
        let Some(ingress) = ingress else { return };
        crate::redaction_ingress::stamp_input(&mut self.snapshot, &mut self.retained.baselines, ingress);
    }

    /// Detached files cannot establish that their tokens were minted in this workspace.
    pub(crate) fn detach_redaction_tokens(&mut self) {
        self.finding_ingress = None;
        crate::redaction_ingress::detach_snapshot(&mut self.snapshot);
        if let Some(collected) = &mut self.retained.collected {
            crate::redaction_ingress::detach_snapshot(collected);
        }
        for baseline in &mut self.retained.baselines {
            crate::redaction_ingress::detach_baseline(baseline);
        }
    }

    pub(crate) fn reject_retained_binding(&mut self) {
        self.retained.rejected_binding = true;
    }

    pub(crate) fn validate_retained_binding(&self) -> culprit_model::error::Result<()> {
        self.retained.validate_binding(&self.snapshot)
    }

    pub(crate) fn admit_history_inputs(&self, roster: &culprit_model::Roster) -> culprit_model::error::Result<()> {
        crate::reports::admit_history(
            &(&self.snapshot, &self.retained.collected, &self.retained.recorded_changes),
            roster,
        )
    }

    pub(crate) fn take_recorded_changes(&mut self) -> Vec<ChangeEvent> {
        std::mem::take(&mut self.retained.recorded_changes)
    }

    pub(crate) fn validate_retained_baselines(&self) -> culprit_model::error::Result<()> {
        self.retained.validate_baselines(&self.snapshot)
    }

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

    pub(crate) fn with_provenance(
        mut self,
        provenance: Option<culprit_model::analysis_provenance::AnalysisProvenance>,
    ) -> Self {
        if let Some(p) = provenance {
            self.retained.collection = p.collection;
            self.last_analyzer = Some(p.analyzer);
            self.previous_analyzer = p.previous_analyzer;
            self.retained.baselines = p.baselines;
        }
        self
    }
}

pub(crate) fn admitted(
    input: Input,
    extra: &[Arc<dyn Check>],
    roster: &culprit_model::Roster,
    engine: culprit_model::ResolvedEngine,
) -> culprit_model::error::Result<Report> {
    input.validate_retained_binding()?;
    input.retained.admit(roster, engine)?;
    run_with(input, |snapshot| culprit_core::analysis::analyze_admitted(snapshot, extra, roster, engine), |_, _| Ok(()))
        .map(|(report, ())| report)
}

pub(crate) fn admitted_selection<T>(
    input: Input,
    extra: &[Arc<dyn Check>],
    roster: &culprit_model::Roster,
    engine: culprit_model::ResolvedEngine,
    select: impl FnOnce(crate::ReportSelection<'_>) -> culprit_model::error::Result<T>,
) -> culprit_model::error::Result<(Report, T)> {
    run_with(
        input,
        |snapshot| culprit_core::analysis::analyze_admitted(snapshot, extra, roster, engine),
        |report, retained| {
            // A missing selection wins over retained evidence that cannot affect which finding or query is selected.
            let selected = select(crate::ReportSelection::new(report))?;
            retained.admit(roster, engine)?;
            Ok(selected)
        },
    )
}

pub(crate) fn shared_in(
    input: Input,
    extra: &[Arc<dyn Check>],
    roster: &culprit_model::Roster,
    engine: culprit_model::ResolvedEngine,
) -> culprit_model::error::Result<Report> {
    input.validate_retained_baselines()?;
    let snapshot = culprit_core::ResolvedSnapshot::open_prioritizing_plan_owners(&input.snapshot, roster, engine)?;
    let redacted = culprit_core::redact::redact_snapshot_in(&snapshot)?;
    admitted_shared(input, redacted, extra, roster, engine)
}

pub(crate) fn admitted_shared(
    input: Input,
    redacted: Snapshot,
    extra: &[Arc<dyn Check>],
    roster: &culprit_model::Roster,
    engine: culprit_model::ResolvedEngine,
) -> culprit_model::error::Result<Report> {
    admitted(share_input(input, redacted), extra, roster, engine)
}

fn share_input(mut input: Input, redacted: Snapshot) -> Input {
    input.finding_ingress = None;
    let snapshot_stamps = input.snapshot.redaction_stamps.take();
    let fallback = snapshot_stamps.as_ref().map(culprit_model::RedactionStamps::lookup).unwrap_or_default();
    // Retaining the unredacted collection would bypass the redaction boundary.
    *input.snapshot = redacted;
    input.retained.collected = None;
    input.retained.recorded_changes.clear();
    let database = input.snapshot.database_identity();
    for reference in &mut input.retained.baselines {
        culprit_model::redact::redact_baseline_with(reference, &fallback);
    }
    // Unstamped detached inputs cannot prove baseline identity after redaction; drop uncomparable entries
    // rather than failing after the unredacted baselines already passed validation.
    input.retained.baselines.retain(|reference| {
        if reference.purpose != BaselinePurpose::IndexAge {
            return true;
        }
        reference
            .scan
            .database
            .iter()
            .chain(reference.measurement.iter().map(|m| &m.database))
            .all(|basis| basis.comparison(&database).allows_comparison())
    });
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

fn run_with<T>(
    input: Input,
    analyze: impl FnOnce(Snapshot) -> culprit_model::error::Result<Report>,
    before_attach: impl FnOnce(&Report, &RetainedReplay) -> culprit_model::error::Result<T>,
) -> culprit_model::error::Result<(Report, T)> {
    let mut report = analyze(*input.snapshot)?;
    if let Some(ingress) = input.finding_ingress {
        crate::redaction_ingress::stamp_finding_ids(&mut report, &ingress);
    }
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
    use culprit_model::{EngineRefusal, identity::BaselineReference};
    use culprit_portable_roster::engine_ids;

    use super::*;
    use culprit_model::identity::{BaselinePurpose, ScanReference};

    #[test]
    fn admitted_replay_refuses_a_foreign_baseline_outside_both_snapshots() {
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/sqlite-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
        let engine = roster.require(&engine_ids::SQLITE).unwrap();
        let mut scan = ScanReference::from(&snapshot);
        scan.id = Some("previous".into());
        scan.taken_at = "2026-10-14T21:01:15Z".into();
        let baseline =
            BaselineReference { purpose: BaselinePurpose::IndexAge, scan, measurement: None, redaction_stamps: None };
        let mut input = Input::from(snapshot.clone());
        input.retained.collected = Some(Box::new(snapshot.clone()));
        input.retained.baselines.push(baseline.clone());
        let report = admitted(input, &[], &roster, engine).unwrap();
        assert!(report.provenance.unwrap().baselines.contains(&baseline));

        let other_database =
            culprit_model::identity::DatabaseIdentity::file(engine_ids::SQLITE, "other.db", "/data/other.db".into());
        let foreign_owner =
            culprit_model::identity::DatabaseIdentity::server(engine_ids::MYSQL, "shop", "fixture.test", 3306, None);
        let full = culprit_portable_roster::builtin_roster();
        for (database, roster) in [(other_database, &full), (foreign_owner, &roster)] {
            let mut input = Input::from(snapshot.clone());
            input.retained.collected = Some(Box::new(snapshot.clone()));
            let mut foreign = baseline.clone();
            foreign.scan.database = Some(database);
            input.retained.baselines.push(foreign);
            let engine = roster.require(&engine_ids::SQLITE).unwrap();
            let error = admitted(input, &[], roster, engine).unwrap_err();
            assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
            assert!(error.hint.is_none());
        }
    }

    #[test]
    fn index_age_accepts_a_measurement_basis_and_checks_both_when_present() {
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        let mut scan = ScanReference::from(&snapshot);
        scan.id = Some("previous".into());
        scan.taken_at = "2000-01-01T00:00:00Z".into();
        let database = scan.database.take().unwrap();
        let measurement = snapshot.identified_measurement().expect("identified workload");
        let mut retained = RetainedReplay::default();
        retained.baselines.push(BaselineReference {
            purpose: BaselinePurpose::IndexAge,
            scan,
            measurement: Some(measurement),
            redaction_stamps: None,
        });
        assert!(retained.validate_baselines(&snapshot).is_ok());

        let reference = retained.baselines.last_mut().unwrap();
        let conflicting = culprit_model::identity::DatabaseIdentity { database: "another-database".into(), ..database };
        reference.scan.database = Some(conflicting);
        let error = retained.validate_baselines(&snapshot).unwrap_err();
        assert_eq!(
            serde_json::to_vec(&error).unwrap(),
            serde_json::to_vec(&culprit_model::error::Error::from(EngineRefusal::InvalidSource)).unwrap()
        );
    }

    #[test]
    fn admitted_replay_rejects_collected_evidence_owned_by_another_engine() {
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/sqlite-demo.json")).unwrap();
        let collected: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mysql-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&engine_ids::SQLITE).unwrap();
        let mut input = Input::from(snapshot);
        input.retained.collected = Some(Box::new(collected));
        let Err(error) = admitted(input, &[], &roster, engine) else {
            panic!("the collected copy must share the replay owner");
        };
        assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
        assert!(error.hint.is_none());
    }

    #[test]
    fn admitted_replay_checks_native_owners_in_recorded_changes() {
        use culprit_core::{JobExecutionEvent, JobExecutionIdentity, JobExecutionReference};
        use culprit_model::{
            JobExecutionStatus,
            events::{EventKind, EventSource},
            reports::jobs::JobAcquisitionReference,
        };

        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/sqlite-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
        let engine = roster.require(&engine_ids::SQLITE).unwrap();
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
        assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
        assert!(error.hint.is_none());
    }
}
