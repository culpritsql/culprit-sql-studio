//! Bind the host's scheduler to native schedules, admitted intents and the cost a native capture reports.
use super::{
    admission_state::FocusedJob,
    journal::{NativeSchedule, ScheduleDomain},
    scheduler,
};
use chrono::{DateTime, Utc};
use culprit_core::telemetry::{CollectionManifest, DiagnosticInvestigationIntent, FleetTarget, NativeDataset};
use culprit_model::Result;
use culprit_protocol::read_metrics::ReadCost;

pub(super) type Scheduler = scheduler::Scheduler<NativeDataset>;
pub(super) type Job = scheduler::Job<NativeDataset>;
pub(super) type Work = scheduler::Work<NativeDataset>;

pub(super) fn focused_job(
    intent: &DiagnosticInvestigationIntent,
    target: &FleetTarget,
    cooldown_seconds: u32,
    first_seen_at: Option<DateTime<Utc>>,
    before_polls: bool,
) -> Result<FocusedJob> {
    scheduler::focused_job(NativeSchedule::identity(intent)?, target, cooldown_seconds, first_seen_at, before_polls)
}

pub(super) fn matches_intent(job: &FocusedJob, intent: &DiagnosticInvestigationIntent) -> bool {
    NativeSchedule::identity(intent).is_ok_and(|intent| job.matches(&intent))
}

/// The same receipt pays for native work regardless of how its caller classifies the outcome.
pub(super) fn recorded_cost(manifest: &CollectionManifest) -> ReadCost {
    let mut cost = ReadCost { statements: manifest.source_queries, ..Default::default() };
    if let Some(metrics) = manifest.read_metrics.as_ref() {
        cost.bytes = metrics.charged_bytes();
        if let Some(native) = metrics.native_session_work.as_deref()
            && let Some(source) = manifest.description.as_ref()
        {
            native.record_cost(source, &mut cost);
        }
    }
    cost
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::digest;

    #[test]
    fn compact_focus_binds_the_exact_validated_intent_without_copying_parent_or_cost_payloads() {
        let fixture = crate::capture_fixtures::investigations::investigation_fixture();
        let target = FleetTarget {
            id: "a".into(),
            subject: culprit_protocol::CollectionSubject::Database,
            connection: "a".into(),
            shard: "one".into(),
            admission_group: "shared".into(),
            schedules: Vec::new(),
        };
        let job = focused_job(&fixture.intent, &target, 60, None, false).unwrap();
        assert!(matches_intent(&job, &fixture.intent));
        assert_eq!(job.key, fixture.intent.key().unwrap());
        assert_eq!(&job.budget, fixture.intent.qualification.budget());
        assert!(serde_json::to_vec(&job).unwrap().len() < 4_096);
        let mut wrong = job.clone();
        wrong.budget.total_timeout_ms += 1;
        assert!(!matches_intent(&wrong, &fixture.intent));
        let mut wrong = job;
        wrong.episode_stage_key = digest(b"another-stage");
        assert!(!matches_intent(&wrong, &fixture.intent));
    }
}
