//! PostgreSQL, including the managed services (RDS, Aurora, Azure, Cloud SQL).

use super::NativeEngineSpec;

pub(super) struct Postgres;

impl NativeEngineSpec for Postgres {
    super::provide_policies! {
        incidents: NativeIncidentReports,
        requests: NativeRequests,
        scan: NativeScan,
    }

    super::decline_policies! {
        cached_plans: NativeCachedPlans,
        checks: NativeChecks,
        commit_pipeline: NativeCommitPipeline,
        diagnostic_inputs: NativeDiagnosticInputs,
        digest: NativeDigest,
        evidence: NativeCheckEvidence,
        history: NativeHistory,
        pressure: NativePressure,
        publication: NativeOperationalPublication,
        query_history: NativeQueryHistory,
        samples: NativeSamples,
        snapshot_redaction: NativeSnapshotRedaction,
        source_scope: NativeSourceScope,
        statements: NativeStatementCounters,
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        None
    }
}

impl super::NativeRequests for Postgres {
    fn observe_waits(&self, observation: crate::telemetry::RequestWaitObservation<'_>) {
        use crate::telemetry::{DiagnosticSignal, PostgresDiagnosticSignal as Signal};
        let point = observation.point();
        observation.record(Signal::request(point).map(DiagnosticSignal::own), []);
    }
}

impl super::NativeIncidentReports for Postgres {
    fn job_context<'a>(
        &self,
        original: &'a crate::evidence::NativeProjection<'a>,
    ) -> Option<Box<dyn crate::RetainedJobContext<'a> + 'a>> {
        let scheduler = original.source().timescale_original()?;
        let rows = original
            .records()
            .iter()
            .enumerate()
            .filter_map(|(position, record)| Some((position, record.row().record.operational()?)));
        Some(Box::new(PostgresTimescaleJobContext(scheduler.policy_catalog(original.is_read_complete(), rows))))
    }
}

impl super::NativeScan for Postgres {
    fn has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::postgres};
        match opt_in {
            NativeFailures => {
                postgres::scan::log_failures(snapshot).is_some() || postgres::scan::timescale_jobs(snapshot).is_some()
            }
            RequestMemory | SessionMemory | PageWaitTargets | TaskSpace | MemoryFailures | SharedResources => false,
        }
    }
}

struct PostgresTimescaleJobContext<'a>(culprit_postgres_knowledge::synthesis::timescale::TimescalePolicyCatalog<'a>);

impl<'a> crate::RetainedJobContext<'a> for PostgresTimescaleJobContext<'a> {
    fn annotate(
        &self,
        original: &'a crate::evidence::NativeProjection<'a>,
        position: usize,
        answer: &mut crate::retained_synthesis::checks_synthesis::explanations::Explanation,
    ) -> culprit_model::Result<()> {
        let point = crate::retained_synthesis::checks_synthesis::explanations::operational_point(original, position)?;
        self.0.annotate_failed_run(point, answer, |index| original.reference(index))
    }
}
