//! MySQL and MariaDB, told apart by the server's product where they differ.

use super::NativeEngineSpec;

#[cfg(test)]
mod connection_outcome_tests;

pub(super) struct Mysql;

impl NativeEngineSpec for Mysql {
    super::provide_policies! {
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
        incidents: NativeIncidentReports,
        pressure: NativePressure,
        publication: NativeOperationalPublication,
        query_history: NativeQueryHistory,
        requests: NativeRequests,
        samples: NativeSamples,
        snapshot_redaction: NativeSnapshotRedaction,
        source_scope: NativeSourceScope,
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        None
    }
}

impl super::NativeScan for Mysql {
    fn has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::mysql::scan};
        match opt_in {
            SessionMemory => scan::session_memory(snapshot).is_some(),
            NativeFailures => scan::error_log(snapshot).is_some() || scan::scheduled_events(snapshot).is_some(),
            RequestMemory | PageWaitTargets | TaskSpace | MemoryFailures | SharedResources => false,
        }
    }
}
