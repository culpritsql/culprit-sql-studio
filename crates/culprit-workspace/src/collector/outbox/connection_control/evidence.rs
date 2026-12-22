//! Eligibility for retiring a failed preidentity attempt after its exact control is archived.
//! The failed API result, sealed manifest and local inventory are independent witnesses.
use super::*;
use culprit_model::{EngineId, ErrorCode};
use culprit_protocol::{
    CollectionStatus, CollectionStop, ReadConnectionOutcome, ReadConnectionStage, ReadConnectionUse, ReadConnectionWork,
};

#[derive(Clone, Copy)]
pub(in crate::collector::outbox) struct Original<'a> {
    pub manifest: &'a CollectionManifest,
    pub sha256: &'a str,
    contents: Contents<'a>,
}

#[derive(Clone, Copy)]
enum Contents<'a> {
    Retain,
    Empty,
    Probe { template: &'a str, expected: ErrorCode },
}

impl<'a> Original<'a> {
    pub fn retained(manifest: &'a CollectionManifest, sha256: &'a str) -> Self {
        Self { manifest, sha256, contents: Contents::Retain }
    }

    pub fn failed(directory: &Path, recorded: &'a attempts::RecordedManifest, work: SourceWorkState) -> Self {
        let manifest = &recorded.manifest;
        Self { manifest, sha256: &recorded.sha256, contents: inspect(directory, manifest, work) }
    }

    pub(super) fn evidence(
        self,
        engine: &EngineId,
        outcome: CollectorCaptureOutcome,
    ) -> CollectorConnectionOriginalEvidence {
        match self.contents {
            Contents::Empty => CollectorConnectionOriginalEvidence::NoNativeEvidence,
            Contents::Probe { template, expected }
                if outcome == (CollectorCaptureOutcome::Failed { code: expected })
                    && crate::registry::is_capability_probe(engine, template) =>
            {
                CollectorConnectionOriginalEvidence::NoNativeEvidence
            }
            _ => CollectorConnectionOriginalEvidence::MayContainNativeEvidence,
        }
    }
}

/// The journal freezes the owner verdict alongside the original digest. Reopening verifies that
/// digest before we repeat the settlement and file checks, even after the output itself has retired.
pub(super) fn still_empty(directory: &Path, recorded: &attempts::RecordedManifest, work: SourceWorkState) -> bool {
    recorded.sealed && !matches!(inspect(directory, &recorded.manifest, work), Contents::Retain)
}

fn inspect<'a>(directory: &Path, manifest: &'a CollectionManifest, source_work: SourceWorkState) -> Contents<'a> {
    if manifest.finished_at.is_none()
        || manifest.description.is_some()
        || !matches!(source_work, SourceWorkState::NotStarted | SourceWorkState::Quiescent)
        || manifest.files.iter().any(|file| file.rows != 0 || file.bytes != 0 || file.pages != 0)
        || !empty_files(directory, manifest)
    {
        return Contents::Retain;
    }
    let no_charged_work = manifest.source_queries == 0
        && manifest.read_metrics.as_ref().is_none_or(|metrics| {
            metrics.is_valid()
                && metrics.active_tasks == 0
                && metrics.untracked_tasks == 0
                && !metrics.has_unconfirmed_work()
                && metrics.templates.is_empty()
                && metrics.native_session_work.is_none()
        });
    let failed_acquisition = manifest
        .read_metrics
        .as_ref()
        .is_some_and(|metrics| metrics.proves_pre_dispatch_connection_failure(source_work));
    if no_charged_work || failed_acquisition {
        return Contents::Empty;
    }
    probe(manifest, source_work).unwrap_or(Contents::Retain)
}

fn probe(manifest: &CollectionManifest, work: SourceWorkState) -> Option<Contents<'_>> {
    if work != SourceWorkState::Quiescent
        || manifest.status != CollectionStatus::Incomplete(CollectionStop::SourceUnavailable)
        || manifest.source_queries != 1
        || manifest.files.is_empty()
        || manifest.files.iter().any(|file| file.status != manifest.status)
    {
        return None;
    }
    let metrics = manifest.read_metrics.as_ref()?;
    if !metrics.is_valid()
        || metrics.has_unconfirmed_work()
        || metrics.active_tasks != 0
        || metrics.untracked_tasks != 0
        || metrics.native_session_work.is_some()
    {
        return None;
    }
    let [query] = metrics.templates.as_slice() else { return None };
    if query.completed_tasks != 1
        || query.timeouts != 0
        || query.cancellations != 0
        || query.unconfirmed_cancellations != 0
        || !query.stop_causes.is_empty()
    {
        return None;
    }
    let outcome = sole_query(metrics.connection_work.as_deref()?, &query.template_id)?;
    let expected = match outcome {
        ReadConnectionOutcome::Completed if query.failures == 0 && query.rows_decoded == "1" => ErrorCode::Unsupported,
        ReadConnectionOutcome::Failed { code: ErrorCode::PermissionDenied, .. }
            if query.failures == 1 && query.rows_decoded == "0" && query.charged_value_bytes == "0" =>
        {
            ErrorCode::PermissionDenied
        }
        _ => return None,
    };
    if manifest.files.iter().any(|file| file.error_code.is_some_and(|code| code != expected)) {
        return None;
    }
    Some(Contents::Probe { template: &query.template_id, expected })
}

fn sole_query<'a>(work: &'a ReadConnectionWork, template: &str) -> Option<&'a ReadConnectionOutcome> {
    let [attempt] = work.attempts.as_slice() else { return None };
    let (query, setup) = attempt.phases.split_last()?;
    if work.attempted != 1
        || work.active_phases != 0
        || work.unconfirmed_phases != 0
        || work.omitted_attempts != 0
        || work.omitted_phases != 0
        || attempt.omitted_phases != 0
        || attempt.connection_use == ReadConnectionUse::Unknown
        || attempt.reader_generation.is_none()
        || query.stage != ReadConnectionStage::FirstQuery
        || query.template_id.as_deref() != Some(template)
        || setup.is_empty()
        || setup.iter().any(|phase| {
            phase.stage == ReadConnectionStage::FirstQuery
                || !matches!(phase.outcome, ReadConnectionOutcome::Completed | ReadConnectionOutcome::Redirected)
        })
    {
        return None;
    }
    Some(&query.outcome)
}

fn empty_files(directory: &Path, manifest: &CollectionManifest) -> bool {
    let mut expected = manifest.files.iter().map(|file| file.file.as_str()).collect::<std::collections::BTreeSet<_>>();
    if expected.len() != manifest.files.len() {
        return false;
    }
    expected.insert("manifest.json");
    let Ok(entries) = fs::read_dir(directory) else { return false };
    let mut seen = 0;
    for entry in entries.take(expected.len() + 1) {
        let Ok(entry) = entry else { return false };
        let name = entry.file_name();
        let Some(name) = name.to_str() else { return false };
        if !expected.contains(name)
            || !entry.file_type().is_ok_and(|kind| kind.is_file())
            || (name != "manifest.json" && !entry.metadata().is_ok_and(|metadata| metadata.len() == 0))
        {
            return false;
        }
        seen += 1;
    }
    seen == expected.len()
}
