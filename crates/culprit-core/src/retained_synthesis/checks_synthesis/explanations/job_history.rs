//! Correlated job evidence is scoped to the exact selected capture. Index
//! the original row positions only if an incident needs that history.
use super::{Explanation, OriginalProjection, Result, SnapshotDataset, operational_point};
use crate::evidence::NativeProjection;
use culprit_model::CaptureIdentity;
use culprit_mssql::synthesis::agent_steps::FailedSteps;
use culprit_postgres_knowledge::synthesis::timescale::TimescalePolicyCatalog;
use std::{collections::HashMap, sync::OnceLock};

pub(super) struct JobHistory<'a> {
    // ReferenceIndex first rejects duplicate identities and validates each
    // selected receipt's scope and manifest. Reuse its exact capture key.
    captures: HashMap<&'a CaptureIdentity, OnceLock<Option<JobContext<'a>>>>,
}

enum JobContext<'a> {
    Policies(TimescalePolicyCatalog<'a>),
    Steps(FailedSteps<'a>),
}

impl<'a> JobContext<'a> {
    fn from_original(original: &'a dyn OriginalProjection<NativeProjection>) -> Option<Self> {
        let source = original.source();
        let rows = original
            .records()
            .iter()
            .enumerate()
            .filter_map(|(position, record)| Some((position, record.row().record.operational()?)));
        if let Some(scheduler) = source.timescale_original() {
            return Some(Self::Policies(scheduler.policy_catalog(original.is_read_complete(), rows)));
        }
        source.agent_original()?.failed_steps(original.is_read_complete(), rows).map(Self::Steps)
    }
}

impl<'a> JobHistory<'a> {
    pub(super) fn new(originals: &[&'a dyn OriginalProjection<NativeProjection>]) -> Self {
        let captures = originals
            .iter()
            .filter(|original| original.source().observation.snapshot_dataset() == Some(SnapshotDataset::Jobs))
            .map(|&original| (original.capture(), OnceLock::new()))
            .collect();
        Self { captures }
    }

    pub(super) fn annotate(
        &self,
        original: &'a dyn OriginalProjection<NativeProjection>,
        position: usize,
        answer: &mut Explanation,
    ) -> Result<()> {
        let Some(slot) = self.captures.get(original.capture()) else { return Ok(()) };
        let reference = |index| original.reference(index);
        match slot.get_or_init(|| JobContext::from_original(original)) {
            Some(JobContext::Policies(policies)) => {
                policies.annotate_failed_run(operational_point(original, position)?, answer, reference)
            }
            Some(JobContext::Steps(steps)) => steps.annotate(position, answer, reference),
            None => Ok(()),
        }
    }
}
