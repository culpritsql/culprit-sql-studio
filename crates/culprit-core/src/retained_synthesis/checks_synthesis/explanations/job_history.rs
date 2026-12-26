//! Correlated job evidence is scoped to the exact selected capture. Index
//! the original row positions only if an incident needs that history.
use super::{Explanation, Result, SnapshotDataset};
use crate::{evidence::NativeProjection, telemetry::capture_context};
use culprit_check_kit::own_incidents::CaptureContext;
use culprit_model::CaptureIdentity;
use std::{collections::HashMap, sync::OnceLock};


pub(super) struct JobHistory<'a> {
    // ReferenceIndex first rejects duplicate identities and validates each
    // selected receipt's scope and manifest. Reuse its exact capture key.
    captures: HashMap<&'a CaptureIdentity, OnceLock<Option<Box<dyn CaptureContext + 'a>>>>,
}

impl<'a> JobHistory<'a> {
    pub(super) fn new(originals: &[&'a NativeProjection<'a>]) -> Self {
        let captures = originals
            .iter()
            .filter(|original| original.source().observation.snapshot_dataset() == Some(SnapshotDataset::Jobs))
            .map(|&original| (original.capture(), OnceLock::new()))
            .collect();
        Self { captures }
    }

    pub(super) fn annotate(
        &self,
        original: &'a NativeProjection<'a>,
        position: usize,
        answer: &mut Explanation,
    ) -> Result<()> {
        let Some(slot) = self.captures.get(original.capture()) else { return Ok(()) };
        match slot.get_or_init(|| capture_context(original)) {
            Some(context) => context.explain(position, answer, &|row| original.reference(row)),
            None => Ok(()),
        }
    }
}
