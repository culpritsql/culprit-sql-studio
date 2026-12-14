//! The original collection fixes the event owner, declared row limit and read clocks.
//! An incomplete archive can lose records, but cannot supply extras or change the source.
use super::{CollectionSource, SnapshotCaptureHeader, SourceObservation};
use crate::{CollectionTarget, DatasetFields, invalid_page, valid_key};
use culprit_model::{
    EngineId, Result, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
    native_failures::{NativeFailureBatch, NativeFailureEvent},
    plan::MAX_NATIVE_FAILURE_OBSERVATIONS,
};

pub struct FailureAcquisition<'a> {
    owner: EngineId,
    coverage: &'a StateSourceCoverage,
    start: &'a str,
    end: &'a str,
    resource: Option<&'a SharedResourceIdentity>,
}

impl<D, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Profile, Request, Blocking, Scope, Fact>
{
    pub fn failure_acquisition<'source>(
        source: &'source impl CollectionSource<Observation = Self>,
    ) -> Option<FailureAcquisition<'source>>
    where
        Self: 'source,
    {
        // A file feed adds a position to the same native event population.
        // Partition admission verifies the assigned member, epoch and complete byte range.
        let Self::Snapshot { snapshot, header: None | Some(SnapshotCaptureHeader::FileFeed(_)), scope: None } =
            source.observation()
        else {
            return None;
        };
        let [coverage] = snapshot.sources.as_slice() else { return None };
        let (target, _) = source.target_partition();
        if !matches!(snapshot.dataset, DatasetFields::NativeFailures)
            || !snapshot.is_valid()
            || snapshot.records as usize > MAX_NATIVE_FAILURE_OBSERVATIONS
            || !valid_key(source.source_name())
            || !target.is_valid()
            || !source.partition_is_consistent()
        {
            return None;
        }
        let resource = match target {
            CollectionTarget::Shared(resource) if resource.kind == SharedResourceKind::Instance => Some(resource),
            CollectionTarget::Database(_) => None,
            _ => return None,
        };
        Some(FailureAcquisition {
            owner: target.engine(),
            coverage,
            start: &snapshot.observed_from,
            end: &snapshot.observed_until,
            resource,
        })
    }
}

impl FailureAcquisition<'_> {
    pub fn engine(&self) -> &EngineId {
        &self.owner
    }

    pub fn coverage(&self) -> &StateSourceCoverage {
        self.coverage
    }

    pub fn restore<Event: NativeFailureEvent>(&self, observations: Vec<Event>) -> Result<NativeFailureBatch<Event>> {
        if Event::FIXED_OWNER.as_ref() != Some(&self.owner) || observations.len() > self.coverage.records as usize {
            return Err(invalid_page());
        }
        NativeFailureBatch::from_observations(
            self.coverage.source.clone(),
            self.start.to_owned(),
            self.end.to_owned(),
            self.resource.cloned(),
            observations,
        )
    }
}
