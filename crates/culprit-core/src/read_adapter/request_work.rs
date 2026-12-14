//! Attach native current work and maintenance to their original request, then publish the same receipt.
use super::FrozenObservation;
use crate::Observation;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, CollectionRequest, CurrentRequestWorkProfile,
    CurrentRequestWorkSnapshot, FocusedRequestResult, FocusedSnapshotHeader, MaintenanceProgressSnapshot,
    SourceObservation, TelemetryRecord,
};
use culprit_model::{Result, SourceContinuity, StateSourceCoverage, error_detail::CollectionStop};
use culprit_protocol::{NativeReadContext, ObservedSourceId, request_work::FocusedRequestRead};

impl CurrentRequestWorkSnapshot {
    pub(crate) fn from_read<Row>(
        profile: CurrentRequestWorkProfile,
        read: FocusedRequestRead<Row>,
        focus: Option<Box<ActivityRequestFocus>>,
        project: fn(Row, ObservedSourceId) -> Result<Observation>,
    ) -> Result<Self> {
        let read = read.bind(focus, project)?;
        let snapshot = Self {
            profile,
            source: read.coverage.source.clone(),
            context: read.context,
            coverage: read.coverage,
            result: read.outcome,
            observations: read.observations,
        };
        snapshot.is_valid().then_some(snapshot).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}

pub(super) fn bind_maintenance_read<Row>(
    read: FocusedRequestRead<Row>,
    focus: Option<Box<ActivityRequestFocus>>,
    project: fn(Row, ObservedSourceId) -> Result<Observation>,
) -> Result<MaintenanceProgressSnapshot> {
    let read = read.bind(focus, project)?;
    let snapshot = MaintenanceProgressSnapshot {
        source: read.coverage.source.clone(),
        context: read.context,
        coverage: read.coverage,
        result: read.outcome,
        observations: read.observations,
    };
    snapshot.is_valid().then_some(snapshot).ok_or_else(|| CollectionStop::InvalidPage.error())
}

impl FrozenObservation {
    pub(super) fn for_request(self, request: &CollectionRequest) -> Result<Self> {
        self.description
            .matches_request(request)
            .map_err(|mismatch| CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch))?;
        Ok(self)
    }

    pub(crate) fn current_work(snapshot: CurrentRequestWorkSnapshot) -> Self {
        Self::request_read(
            snapshot.source,
            Some(snapshot.profile),
            snapshot.context,
            snapshot.coverage,
            snapshot.result,
            snapshot.observations,
        )
    }

    /// The maintenance route can collect a different native source for each command.
    pub(super) fn maintenance(source: &'static str, snapshot: MaintenanceProgressSnapshot) -> Self {
        Self::request_read(
            source.into(),
            None,
            snapshot.context,
            snapshot.coverage,
            snapshot.result,
            snapshot.observations,
        )
    }

    fn request_read(
        source: String,
        profile: Option<CurrentRequestWorkProfile>,
        context: NativeReadContext,
        coverage: StateSourceCoverage,
        result: FocusedRequestResult,
        observations: Vec<Observation>,
    ) -> Self {
        let header = FocusedSnapshotHeader { profile, result: Box::new(result) };
        let description = CollectionDescription {
            target: context.target,
            partition: context.partition,
            source,
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::from_request_read(
                header,
                context.observed_from,
                context.observed_until,
                coverage,
            ),
        };
        let records = observations.into_iter().map(TelemetryRecord::Operational).collect();
        Self { description, records }
    }
}
