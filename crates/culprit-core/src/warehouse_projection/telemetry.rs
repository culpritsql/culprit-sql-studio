//! Pure projection of non-query window telemetry captures (resources, waits, activity, deadlocks, replication,
//! storage, memory clerks, memory grants, spills, scheduled jobs, and schema catalogs).
mod schema;
use super::operational::{WindowCapture, name_unexplained};
use crate::engines::machines;
use crate::evidence::EvidenceCapture;
use crate::retained_synthesis::collected_evidence::captures_of;
use crate::telemetry::TelemetryRecord;
use crate::warehouse_projection::BuiltinWarehouseProjection;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::original_projection::{
    admit_captures_in, references::from_capture, remap_integrity, state::CapturedRows, wait_intervals::WaitIntervals,
};
use culprit_model::{Result, UtcInstant, error_detail::CollectionStop, locate_error};
use culprit_protocol::{WarehouseProjection, WarehouseWindowGap, WindowNativeClock, WindowReplicationPoint};
use schema::SchemaHeads;

use crate::{
    EngineReportKind, ResourceSample, WindowRecordedCapture, WindowResourceCapture, WindowTelemetry,
    telemetry::{SnapshotDataset, TelemetryCollection},
};
use culprit_model::WaitClass;
use culprit_protocol::{activity::ActivityIndex, wait_semantics::WaitCounterObservation};
use std::collections::{BTreeMap, BTreeSet};

/// By the range of the capture. They are checked before anybody opens the other captures.
pub(super) type RecordedWindows = BTreeMap<String, WindowRecordedCapture>;

/// Whether the telemetry of a window has a part for a capture, or explains a query history or a spill with it. `project`
/// leaves out what this refuses, so a new part appears only once it is named here. What an engine shows as it was recorded
/// is operational too.
pub(super) fn tells_of(
    source: &crate::telemetry::CollectionDescription,
    projection: &BuiltinWarehouseProjection,
) -> bool {
    let observation = &source.observation;
    match observation.snapshot().map(|snapshot| snapshot.dataset) {
        Some(dataset) => {
            dataset.is_catalog()
                || matches!(
                    dataset,
                    SnapshotDataset::Operational | SnapshotDataset::Jobs | SnapshotDataset::Replication
                )
                || dataset.stream() == culprit_protocol::TelemetryStream::WaitCounterSamples
                || EngineReportKind::in_windows(dataset).next().is_some()
                || projection.operational_read(dataset).is_some()
                || projection.spill_definitions(dataset)
        }
        None => {
            observation.activity().is_some()
                || matches!(
                    observation.collection(),
                    TelemetryCollection::ResourceHistory | TelemetryCollection::DeadlockHistory
                )
        }
    }
}

pub(super) fn recorded_windows(
    captures: &[&EvidenceCapture],
    check_cancelled: &dyn Fn() -> Result<()>,
) -> Result<RecordedWindows> {
    let mut windows = BTreeMap::new();
    for capture in captures {
        check_cancelled()?;
        if let Some(window) = recorded(capture)? {
            windows.insert(capture.range_id().to_owned(), window);
        }
    }
    Ok(windows)
}

/// A capture that its engine shows as it was recorded.
fn recorded(capture: &EvidenceCapture) -> Result<Option<WindowRecordedCapture>> {
    let source = capture.source();
    let Some(header) = source.observation.snapshot() else { return Ok(None) };
    let facts = captures_of(&source.target.engine()).shown_as_recorded(capture).map_err(|error| {
        if CollectionStop::from_error(&error) == CollectionStop::InvalidPage {
            remap_integrity(&error, |error| locate_error!(error))
        } else {
            error
        }
    })?;
    let Some(facts) = facts else { return Ok(None) };
    Ok(Some(WindowRecordedCapture {
        engine: source.target.engine(),
        original: from_capture(capture)?,
        observed_from: header.observed_from.clone(),
        observed_until: header.observed_until.clone(),
        read_complete: capture.is_read_complete(),
        sources: header.sources.clone(),
        facts,
    }))
}

pub(super) fn project(
    captures: &[&EvidenceCapture],
    mut recorded: RecordedWindows,
    roster: &culprit_model::Roster,
    projection: &BuiltinWarehouseProjection,
    gaps: &mut Vec<WarehouseWindowGap>,
    check_cancelled: &dyn Fn() -> Result<()>,
) -> Result<Option<WindowTelemetry>> {
    let mut telemetry = WindowTelemetry::default();
    let mut seen_deadlocks = BTreeSet::new();

    let mut waits = WaitIntervals::default();
    let mut schema_heads = SchemaHeads::default();

    for capture in captures {
        check_cancelled()?;
        let source = capture.source();
        let blocking = if capture.families().contains(&EvidenceFamily::ActivityObservations)
            && source.activity_blocking_result().is_some()
        {
            Some(*crate::retained_synthesis::collected_resources::blocking_in(capture, roster)?.report)
        } else {
            None
        };
        admit_captures_in([*capture], roster)?;
        let owner = roster.require(&source.target.engine())?;
        if !tells_of(source, projection) {
            continue;
        }
        let native_clock = source.observation.envelope().native_clock();

        telemetry.recorded.extend(recorded.remove(capture.range_id()));
        let window = WindowCapture { capture, native_clock: &native_clock, roster };
        schema_heads.consider(capture, &native_clock);
        if let Some(resources) = window.resource_history()? {
            telemetry.resources.push(resources);
        }

        if capture.families().contains(&EvidenceFamily::ActivityObservations) && source.observation.activity().is_some()
        {
            let rows = capture.records().iter().filter_map(|record| record.row().record.activity_observation());
            let frame = ActivityIndex::with_authority(rows, |row| {
                row.has_session_generation_authority_for_profile(owner.spec())
            })?;
            telemetry.activity.push(culprit_evidence::original_projection::activity::window(
                &frame,
                from_capture(capture)?,
                native_clock.clone(),
                capture.is_read_complete(),
                blocking,
            ));
        }

        if source.observation.collection() == TelemetryCollection::DeadlockHistory {
            for record in capture.records() {
                if let TelemetryRecord::Deadlock(event) = &record.row().record {
                    let deadlock = source.retained_deadlocks(owner)?.graph(event)?;
                    if seen_deadlocks.insert(deadlock.id.clone()) {
                        telemetry.deadlocks.push(deadlock);
                    }
                }
            }
        }

        let holds_replication = capture.families().contains(&EvidenceFamily::ReplicationSamples)
            && source.observation.snapshot().is_some_and(|snap| snap.dataset == SnapshotDataset::Replication);
        let read =
            holds_replication.then(|| crate::retained_synthesis::collected_resources::replication_in(capture, roster));
        if let Some(analysis) = window.explained(read, gaps)? {
            telemetry.replication.push(WindowReplicationPoint {
                original: from_capture(capture)?,
                native_clock: native_clock.clone(),
                read_complete: capture.is_read_complete(),
                report: analysis.report,
            });
        }

        window.append_observations(captures, projection, &mut telemetry, gaps)?;

        if capture.families().contains(&EvidenceFamily::WaitCounterSamples)
            && let Some(snapshot) = source.observation.snapshot()
            && snapshot.dataset.stream() == culprit_protocol::TelemetryStream::WaitCounterSamples
        {
            let wait_rules = crate::own_policies(&owner.id()).wait_rules;
            let sources = CapturedRows::<WaitCounterObservation>::sources(capture, snapshot.dataset)?;
            let rows = sources.into_iter().flat_map(CapturedRows::into_rows).map(|row| {
                let class = row
                    .mechanism
                    .map(|mechanism| mechanism.class())
                    .or_else(|| wait_rules.class(&row.wait_type))
                    .unwrap_or(WaitClass::Other);
                (row, class)
            });
            waits.include(from_capture(capture)?, &native_clock, capture.is_read_complete(), rows)?;
        }
    }
    telemetry.wait_intervals = waits.finish(check_cancelled)?;

    telemetry.schema = schema_heads.catalog(gaps)?;
    order_telemetry(&mut telemetry);
    telemetry.machines = machines::over_time(&telemetry.recorded);
    if telemetry.is_empty() { Ok(None) } else { Ok(Some(telemetry)) }
}

impl WindowCapture<'_> {
    fn resource_history(&self) -> Result<Option<WindowResourceCapture>> {
        if !self.capture.families().contains(&EvidenceFamily::ResourceSamples)
            || self.capture.source().observation.collection() != TelemetryCollection::ResourceHistory
        {
            return Ok(None);
        }
        let measurements = self.capture.records().iter().filter_map(|record| match &record.row().record {
            TelemetryRecord::ResourceSample(crate::telemetry::ResourceSampleRecord::Portable(measurement)) => {
                Some(measurement)
            }
            _ => None,
        });
        let samples = ordered_samples(measurements)?;
        if samples.is_empty() {
            return Ok(None);
        }
        Ok(Some(WindowResourceCapture {
            original: self.reference()?,
            native_clock: self.native_clock.clone(),
            read_complete: self.capture.is_read_complete(),
            samples,
        }))
    }
}

fn ordered_samples<'a>(
    measurements: impl Iterator<Item = &'a crate::telemetry::ResourceMeasurement>,
) -> Result<Vec<ResourceSample>> {
    let mut samples = Vec::new();
    for measurement in measurements {
        samples.push((culprit_model::parse_utc_instant(&measurement.at)?, measurement));
    }
    samples.sort_by_key(|(at, _)| *at);
    Ok(samples.into_iter().map(|(_, measurement)| ResourceSample::from_measurement(measurement.clone())).collect())
}

fn order_telemetry(telemetry: &mut WindowTelemetry) {
    telemetry.recorded.sort_by_key(|capture| culprit_model::parse_utc_instant(&capture.observed_until).ok());
    order_by_clock(&mut telemetry.resources, |point| &point.native_clock);
    order_by_clock(&mut telemetry.activity, |point| &point.native_clock);
    order_by_clock(&mut telemetry.replication, |point| &point.native_clock);
    order_by_clock(&mut telemetry.storage, |point| &point.native_clock);
    order_by_clock(&mut telemetry.memory_clerks, |point| &point.native_clock);
    order_by_clock(&mut telemetry.memory_grants, |point| &point.native_clock);
    order_by_clock(&mut telemetry.spills, |point| &point.native_clock);
    order_by_clock(&mut telemetry.jobs, |point| &point.native_clock);
    culprit_model::deadlock::Deadlock::sort_newest_first(&mut telemetry.deadlocks);
}

fn order_by_clock<T>(points: &mut [T], clock: impl Fn(&T) -> &WindowNativeClock) {
    points.sort_by(|a, b| clock_sort_key(clock(a)).cmp(&clock_sort_key(clock(b))));
}

fn clock_sort_key(clock: &WindowNativeClock) -> Option<(&UtcInstant, &UtcInstant)> {
    match clock {
        WindowNativeClock::Interval { from, until } | WindowNativeClock::Observation { from, until } => {
            Some((from, until))
        }
        WindowNativeClock::Unknown => None,
    }
}

#[cfg(test)]
mod tests;
