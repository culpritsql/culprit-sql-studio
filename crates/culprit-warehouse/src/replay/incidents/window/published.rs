//! Published output remains tied to exact selected inputs. Neither arrival time nor a native label places a row.
use super::{
    ArchiveDomain, Assembly, DeliveryProblem, EvidenceCapture, EvidenceCaptureMetadata, JsonSizeError,
    MAX_DERIVED_OUTPUT_BYTES, PublishedResourceWindow, Result, WarehouseWindowGap, WarehouseWindowQuery, capacity,
    invalid, reference,
};
use crate::replay::target;
use culprit_evidence::analytical::publication::PublishedSource;
use culprit_evidence::{
    delivery::evidence::range_id_for,
    reader_contract::archive::{
        AnalysisContext, ArchivedChange, ArchivedFinding, ArchivedIncident, ArchivedRow, PublishedAnswers,
    },
};
use culprit_model::{UtcInstant, derived_diagnosis::DerivedInputRole, plan::digest};
use culprit_protocol::{
    DiagnosticEvidenceRef, EvidenceGap, IncidentEvidenceAvailability, IncidentReadGap, MAX_DIAGNOSTIC_ANCESTRY_LINKS,
    WindowNativeClock, WindowRowPlacement, WindowRowTime,
};
use std::collections::{BTreeMap, BTreeSet};
mod placement;
use placement::ObservationTimes;

pub(super) async fn read<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<Vec<D::Publication>> {
    let captures = assembly.captures.values().cloned().collect::<Vec<_>>();
    let mut output = Vec::new();
    let mut bodies = BTreeMap::new();
    let mut covered = BTreeSet::new();
    for capture in captures {
        let Some(description) = capture.source().observation_envelope().diagnosis() else { continue };
        let analysis = reference(&capture)?;
        let mut complete = capture.is_read_complete();
        let mut only_waits = complete || EvidenceGap::not_visible_yet(capture.gaps());
        let mut observation_ids = BTreeSet::new();
        for input in &description.inputs {
            let range = range_id_for(assembly.contract, &input.capture.capture)?;
            match assembly.authenticate_header(&range, &input.capture).await? {
                IncidentEvidenceAvailability::Authenticated => {}
                IncidentEvidenceAvailability::Unavailable { gaps } => {
                    complete = false;
                    only_waits &= EvidenceGap::not_visible_yet(&gaps);
                }
                IncidentEvidenceAvailability::LimitReached => (complete, only_waits) = (false, false),
            }
            covered.insert(input.capture.key()?);
            if input.role == DerivedInputRole::Observation && !observation_ids.insert(input.capture.key()?) {
                return Err(invalid());
            }
        }
        if !complete && !only_waits {
            gaps.push(WarehouseWindowGap::UnavailableAnalysisInputs { analysis: analysis.clone() });
        }
        // Keep the gap's position until the original owners have been admitted and the clock is known.
        gaps.push(WarehouseWindowGap::UnplacedNativeClock { original: analysis.clone() });
        let mut requested = BTreeMap::new();
        for record in capture.records() {
            let references = match D::published(&record.row().record).ok_or_else(invalid)? {
                ArchivedRow::Finding(finding) => finding.references().collect::<Vec<_>>(),
                ArchivedRow::Change(change) => change.references().collect::<Vec<_>>(),
                ArchivedRow::Incident(incident) => vec![incident.revision_reference()],
            };
            for reference in references {
                requested.insert(serde_json::to_vec(reference).map_err(|_| invalid())?, reference.clone());
                if requested.len() > MAX_DIAGNOSTIC_ANCESTRY_LINKS {
                    return Err(capacity());
                }
            }
        }
        let selected = assembly.record_lookup(&requested.into_values().collect::<Vec<_>>()).await?;
        let headers_complete = complete;
        let mut findings = Vec::new();
        let mut changes = Vec::new();
        for record in capture.records() {
            match D::published(&record.row().record).ok_or_else(invalid)? {
                ArchivedRow::Finding(finding) => {
                    let rows_complete = authenticate_rows(assembly, &selected, finding.references(), &mut only_waits)?;
                    let row_complete = headers_complete && rows_complete;
                    let placement = WindowRowPlacement {
                        time: WindowRowTime::Unknown,
                        overlaps_window: None,
                        read_complete: row_complete,
                        qualification: String::new(),
                    };
                    complete &= row_complete;
                    findings.push((finding, placement));
                }
                ArchivedRow::Change(change) => {
                    let rows_complete = authenticate_rows(assembly, &selected, change.references(), &mut only_waits)?;
                    let row_complete = headers_complete && rows_complete;
                    let placement = placement::change(change.clock(), row_complete, &request.window)?;
                    complete &= row_complete;
                    changes.push((change, placement));
                }
                ArchivedRow::Incident(incident) => {
                    let instant = |at: &str| UtcInstant::parse(at).map_err(|_| DeliveryProblem::Integrity.error());
                    let incident_clock = match incident.original_interval() {
                        Some(interval) => WindowNativeClock::Interval {
                            from: instant(&interval.from)?,
                            until: instant(&interval.until)?,
                        },
                        None => WindowNativeClock::Observation {
                            from: instant(&description.observed_from)?,
                            until: instant(&description.observed_until)?,
                        },
                    };
                    if incident_clock.overlaps(&request.window)? == Some(true) {
                        assembly.observe_incident(incident, description, &capture).await?;
                    }
                }
            }
        }
        if !complete {
            let capture = analysis.clone();
            gaps.push(match only_waits {
                true => WarehouseWindowGap::NotVisibleYet { capture },
                false => WarehouseWindowGap::IncompletePublishedAnalysis { analysis: capture },
            });
        }
        let body = complete.then(|| body_fingerprint(&capture)).transpose()?;
        let scope = D::captured_range(capture.source())?.scope_id;
        let key = (scope, description.analysis_id.clone());
        if let Some((index, previous)) = bodies.get(&key) {
            if body.as_ref().is_some_and(|body| body != previous) {
                return Err(DeliveryProblem::Conflict.error());
            }
            if body.is_some() {
                let previous: &mut D::Publication = &mut output[*index];
                previous.add_copy(analysis);
                continue;
            }
        }
        if let Some(body) = body {
            bodies.insert(key, (output.len(), body));
        }
        output.push(D::Publication::from_original(
            AnalysisContext { capture: analysis, description: description.clone() },
            target::<D>(capture.source())?.engine(),
            findings,
            changes,
            complete,
        ));
    }
    for capture in assembly.captures.values() {
        if matches!(
            capture.source().observation_envelope(),
            culprit_protocol::source_observation::SourceObservationEnvelope::QueryHistory(_)
        ) {
            let original = reference(capture)?;
            if !covered.contains(&original.key()?) {
                gaps.push(WarehouseWindowGap::RawWithoutPublishedAnalysis { original });
            }
        }
    }
    Ok(output)
}

pub(super) fn place<D: ArchiveDomain>(
    assembly: &Assembly<'_, D>,
    output: &mut [D::Publication],
    gaps: &mut Vec<WarehouseWindowGap>,
    window: &PublishedResourceWindow,
) -> Result<()> {
    let mut placed = BTreeSet::new();
    for analysis in output {
        let mut basis = ObservationTimes::default();
        for input in &analysis.description().inputs {
            if input.role != DerivedInputRole::Observation {
                continue;
            }
            let range = range_id_for(assembly.contract, &input.capture.capture)?;
            let source = assembly
                .captures
                .get(&range)
                .map(|original| original.source())
                .or_else(|| assembly.metadata.get(&range).map(EvidenceCaptureMetadata::source));
            basis.push(
                input.capture.clone(),
                source.map(|source| source.observation_envelope().native_clock()).unwrap_or(WindowNativeClock::Unknown),
            )?;
        }
        let native_clock = basis.single_clock();
        if !matches!(native_clock, WindowNativeClock::Unknown) {
            for copy in analysis.copies() {
                placed.insert(copy.capture.observation_id.clone());
            }
        }
        analysis.set_clock(native_clock, window)?;
        for (finding, placement) in analysis.findings_mut() {
            *placement = basis.finding(finding.references(), placement.read_complete, window)?;
        }
    }
    gaps.retain(|gap| {
        !matches!(gap, WarehouseWindowGap::UnplacedNativeClock { original }
            if placed.contains(&original.capture.observation_id))
    });
    Ok(())
}

fn authenticate_rows<'a, D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    selected: &super::super::records::RecordLookup<D>,
    references: impl Iterator<Item = &'a DiagnosticEvidenceRef>,
    only_waits: &mut bool,
) -> Result<bool> {
    let mut complete = true;
    for reference in references {
        if selected.selected(reference)?.is_none() {
            let gaps = selected.gaps(reference)?;
            *only_waits &= EvidenceGap::not_visible_yet(&gaps);
            assembly.gaps.push(IncidentReadGap::OriginalUnavailable { reference: Box::new(reference.clone()), gaps });
            complete = false;
        }
    }
    Ok(complete)
}

fn body_fingerprint<D: ArchiveDomain>(capture: &EvidenceCapture<D>) -> Result<String> {
    let records = capture.records().iter().map(|row| &row.row().record).collect::<Vec<_>>();
    culprit_model::serialization::json_size(&records, MAX_DERIVED_OUTPUT_BYTES).map_err(|error| match error {
        JsonSizeError::LimitExceeded => capacity(),
        JsonSizeError::Serialization => invalid(),
    })?;
    Ok(digest(&serde_json::to_vec(&records).map_err(|_| invalid())?))
}
