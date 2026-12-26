//! Published output remains tied to exact selected inputs. Neither arrival time nor a native label places a row.
use super::{
    Arc, ArchiveDomain, Assembly, DeliveryProblem, EvidenceCapture, EvidenceCaptureMetadata, EvidenceFamily,
    JsonSizeError, MAX_DERIVED_OUTPUT_BYTES, PublishedResourceCursor, PublishedResourceRequest,
    PublishedResourceWindow, Result, WarehouseWindowGap, WarehouseWindowQuery, WindowOriginal, capacity, invalid,
    reference,
    selection::{self, Listing},
};
use crate::replay::{resources::selection_of, target};
use culprit_evidence::analytical::publication::PublishedSource;
use culprit_evidence::analytical::ranked_answers::CountedCase;
use culprit_evidence::{
    delivery::evidence::range_id_for,
    reader_contract::archive::{
        AnalysisContext, ArchivedChange, ArchivedFinding, ArchivedIncident, ArchivedRow, PublishedAnswers,
    },
};
use culprit_model::{OriginalDigest, UtcInstant, derived_diagnosis::DerivedInputRole};
use culprit_protocol::{
    DiagnosticEvidenceRef, EvidenceGap, IncidentDatabaseSelector, IncidentEvidenceAvailability, IncidentReadGap,
    MAX_DIAGNOSTIC_ANCESTRY_LINKS, PublishedResourceGap, WindowNativeClock, WindowRowPlacement, WindowRowTime,
};
use std::collections::{BTreeMap, BTreeSet};
mod placement;
use placement::ObservationTimes;

/// What one page has of the analyses that it lists.
pub(super) struct ReadPage<D: ArchiveDomain> {
    pub(super) published: Vec<D::Publication>,
    pub(super) originals: Vec<WindowOriginal<D::Collection>>,
    /// The cases of the listed ones that it got to, each with the ID of the analysis.
    pub(super) answered: Vec<(String, CountedCase)>,
    pub(super) next: Option<PublishedResourceCursor>,
    /// Every capture that the list names was there, and nothing was left for want of room.
    pub(super) complete: bool,
}

/// Read the listed analyses one after the other. When the allowance ends, the page ends too, before the analysis that
/// had no room any more. The next page begins with that one, so it is neither lost nor half told.
pub(super) async fn read_page<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    listing: &Listing,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<ReadPage<D>> {
    let (mut published, mut originals, mut answered) = (Published::default(), Vec::new(), Vec::new());
    let (mut included, mut complete, mut is_cut) = (0, listing.complete, false);
    for listed in &listing.analyses {
        if included > 0 && assembly.session.is_nearly_spent() {
            is_cut = true;
            break;
        }
        let mark = (gaps.len(), assembly.gaps.len());
        match assembly.named_analysis(&listed.range_id, request).await? {
            NamedAnalysis::NotCommitted => {
                gaps.push(WarehouseWindowGap::PublicationDiscovery {
                    gaps: vec![PublishedResourceGap::OriginalUnavailable],
                });
                complete = false;
            }
            // Nothing was read, so there is no answer that the error would hide.
            NamedAnalysis::NoRoom if included == 0 => return Err(capacity()),
            NamedAnalysis::NoRoom => {
                is_cut = true;
                break;
            }
            NamedAnalysis::Read(capture) => {
                let original = selection::original(&capture, reference(&capture)?, request, gaps)?;
                let has_room = published.add(assembly, &capture, &listed.cases, included == 0, request, gaps).await?;
                if !has_room {
                    gaps.truncate(mark.0);
                    assembly.gaps.truncate(mark.1);
                    assembly.captures.remove(&listed.range_id);
                    is_cut = true;
                    break;
                }
                originals.push(original);
                let description = capture.source().observation_envelope().diagnosis().ok_or_else(invalid)?;
                answered.extend(listed.cases.iter().map(|case| (description.analysis_id.clone(), case.clone())));
            }
        }
        included += 1;
        if assembly.is_limited {
            is_cut = true;
            break;
        }
    }
    if is_cut {
        gaps.push(WarehouseWindowGap::ReadLimitReached);
    }
    Ok(ReadPage {
        published: published.output,
        originals,
        answered,
        next: listing.next(included),
        complete: complete && !is_cut,
    })
}

/// The analyses among the originals of a workload, and which of its intervals no analysis has read.
pub(super) async fn read_all<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<Vec<D::Publication>> {
    let mut published = Published::default();
    for capture in assembly.captures.values().cloned().collect::<Vec<_>>() {
        if capture.source().observation_envelope().diagnosis().is_some() {
            published.add(assembly, &capture, &[], true, request, gaps).await?;
        }
    }
    for capture in assembly.captures.values() {
        if matches!(
            capture.source().observation_envelope(),
            culprit_protocol::source_observation::SourceObservationEnvelope::QueryHistory(_)
        ) {
            let original = reference(capture)?;
            if !published.covered.contains(&original.proof()?) {
                gaps.push(WarehouseWindowGap::RawWithoutPublishedAnalysis { original });
            }
        }
    }
    Ok(published.output)
}

enum NamedAnalysis<D: ArchiveDomain> {
    Read(Arc<EvidenceCapture<D>>),
    NotCommitted,
    NoRoom,
}

impl<D: ArchiveDomain> Assembly<'_, D> {
    /// The warehouse only named the range. Its capture says whether it is an analysis of this database.
    async fn named_analysis(&mut self, range: &str, request: &WarehouseWindowQuery) -> Result<NamedAnalysis<D>> {
        const FAMILIES: [EvidenceFamily; 3] =
            [EvidenceFamily::DerivedIncidents, EvidenceFamily::DerivedFindings, EvidenceFamily::DerivedChanges];
        let capture = match self.session.read_named(range, &FAMILIES).await {
            Ok(Some(capture)) => capture,
            Ok(None) => return Ok(NamedAnalysis::NotCommitted),
            Err(error) if self.stops_at(&error) => return Ok(NamedAnalysis::NoRoom),
            Err(error) => return Err(error),
        };
        let source = capture.source();
        let database = target::<D>(source)?.database().ok_or_else(invalid)?;
        let is_asked_for = IncidentDatabaseSelector::from_route(database)? == request.resource.database
            && source.observation_envelope().diagnosis().is_some()
            && PublishedResourceRequest { window: None, after: None, ..selection_of(request) }
                .accepts_acquisition(capture.collected_from(), capture.collected_until());
        if !is_asked_for {
            return Err(invalid());
        }
        let capture = Arc::new(capture);
        self.metadata.remove(range);
        self.captures.insert(range.into(), capture.clone());
        Ok(NamedAnalysis::Read(capture))
    }
}

struct Published<D: ArchiveDomain> {
    output: Vec<D::Publication>,
    /// Two captures of one analysis have the same rows. By its scope and ID: its place in the output, and its rows.
    bodies: BTreeMap<(String, String), (usize, String)>,
    /// The inputs of all analyses.
    covered: BTreeSet<OriginalDigest>,
}

impl<D: ArchiveDomain> Default for Published<D> {
    fn default() -> Self {
        Self { output: Vec::new(), bodies: BTreeMap::new(), covered: BTreeSet::new() }
    }
}

impl<D: ArchiveDomain> Published<D> {
    /// False if the proofs of this analysis had no room any more and it isn't to be `kept` without them.
    async fn add(
        &mut self,
        assembly: &mut Assembly<'_, D>,
        capture: &Arc<EvidenceCapture<D>>,
        cases: &[CountedCase],
        kept: bool,
        request: &WarehouseWindowQuery,
        gaps: &mut Vec<WarehouseWindowGap>,
    ) -> Result<bool> {
        let description = capture.source().observation_envelope().diagnosis().ok_or_else(invalid)?;
        let analysis = reference(capture)?;
        let mut complete = capture.is_read_complete();
        let mut only_waits = complete || EvidenceGap::not_visible_yet(capture.gaps());
        let mut observation_ids = BTreeSet::new();
        // The rows that a finding or an incident names come first. The other inputs only complete the picture.
        let mut requested = BTreeMap::new();
        for record in capture.records() {
            let references = match D::published(&record.row().record).ok_or_else(invalid)? {
                ArchivedRow::Finding(finding) => finding.references().collect::<Vec<_>>(),
                ArchivedRow::Change(change) => change.references().collect::<Vec<_>>(),
                ArchivedRow::Incident(incident) => vec![incident.revision_reference()],
            };
            for reference in references {
                if requested.len() < MAX_DIAGNOSTIC_ANCESTRY_LINKS {
                    requested.insert(serde_json::to_vec(reference).map_err(|_| invalid())?, reference.clone());
                } else {
                    assembly.is_limited = true;
                }
            }
        }
        let selected = assembly.record_lookup(&requested.into_values().collect::<Vec<_>>()).await?;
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
            self.covered.insert(input.capture.proof()?);
            if input.role == DerivedInputRole::Observation && !observation_ids.insert(input.capture.key()?) {
                return Err(invalid());
            }
        }
        if assembly.is_limited && !kept {
            return Ok(false);
        }
        if !complete && !only_waits {
            gaps.push(WarehouseWindowGap::UnavailableAnalysisInputs { analysis: analysis.clone() });
        }
        // Keep the gap's position until the original owners have been admitted and the clock is known.
        gaps.push(WarehouseWindowGap::UnplacedNativeClock { original: analysis.clone() });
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
                    let answer = incident.reading().answer;
                    let is_listed = cases.iter().any(|case| case.kind == answer.kind && case.case_id == answer.case_id);
                    let incident_clock = match incident.original_interval() {
                        Some(interval) => WindowNativeClock::Interval {
                            from: instant(&interval.from)?,
                            until: instant(&interval.until)?,
                        },
                        // The time of the analysis is that of all its incidents. This one has its own polls.
                        None => WindowNativeClock::Observation { from: answer.seen_from, until: answer.seen_until },
                    };
                    // One that began before the window and still goes on belongs to it.
                    if is_listed || incident_clock.overlaps(&request.window)? == Some(true) {
                        assembly.observe_incident(incident, description, capture).await?;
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
        let body = complete.then(|| body_fingerprint(capture)).transpose()?;
        let scope = D::captured_range(capture.source())?.scope_id;
        let key = (scope, description.analysis_id.clone());
        if let Some((index, previous)) = self.bodies.get(&key) {
            if body.as_ref().is_some_and(|body| body != previous) {
                return Err(DeliveryProblem::Conflict.error());
            }
            if body.is_some() {
                let previous: &mut D::Publication = &mut self.output[*index];
                previous.add_copy(analysis);
                return Ok(true);
            }
        }
        if let Some(body) = body {
            self.bodies.insert(key, (self.output.len(), body));
        }
        self.output.push(D::Publication::from_original(
            AnalysisContext { capture: analysis, description: description.clone() },
            target::<D>(capture.source())?.engine(),
            findings,
            changes,
            complete,
        ));
        Ok(true)
    }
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
        if !selected.was_asked_for(reference)? {
            (complete, *only_waits) = (false, false);
        } else if selected.selected(reference)?.is_none() {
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
    // Also what a reader without the originals may not see, or two answers that differ in it would pass for copies.
    culprit_protocol::capture_digest(&records)
}
