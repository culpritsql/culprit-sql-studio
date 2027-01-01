//! Published output remains tied to exact selected inputs. Neither arrival time nor a native label places a row.
use super::{
    Arc, ArchiveDomain, Assembly, DeliveryProblem, EvidenceCapture, EvidenceCaptureMetadata, EvidenceFamily,
    JsonSizeError, MAX_DERIVED_OUTPUT_BYTES, PublishedResourceRequest, PublishedResourceWindow, Result,
    WarehouseWindowGap, WarehouseWindowQuery, WindowOriginal, capacity, invalid, reference,
    selection::{self, Listing},
    whole_capture,
};
use crate::replay::{resources::selection_of, session::NamedCapture, target};
use culprit_evidence::analytical::publication::PublishedSource;
use culprit_evidence::analytical::ranked_answers::CountedCase;
use culprit_evidence::{
    delivery::evidence::range_id_for,
    reader_contract::archive::{
        AnalysisContext, ArchivedChange, ArchivedFinding, ArchivedIncident, ArchivedRow, PublishedAnswers,
    },
};
use culprit_model::{UtcInstant, derived_diagnosis::DerivedInputRole};
use culprit_protocol::{
    DiagnosticEvidenceRef, EvidenceGap, EvidenceGapReason, IncidentDatabaseSelector, IncidentEvidenceAvailability,
    IncidentReadGap, MAX_DIAGNOSTIC_ANCESTRY_LINKS, PublishedResourceGap, UnreadCase, UnreadReason, WindowNativeClock,
    WindowRowPlacement, WindowRowTime, derived_diagnosis::RankedAnswer,
};
use std::collections::{BTreeMap, BTreeSet};
mod placement;
use placement::{AnalysisTime, ObservationTimes};

/// What one page has of the analyses that it lists.
pub(super) struct ReadPage<D: ArchiveDomain> {
    published: Published<D>,
    pub(super) originals: Vec<WindowOriginal<D::Collection>>,
    /// The cases of the listed ones that it got to, each with the ID of the analysis.
    answered: Vec<(String, CountedCase)>,
    /// How many of the listed ones it got to.
    pub(super) included: usize,
    /// Something had no room any more.
    pub(super) is_cut: bool,
    /// Every capture that the list names was there.
    pub(super) complete: bool,
}

/// What a finished page tells.
pub(super) struct PageAnswers<D: ArchiveDomain> {
    pub(super) published: Vec<D::Publication>,
    pub(super) originals: Vec<WindowOriginal<D::Collection>>,
    pub(super) answered: Vec<(String, CountedCase)>,
}

impl<D: ArchiveDomain> ReadPage<D> {
    /// `originals` are what was read before any analysis. They are an answer of their own.
    pub(super) fn begin(originals: Vec<WindowOriginal<D::Collection>>, complete: bool) -> Self {
        Self { published: Published::default(), originals, answered: vec![], included: 0, is_cut: false, complete }
    }

    pub(super) fn into_answers(self) -> PageAnswers<D> {
        PageAnswers { published: self.published.output, originals: self.originals, answered: self.answered }
    }

    /// Read the listed analyses one after the other until `limit` of them are included. When the allowance ends, the page
    /// ends too, before the analysis that had no room any more. The next page begins with that one, so it is neither lost
    /// nor half told.
    pub(super) async fn read(
        &mut self,
        assembly: &mut Assembly<'_, D>,
        request: &WarehouseWindowQuery,
        listing: &Listing,
        limit: usize,
        gaps: &mut Vec<WarehouseWindowGap>,
    ) -> Result<()> {
        for listed in listing.analyses.iter().take(limit).skip(self.included) {
            if self.is_cut || self.included > 0 && assembly.session.is_nearly_spent() {
                self.is_cut = true;
                break;
            }
            let mark = (gaps.len(), assembly.gaps.len());
            match assembly.named_analysis(&listed.range_id, request).await? {
                Named::NotCommitted => {
                    self.note_missing(gaps);
                    let missing = whole_capture(EvidenceGapReason::OriginalNotCommitted);
                    gaps.extend(
                        listed
                            .cases
                            .iter()
                            .map(|case| unread(case, None, UnreadReason::of(std::slice::from_ref(&missing)))),
                    );
                }
                // The list calls something an analysis that is none.
                Named::Damaged | Named::NotWanted => {
                    let seen_until = listed.cases.iter().map(|case| case.seen_until.canonical()).max();
                    assembly.damaged.insert_capture(&listed.range_id, seen_until.as_deref());
                    gaps.extend(listed.cases.iter().map(|case| unread(case, None, UnreadReason::Damaged)));
                }
                // Nothing was read, so there is no answer that the error would hide.
                Named::NoRoom if self.included == 0 && self.originals.is_empty() => return Err(capacity()),
                Named::NoRoom => {
                    self.is_cut = true;
                    break;
                }
                Named::Read(capture) => {
                    let original = selection::original(&capture, reference(&capture)?, request, gaps)?;
                    let is_first = self.included == 0;
                    let has_room =
                        self.published.add(assembly, &capture, &listed.cases, is_first, request, gaps).await?;
                    if !has_room {
                        gaps.truncate(mark.0);
                        assembly.gaps.truncate(mark.1);
                        assembly.captures.remove(&listed.range_id);
                        self.is_cut = true;
                        break;
                    }
                    self.originals.push(original);
                    let description = capture.source().observation_envelope().diagnosis().ok_or_else(invalid)?;
                    let cases = listed.cases.iter().map(|case| (description.analysis_id.clone(), case.clone()));
                    self.answered.extend(cases);
                }
            }
            self.included += 1;
            self.is_cut |= assembly.is_limited;
        }
        Ok(())
    }

    /// The warehouse named a capture that the recovery store doesn't have.
    pub(super) fn note_missing(&mut self, gaps: &mut Vec<WarehouseWindowGap>) {
        gaps.push(WarehouseWindowGap::PublicationDiscovery { gaps: vec![PublishedResourceGap::OriginalUnavailable] });
        self.complete = false;
    }
}

/// What came of a capture that the warehouse named for the window.
pub(super) enum Named<D: ArchiveDomain> {
    Read(Arc<EvidenceCapture<D>>),
    NotCommitted,
    NotWanted,
    /// The recovery store can't say what it was, or it isn't what the warehouse says of it.
    Damaged,
    NoRoom,
}

impl<D: ArchiveDomain> Assembly<'_, D> {
    async fn named_analysis(&mut self, range: &str, request: &WarehouseWindowQuery) -> Result<Named<D>> {
        const FAMILIES: [EvidenceFamily; 3] =
            [EvidenceFamily::DerivedIncidents, EvidenceFamily::DerivedFindings, EvidenceFamily::DerivedChanges];
        let is_analysis = |source: &D::Source| source.observation_envelope().diagnosis().is_some();
        self.named(range, request, |source| Ok(if is_analysis(source) { FAMILIES.to_vec() } else { vec![] })).await
    }

    /// The warehouse only named the range. Its capture says whether it belongs to this database or its servers, and `choose` which of its
    /// rows are worth a read.
    pub(super) async fn named(
        &mut self,
        range: &str,
        request: &WarehouseWindowQuery,
        choose: impl FnOnce(&D::Source) -> Result<Vec<EvidenceFamily>>,
    ) -> Result<Named<D>> {
        let capture = match self.session.read_named(range, choose).await {
            Ok(NamedCapture::Read(capture)) => capture,
            Ok(NamedCapture::Missing(EvidenceGapReason::Damaged)) => return Ok(Named::Damaged),
            Ok(NamedCapture::Missing(_)) => return Ok(Named::NotCommitted),
            Ok(NamedCapture::NotWanted) => return Ok(Named::NotWanted),
            Err(error) if self.stops_at(&error) => return Ok(Named::NoRoom),
            Err(error) => return Err(error),
        };
        let own = IncidentDatabaseSelector::of(target::<D>(capture.source())?)?.ok_or_else(invalid)?;
        let is_asked_for = (own == request.resource.database || self.servers.contains(&own))
            && PublishedResourceRequest { window: None, after: None, ..selection_of(request) }
                .accepts_acquisition(capture.collected_from(), capture.collected_until());
        if !is_asked_for {
            return Ok(Named::Damaged);
        }
        let capture = Arc::new(*capture);
        self.metadata.remove(range);
        self.captures.insert(range.into(), capture.clone());
        Ok(Named::Read(capture))
    }
}

struct Published<D: ArchiveDomain> {
    output: Vec<D::Publication>,
    /// Two captures of one analysis have the same rows. By its scope and ID: its place in the output, and its rows.
    bodies: BTreeMap<(String, String), (usize, String)>,
}

impl<D: ArchiveDomain> Default for Published<D> {
    fn default() -> Self {
        Self { output: Vec::new(), bodies: BTreeMap::new() }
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
                IncidentEvidenceAvailability::Authenticated | IncidentEvidenceAvailability::Published => {}
                IncidentEvidenceAvailability::Unavailable { gaps } => {
                    complete = false;
                    only_waits &= EvidenceGap::not_visible_yet(&gaps);
                }
                IncidentEvidenceAvailability::LimitReached => (complete, only_waits) = (false, false),
            }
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
        let mut incidents = Vec::new();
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
                        let proven = assembly.observe_incident(incident, description, capture).await?;
                        incidents.push((incident.reading().answer, proven.err()));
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
        let context = AnalysisContext { capture: analysis.clone(), description: description.clone() };
        let owner = target::<D>(capture.source())?.engine();
        let publication = D::Publication::from_original(context, owner, findings, changes, complete);
        note_unread(cases, &incidents, &publication, capture.gaps(), gaps)?;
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
        self.output.push(publication);
        Ok(true)
    }
}

/// Names each case that the page has because of this analysis and that no row of it tells.
fn note_unread<P: PublishedAnswers>(
    cases: &[CountedCase],
    incidents: &[(RankedAnswer, Option<UnreadReason>)],
    publication: &P,
    missing: &[EvidenceGap],
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<()> {
    let findings = publication.readings()?;
    let told = findings.iter().map(|reading| (&reading.answer, None));
    let told: Vec<_> = incidents.iter().map(|(answer, why)| (answer, why.as_ref())).chain(told).collect();
    for case in cases {
        match told.iter().find(|(answer, _)| answer.kind == case.kind && answer.case_id == case.case_id) {
            Some((_, None)) => {}
            Some((answer, Some(why))) => gaps.push(unread(case, Some(&answer.title), (*why).clone())),
            None => gaps.push(unread(case, None, UnreadReason::of(missing))),
        }
    }
    Ok(())
}

fn unread(case: &CountedCase, title: Option<&str>, reason: UnreadReason) -> WarehouseWindowGap {
    let CountedCase { kind, case_id, seen_from, seen_until, readings: _ } = case;
    let case = UnreadCase {
        kind: *kind,
        case_id: case_id.clone(),
        title: title.map(str::to_owned),
        seen_from: seen_from.clone(),
        seen_until: seen_until.clone(),
        reason,
    };
    WarehouseWindowGap::UnreadCase { case: Box::new(case) }
}

pub(super) fn place<D: ArchiveDomain>(
    assembly: &Assembly<'_, D>,
    output: &mut [D::Publication],
    gaps: &mut Vec<WarehouseWindowGap>,
    window: &PublishedResourceWindow,
) -> Result<()> {
    let (mut placed, mut of_several_times) = (BTreeSet::new(), BTreeSet::new());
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
        let copies = analysis.copies().iter().map(|copy| copy.capture.observation_id.clone());
        let native_clock = match basis.of_the_analysis() {
            AnalysisTime::At(clock) => {
                placed.extend(copies);
                clock
            }
            AnalysisTime::Several => {
                of_several_times.extend(copies);
                WindowNativeClock::Unknown
            }
            AnalysisTime::Unknown => WindowNativeClock::Unknown,
        };
        analysis.set_clock(native_clock, window)?;
        for (finding, placement) in analysis.findings_mut() {
            *placement = basis.finding(finding.references(), placement.read_complete, window)?;
        }
    }
    gaps.retain(|gap| {
        !matches!(gap, WarehouseWindowGap::UnplacedNativeClock { original }
            if placed.contains(&original.capture.observation_id))
    });
    for gap in gaps {
        if let WarehouseWindowGap::UnplacedNativeClock { original } = gap
            && of_several_times.contains(&original.capture.observation_id)
        {
            *gap = WarehouseWindowGap::AnalysisOfSeveralTimes { analysis: original.clone() };
        }
    }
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
        match selected.availability(reference)? {
            IncidentEvidenceAvailability::Authenticated | IncidentEvidenceAvailability::Published => {}
            IncidentEvidenceAvailability::LimitReached => (complete, *only_waits) = (false, false),
            IncidentEvidenceAvailability::Unavailable { gaps } => {
                *only_waits &= EvidenceGap::not_visible_yet(&gaps);
                assembly.note(IncidentReadGap::OriginalUnavailable { reference: Box::new(reference.clone()), gaps });
                complete = false;
            }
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
