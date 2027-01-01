//! Candidate times only bound discovery. Exact immutable native clocks select the query history of a window.
use super::{
    ArchiveDomain, Assembly, Captured, DeliveryProblem, EvidenceCapture, EvidenceCaptureMetadata,
    MAX_PUBLISHED_RESOURCE_PAGE_ROWS, PublishedResourceClock, PublishedResourceCursor, PublishedResourceRequest,
    Result, SelectedPublications, WarehouseWindowGap, WarehouseWindowQuery, WindowOriginal, capacity, families,
    invalid, metadata_reference, whole_capture,
};
use crate::replay::resources::selection_of;
use culprit_evidence::analytical::evidence::{CountedWindow, PublishedResourceContent};
use culprit_evidence::analytical::publication::PublishedSource;
use culprit_evidence::analytical::ranked_answers::CountedCase;
use culprit_evidence::reader_contract::archive::ArchiveSource;
use culprit_protocol::{
    DiagnosticCaptureRef, EvidenceGap, EvidenceGapReason, PublishedResourceGap, PublishedResourcePosition,
};
use std::iter;

/// One page of analyses in the order in which they are read, and what the warehouse says about the whole window.
pub(super) struct Listing {
    pub(super) analyses: Vec<Listed>,
    pub(super) has_more: bool,
    /// Every publication that the warehouse named is there.
    pub(super) complete: bool,
    pub(super) counted: Option<CountedWindow>,
    selection_key: String,
}

pub(super) struct Listed {
    pub(super) range_id: String,
    pub(super) cases: Vec<CountedCase>,
    /// The cases of the window on the pages before this analysis and before it on this page.
    pub(super) cases_before: u32,
    position: PublishedResourcePosition,
}

impl Listing {
    /// Where to go on if the page ends with its analysis number `included`, or `None` if nothing follows.
    pub(super) fn next(&self, included: usize) -> Option<PublishedResourceCursor> {
        let follows = self.has_more || included < self.analyses.len();
        let last = included.checked_sub(1).and_then(|place| self.analyses.get(place)).filter(|_| follows)?;
        Some(PublishedResourceCursor { selection_key: self.selection_key.clone(), position: last.position.clone() })
    }
}

/// The analyses of the window, the one with the worst case first. One that found nothing never hides one that did.
pub(super) async fn answers<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<Listing> {
    let servers = assembly.servers();
    let (mut page, selection_key) = assembly.session.window_analyses(request, &servers).await?;
    assembly.damaged.append(&mut page.damaged);
    let is_first = request.after.is_none();
    let counted = (is_first || !page.listed.is_empty()).then_some(page.counted);
    if is_first {
        // The first page speaks for the whole window. The others belong to the same answer.
        note_arrival(assembly, request, Some(page.counted), gaps).await?;
    }
    let analyses = page.listed.into_iter().map(|listed| Listed {
        cases_before: listed.cases_before(),
        cases: listed.cases,
        // The order of this list is its own, so the range alone says where to go on.
        position: PublishedResourcePosition {
            resource_id: listed.range_id.clone(),
            source_id: listed.range_id.clone(),
            range_id: listed.range_id.clone(),
        },
        range_id: listed.range_id,
    });
    Ok(Listing { analyses: analyses.collect(), has_more: page.has_more, complete: true, counted, selection_key })
}

/// The analyses with an early warning that still stands.
pub(super) async fn warnings<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<Listing> {
    let servers = assembly.servers();
    let databases = iter::once(request.resource.database.clone()).chain(servers.clone()).collect();
    let SelectedPublications { selection_key, report, metadata, mut damaged } = assembly
        .session
        .selected_resources(
            &selection_of(request),
            databases,
            PublishedResourceClock::NativeWindowCandidates,
            PublishedResourceContent::EarlyWarnings,
        )
        .await?;
    assembly.damaged.append(&mut damaged);
    let complete = note_unavailable(&report.gaps, gaps);
    let analyses = report.resources.iter().map(|resource| Listed {
        range_id: resource.position.range_id.clone(),
        cases: vec![],
        cases_before: 0,
        position: resource.position.clone(),
    });
    let analyses = analyses.collect();
    for metadata in metadata {
        keep(assembly, metadata)?;
    }
    if request.after.is_none() {
        // No warning is good news only if somebody looked at the window, and if everything that was found has arrived.
        let window = WarehouseWindowQuery { page_rows: 1, ..request.clone() };
        let counted = assembly.session.window_analyses(&window, &servers).await?.0.counted;
        note_arrival(assembly, request, Some(counted), gaps).await?;
    }
    Ok(Listing { analyses, has_more: report.next.is_some(), complete, counted: None, selection_key })
}

/// What of the window is still on its way. `counted` are its analyses, for a read that answers from them.
pub(super) async fn note_arrival<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    counted: Option<CountedWindow>,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<()> {
    let mut arrival = assembly.session.window_arrival(request).await?;
    gaps.extend(arrival.gaps(request, counted)?);
    // The other views read the query history itself, and that list has already named the damaged ones among its rows.
    if request.view.is_paged() {
        assembly.damaged.append(&mut arrival.damaged);
    }
    Ok(())
}

/// False if a publication that the warehouse named isn't there. The window tells of all its damaged rows at once.
fn note_unavailable(found: &[PublishedResourceGap], gaps: &mut Vec<WarehouseWindowGap>) -> bool {
    use PublishedResourceGap::{DamagedRows, MoreCandidates};
    let is_told_elsewhere = |gap: &PublishedResourceGap| matches!(gap, MoreCandidates | DamagedRows { .. });
    let unavailable: Vec<_> = found.iter().filter(|gap| !is_told_elsewhere(gap)).cloned().collect();
    let complete = unavailable.is_empty();
    if !complete {
        gaps.push(WarehouseWindowGap::PublicationDiscovery { gaps: unavailable });
    }
    complete
}

/// False if there is no room for another one.
fn keep<D: ArchiveDomain>(assembly: &mut Assembly<'_, D>, metadata: EvidenceCaptureMetadata<D>) -> Result<bool> {
    let range = metadata.range_id().to_owned();
    if let Some(known) = assembly.metadata.get(&range) {
        if known.capture() != metadata.capture()
            || known.capture_manifest_sha256() != metadata.capture_manifest_sha256()
            || known.source() != metadata.source()
            || known.collected_from() != metadata.collected_from()
            || known.collected_until() != metadata.collected_until()
        {
            return Err(invalid());
        }
    } else if assembly.metadata.len() + assembly.captures.len() >= assembly.capture_limit {
        return Ok(false);
    } else {
        assembly.metadata.insert(range, metadata);
    }
    Ok(true)
}

/// The query history of a window.
pub(super) struct Histories<D: ArchiveDomain> {
    pub(super) originals: Vec<WindowOriginal<D::Collection>>,
    pub(super) superseded: Vec<culprit_protocol::CollectedWindowSupersession>,
    /// Every read of it that the warehouse named was there.
    pub(super) complete: bool,
}

/// Read the whole query history of the window. A part of it isn't the workload of the window, so without room for all of
/// it there is no answer.
pub(super) async fn histories<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<Histories<D>> {
    let complete = discover_histories(assembly, request, gaps).await?;
    let superseded = select_history_revisions(assembly, request)?;
    let originals = read_originals(assembly, request, gaps).await?;
    if assembly.is_limited {
        return Err(capacity());
    }
    Ok(Histories { originals, superseded, complete })
}

/// False if something of it is missing.
async fn discover_histories<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<bool> {
    let mut selection =
        PublishedResourceRequest { page_rows: MAX_PUBLISHED_RESOURCE_PAGE_ROWS, ..selection_of(request) };
    let mut complete = true;
    loop {
        let SelectedPublications { report, metadata, mut damaged, .. } = assembly
            .session
            .selected_resources(
                &selection,
                vec![request.resource.database.clone()],
                PublishedResourceClock::NativeWindowCandidates,
                PublishedResourceContent::QueryHistory,
            )
            .await?;
        assembly.damaged.append(&mut damaged);
        complete &= note_unavailable(&report.gaps, gaps);
        for metadata in metadata {
            // Publication timestamps may be rounded. Only the authenticated
            // native interval can exclude adjacent hours before loading bodies.
            if metadata.source().observation_envelope().native_clock().overlaps(&request.window)? == Some(false) {
                continue;
            }
            if !keep(assembly, metadata)? {
                gaps.push(WarehouseWindowGap::OriginalLimit);
                return Ok(false);
            }
        }
        let Some(next) = report.next else { break };
        if selection.after.as_ref().is_some_and(|previous| next.position <= previous.position) {
            return Err(DeliveryProblem::Conflict.error());
        }
        selection.after = Some(next);
    }
    Ok(complete)
}

fn select_history_revisions<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
) -> Result<Vec<culprit_protocol::CollectedWindowSupersession>> {
    let headers = assembly
        .metadata
        .values()
        .map(|metadata| Ok((metadata_reference(metadata)?, metadata.source())))
        .collect::<Result<Vec<_>>>()?;
    let superseded = culprit_evidence::original_projection::window::history_supersessions::<D>(
        &request.window,
        headers.iter().map(|(receipt, source)| (receipt, *source)),
        &|| assembly.session.check(),
    )?;
    let skipped = superseded
        .iter()
        .map(|change| &change.previous.capture.observation_id)
        .collect::<std::collections::BTreeSet<_>>();
    assembly.metadata.retain(|_, metadata| !skipped.contains(&metadata.capture().observation_id));
    Ok(superseded)
}

async fn read_originals<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<Vec<WindowOriginal<D::Collection>>> {
    let selections = assembly
        .metadata
        .values()
        .map(|metadata| {
            Ok((metadata.range_id().to_owned(), metadata_reference(metadata)?, families::<D>(metadata.source())))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut originals = Vec::new();
    for (range, original_reference, families) in selections {
        if families.is_empty() {
            gaps.push(WarehouseWindowGap::UnsupportedOriginal { original: original_reference });
            continue;
        }
        let capture = match assembly.capture(&range, &families).await? {
            Captured::Read(capture) => capture,
            Captured::NoRoom => {
                gaps.push(WarehouseWindowGap::OriginalLimit);
                break;
            }
            Captured::Unavailable(reason) => {
                if reason == EvidenceGapReason::Damaged {
                    assembly.damaged.insert_capture(&range, None);
                }
                let missing = vec![whole_capture(reason)];
                gaps.push(WarehouseWindowGap::OriginalUnavailable { original: original_reference, gaps: missing });
                continue;
            }
        };
        originals.push(original(&capture, original_reference, request, gaps)?);
    }
    Ok(originals)
}

/// How much of a capture was there, and which time it is about.
pub(super) fn original<D: ArchiveDomain>(
    capture: &EvidenceCapture<D>,
    original: DiagnosticCaptureRef,
    request: &WarehouseWindowQuery,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<WindowOriginal<D::Collection>> {
    let observation = capture.source().observation_envelope();
    let native_clock = observation.native_clock();
    if native_clock.overlaps(&request.window)?.is_none() && observation.diagnosis().is_none() {
        gaps.push(WarehouseWindowGap::UnplacedNativeClock { original: original.clone() });
    }
    if !capture.is_read_complete() {
        let original = original.clone();
        gaps.push(match EvidenceGap::not_visible_yet(capture.gaps()) {
            true => WarehouseWindowGap::NotVisibleYet { capture: original },
            false => WarehouseWindowGap::OriginalUnavailable { original, gaps: capture.gaps().to_vec() },
        });
    }
    Ok(WindowOriginal {
        original,
        collection: capture.source().collection(),
        native_clock,
        read_complete: capture.is_read_complete(),
    })
}
