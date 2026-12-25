//! Candidate times only bound discovery. Exact immutable native clocks select workload; older catalogs remain context.
use super::{
    ArchiveDomain, Assembly, DeliveryProblem, MAX_PUBLISHED_RESOURCE_PAGE_ROWS, PublishedResourceClock,
    PublishedResourceCursor, PublishedResourceRequest, Result, SelectedPublications, WarehouseWindowGap,
    WarehouseWindowQuery, WarehouseWindowView, WindowOriginal, families, invalid, metadata_reference,
};
use culprit_evidence::analytical::evidence::PublishedResourceContent;
use culprit_evidence::analytical::publication::PublishedSource;
use culprit_evidence::reader_contract::archive::ArchiveSource;
use culprit_protocol::{EvidenceGap, PublishedResourceGap};

pub(super) async fn discover<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<(bool, Option<PublishedResourceCursor>)> {
    let published = request.view.is_paged();
    let content = match request.view {
        WarehouseWindowView::PublishedAnswers => PublishedResourceContent::DerivedDiagnosis,
        WarehouseWindowView::EarlyWarnings => PublishedResourceContent::EarlyWarnings,
        WarehouseWindowView::CompatibleWorkload => PublishedResourceContent::All,
        WarehouseWindowView::QueryHistory => PublishedResourceContent::QueryHistory,
    };
    let mut selection = PublishedResourceRequest {
        as_of: request.as_of.clone(),
        window: Some(request.window.clone()),
        after: request.after.clone(),
        page_rows: if published { request.page_rows } else { MAX_PUBLISHED_RESOURCE_PAGE_ROWS },
    };
    let mut complete = true;
    loop {
        let SelectedPublications { report, metadata } = assembly
            .session
            .selected_resources(
                &selection,
                Some(request.resource.database.clone()),
                PublishedResourceClock::NativeWindowCandidates,
                content,
            )
            .await?;
        let unavailable =
            report.gaps.iter().filter(|gap| **gap != PublishedResourceGap::MoreCandidates).cloned().collect::<Vec<_>>();
        if !unavailable.is_empty() {
            complete = false;
            gaps.push(WarehouseWindowGap::PublicationDiscovery { gaps: unavailable });
        }
        for metadata in metadata {
            // Publication timestamps may be rounded. Only the authenticated
            // native interval can exclude adjacent hours before loading bodies.
            if request.view == WarehouseWindowView::QueryHistory
                && metadata.source().observation_envelope().native_clock().overlaps(&request.window)? == Some(false)
            {
                continue;
            }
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
                gaps.push(WarehouseWindowGap::OriginalLimit);
                return Ok((false, None));
            } else {
                assembly.metadata.insert(range, metadata);
            }
        }
        if published {
            if report.next.is_some() {
                gaps.push(WarehouseWindowGap::MorePublishedAnalyses);
            }
            if assembly.metadata.is_empty() && !was_analyzed(assembly, request, content, &selection).await? {
                gaps.push(WarehouseWindowGap::NoPublishedAnalyses);
            }
            return Ok((complete && report.next.is_none(), report.next));
        }
        let Some(next) = report.next else { break };
        if selection.after.as_ref().is_some_and(|previous| next.position <= previous.position) {
            return Err(DeliveryProblem::Conflict.error());
        }
        selection.after = Some(next);
    }
    if assembly.metadata.is_empty() {
        gaps.push(WarehouseWindowGap::NoPublishedOriginals);
    }
    Ok((complete, None))
}

/// Whether a window without a result was looked at. No warning is good news only if somebody analyzed the window.
async fn was_analyzed<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    content: PublishedResourceContent,
    selection: &PublishedResourceRequest,
) -> Result<bool> {
    if content != PublishedResourceContent::EarlyWarnings || selection.after.is_some() {
        return Ok(content == PublishedResourceContent::EarlyWarnings);
    }
    let any = assembly
        .session
        .selected_resources(
            &PublishedResourceRequest { page_rows: 1, ..selection.clone() },
            Some(request.resource.database.clone()),
            PublishedResourceClock::NativeWindowCandidates,
            PublishedResourceContent::DerivedDiagnosis,
        )
        .await?;
    Ok(!any.metadata.is_empty())
}

pub(super) fn select_history_revisions<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
) -> Result<Vec<culprit_protocol::CollectedWindowSupersession>> {
    if request.view != WarehouseWindowView::QueryHistory {
        return Ok(Vec::new());
    }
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

pub(super) async fn read_originals<D: ArchiveDomain>(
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
    for (range, original, families) in selections {
        if families.is_empty() {
            gaps.push(WarehouseWindowGap::UnsupportedOriginal { original });
            continue;
        }
        let Some(capture) = assembly.capture(&range, &families).await? else {
            gaps.push(WarehouseWindowGap::OriginalLimit);
            break;
        };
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
        originals.push(WindowOriginal {
            original,
            collection: capture.source().collection(),
            native_clock,
            read_complete: capture.is_read_complete(),
        });
    }
    Ok(originals)
}
