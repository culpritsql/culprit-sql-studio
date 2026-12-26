//! What was measured in a window, and what was found in it. The whole query history comes first. The rest is read in the
//! order in which it helps, and the answer says where the allowance ended: the worst cases, the catalogs that the query
//! history is explained with, the other captures of the window, and then the remaining analyses.
use super::{
    ArchiveDomain, Assembly, MAX_PUBLISHED_RESOURCE_PAGE_ROWS, Result, WarehouseWindowGap, WarehouseWindowQuery,
    families, invalid,
    published::{Named, ReadPage},
    reference,
    selection::{self, Histories, Listing},
};
use culprit_model::UtcInstant;

pub(super) struct Workload<D: ArchiveDomain> {
    pub(super) page: ReadPage<D>,
    pub(super) listing: Listing,
    pub(super) superseded: Vec<culprit_protocol::CollectedWindowSupersession>,
}

pub(super) async fn read<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<Workload<D>> {
    let Histories { originals, superseded, complete } = selection::histories(assembly, request, gaps).await?;
    let catalogs_as_of = read_at(assembly, request)?;
    // This view has no pages, so the list goes as far as one can.
    let whole = WarehouseWindowQuery { page_rows: MAX_PUBLISHED_RESOURCE_PAGE_ROWS, ..request.clone() };
    let listing = selection::answers(assembly, &whole, gaps).await?;
    let mut page = ReadPage::begin(originals, complete && listing.complete);
    page.read(assembly, request, &listing, request.page_rows as usize, gaps).await?;
    if !page.is_cut {
        read_parts(assembly, request, catalogs_as_of, &mut page, gaps).await?;
    }
    page.read(assembly, request, &listing, listing.analyses.len(), gaps).await?;
    Ok(Workload { page, listing, superseded })
}

/// When the query histories were read. Without any, the catalogs are those of the end of the window.
fn read_at<D: ArchiveDomain>(assembly: &Assembly<'_, D>, request: &WarehouseWindowQuery) -> Result<Vec<UtcInstant>> {
    let instant = |at: &str| UtcInstant::parse(at).map_err(|_| invalid());
    let mut moments =
        assembly.captures.values().map(|history| instant(history.collected_from())).collect::<Result<Vec<_>>>()?;
    if moments.is_empty() {
        moments.push(instant(&request.window.until)?);
    }
    moments.sort();
    moments.dedup();
    Ok(moments)
}

async fn read_parts<D: ArchiveDomain>(
    assembly: &mut Assembly<'_, D>,
    request: &WarehouseWindowQuery,
    catalogs_as_of: Vec<UtcInstant>,
    page: &mut ReadPage<D>,
    gaps: &mut Vec<WarehouseWindowGap>,
) -> Result<()> {
    let mut parts = assembly.session.window_parts(request, catalogs_as_of).await?;
    assembly.damaged.append(&mut parts.damaged);
    for range in &parts.range_ids {
        if assembly.session.is_nearly_spent() || assembly.captures.len() >= assembly.capture_limit {
            page.is_cut = true;
            return Ok(());
        }
        let is_known = assembly.captures.contains_key(range);
        let choose = |source: &D::Source| Ok(if D::tells_of(source) { families::<D>(source) } else { vec![] });
        match assembly.named(range, request, choose).await? {
            Named::NotWanted => {}
            Named::NotCommitted => page.note_missing(gaps),
            Named::Damaged => assembly.damaged.insert_capture(range, None),
            Named::NoRoom => {
                page.is_cut = true;
                return Ok(());
            }
            Named::Read(_) if is_known => {}
            Named::Read(capture) => {
                page.originals.push(selection::original(&capture, reference(&capture)?, request, gaps)?);
            }
        }
    }
    page.is_cut = parts.has_more;
    Ok(())
}
