//! Bind an authenticated single-stream history to SQL Server's typed fragment report inputs.
use crate::telemetry::{CapturedQueryHistoryRead, CapturedReadRef, CollectionDescription};
use culprit_model::{Result, error_detail::CollectionStop, locate_error};
use culprit_mssql::query_store::fragments::FragmentRead;
use culprit_protocol::TelemetryStream;

pub(super) fn bind(
    read: &CapturedQueryHistoryRead,
    stream: TelemetryStream,
) -> Result<FragmentRead<CapturedReadRef, CollectionDescription>> {
    if read.stream() != Some(stream) || !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let selected_rows =
        read.read.captured_rows(stream).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    Ok(FragmentRead {
        source: read.description.source.clone(),
        selected_rows,
        read_complete: read.read_complete,
        references_complete: read.reference_coverage.complete,
        read: Box::new(read.read.clone()),
        description: Box::new(read.description.clone()),
        collected_from: read.collected_from.clone(),
        collected_until: read.collected_until.clone(),
    })
}
