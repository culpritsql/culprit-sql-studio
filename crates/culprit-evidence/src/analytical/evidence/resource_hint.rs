use super::PublishedResourceHint;
use crate::delivery::{range::RangeDomain, recovery::CommittedRange};
use culprit_model::Result;
use culprit_protocol::IncidentDatabaseSelector;

/// Candidate fields must agree with independently reopened immutable metadata. This comparison does not replace
/// read_metadata's exact canonical publication proof or authorize any current database operation.
pub fn matches_resource_hint<D: RangeDomain>(hint: &PublishedResourceHint, range: &CommittedRange<D>) -> Result<bool> {
    let manifest = range.manifest();
    let Some(target) = D::target(&manifest.source) else { return Ok(false) };
    Ok(target.database().is_some()
        && hint.database == target.database().map(IncidentDatabaseSelector::from_route).transpose()?
        && hint.position.range_id == manifest.range_id
        && hint.manifest_sha256 == range.manifest_digest()
        && hint.position.resource_id == target.telemetry_id()?
        && hint.position.source_id == D::captured_range(&manifest.source)?.scope_id
        && hint.logical_source_id == D::logical_source_id(&manifest.source)?)
}
