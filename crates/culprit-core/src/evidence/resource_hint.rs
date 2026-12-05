use culprit_evidence::analytical::evidence::PublishedResourceHint;
use culprit_model::Result;
use culprit_protocol::IncidentDatabaseSelector;

/// Candidate fields must agree with independently reopened immutable metadata. This comparison does not replace
/// read_metadata's exact canonical publication proof or authorize any current database operation.
pub fn matches_resource_hint(hint: &PublishedResourceHint, range: &super::CommittedRange) -> Result<bool> {
    let manifest = range.manifest();
    Ok(manifest.source.target.database().is_some()
        && hint.database == manifest.source.target.database().map(IncidentDatabaseSelector::from_route).transpose()?
        && hint.position.range_id == manifest.range_id
        && hint.manifest_sha256 == range.manifest_digest()
        && hint.position.resource_id == manifest.source.target.telemetry_id()?
        && hint.position.source_id == manifest.source.captured_range()?.scope_id
        && hint.logical_source_id == manifest.source.logical_source_id()?)
}
