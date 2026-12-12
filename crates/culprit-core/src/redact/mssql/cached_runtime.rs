//! Share numerical cache-entry facts without exposing read endpoints, physical owners or private source labels.
use super::super::{SourceLabels, redact_partition, redact_target};
use crate::{ResetMarker, Result, telemetry::*};
use culprit_model::{SensitiveKind, StampLookup};

pub(crate) fn redact(
    sources: &mut SourceLabels<'_, '_>,
    read: &mut CachedRuntimeRead,
    lookup: &StampLookup<'_>,
) -> Result<()> {
    if !read.is_valid() || matches!(read.origin, CachedRuntimeReadOrigin::Captured { .. }) {
        return Err(CollectionStop::InvalidPage.error());
    }
    redact_target(&mut read.description.target, lookup);
    redact_partition(&mut read.description.partition, lookup);
    read.description.source = sources.name(&read.description.source);
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut read.description.observation
    else {
        return Err(CollectionStop::InvalidPage.error());
    };
    for source in &mut header.sources {
        source.source = sources.name(&source.source);
    }
    for row in &mut read.observations {
        sources.observation(row);
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlCachedRuntime(runtime),
        )) = &mut row.body
        else {
            return Err(CollectionStop::InvalidPage.error());
        };
        if let ResetMarker::Generation(generation) = &mut runtime.reset {
            *generation = lookup.mask(SensitiveKind::ResetGeneration, generation);
        }
        // Native handles/hashes have a closed hexadecimal representation. Keep their opaque equality, clocks
        // and numerical generations; no statement text, actor label or arbitrary property bag is present.
    }
    read.is_valid().then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
}
