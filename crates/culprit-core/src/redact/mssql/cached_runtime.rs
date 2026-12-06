//! Share numerical cache-entry facts without exposing read endpoints, physical owners or private source labels.
use super::super::{redact_partition, redact_target};
use crate::{ResetMarker, Result, SourceOutcome, telemetry::*};
use culprit_model::{SensitiveKind, StampLookup};
use std::collections::BTreeSet;

pub(crate) fn redact(
    sources: &mut [SourceOutcome],
    read: &mut CachedRuntimeRead,
    lookup: &StampLookup<'_>,
) -> Result<()> {
    let valid = read.is_valid();
    let mut labels = BTreeSet::from([read.description.source.as_str()]);
    if let Some(header) = read.description.observation.snapshot() {
        labels.extend(header.sources.iter().map(|source| source.source.as_str()));
    }
    labels.extend(read.observations.iter().map(|row| row.source.as_str()));
    for source in sources.iter_mut() {
        if labels.contains(source.source.as_str()) {
            source.source = culprit_model::SourceId::try_from(source_label(&source.source, lookup))?;
        }
    }
    drop(labels);
    if !valid || matches!(read.origin, CachedRuntimeReadOrigin::Captured { .. }) {
        return Err(CollectionStop::InvalidPage.error());
    }
    redact_target(&mut read.description.target, lookup);
    redact_partition(&mut read.description.partition, lookup);
    read.description.source = source_label(&read.description.source, lookup);
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut read.description.observation
    else {
        return Err(CollectionStop::InvalidPage.error());
    };
    for source in &mut header.sources {
        source.source = source_label(&source.source, lookup);
    }
    for row in &mut read.observations {
        row.source = source_label(&row.source, lookup).into();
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

fn source_label(value: &str, lookup: &StampLookup<'_>) -> String {
    if value == crate::source_id::PLAN_CACHE { value.into() } else { lookup.mask(SensitiveKind::SourceName, value) }
}
