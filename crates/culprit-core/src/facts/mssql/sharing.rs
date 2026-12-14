//! Bind the policy owner's typed native readers to the host observation union.
use super::MssqlFact;
use crate::facts::EngineFact;
use crate::redact::visit::{visit_activity_context, visit_observation};
use crate::redact::{SourceLabels, redact_activity_context_for_sharing};
use crate::telemetry::{ActivityObservation, CachedRuntimeRead, SourceObservation};
use crate::{Observation, ObservationBody};
use culprit_model::{GrammarProfile, Result, SensitiveKind, StampLookup};
use culprit_mssql::redact::snapshot;
use culprit_protocol::{CollectionStop, redact::FactShareDisposition};

pub(in crate::facts) trait SharedSnapshot {
    fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str));
    fn redact_for_sharing(
        &mut self,
        grammar: &GrammarProfile,
        database: &culprit_model::DatabaseIdentity,
        source: &mut culprit_protocol::ObservedSourceId,
        labels: &mut SourceLabels<'_, '_>,
        lookup: &StampLookup<'_>,
    ) -> FactShareDisposition;
}

impl SharedSnapshot for MssqlFact {
    fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        match self {
            MssqlFact::CachedRuntime(read) => {
                let description = &read.description;
                let sources = description.observation.snapshot().map_or(&[][..], |header| header.sources.as_slice());
                snapshot::visit_cache(
                    &description.target,
                    &description.partition,
                    &description.source,
                    sources,
                    &read.observations,
                    visit_observation,
                    visit,
                );
            }
            _ => self.visit_native_sensitive(visit, visit_activity_context, visit_observation),
        }
    }

    fn redact_for_sharing(
        &mut self,
        grammar: &GrammarProfile,
        database: &culprit_model::DatabaseIdentity,
        source: &mut culprit_protocol::ObservedSourceId,
        labels: &mut SourceLabels<'_, '_>,
        lookup: &StampLookup<'_>,
    ) -> FactShareDisposition {
        let request = |request: &mut ActivityObservation| {
            request.redact_for_grammar(grammar);
            redact_activity_context_for_sharing(request, lookup);
        };
        let compiler_row = |row: &mut Observation| {
            if let ObservationBody::Engine(EngineFact::Mssql(fact)) = &mut row.body {
                fact.redact_compilation_sample(grammar, request);
            }
        };
        match self {
            MssqlFact::CachedRuntime(read) => {
                let result = labels.try_read(|labels| project_cache(read, labels, lookup));
                snapshot::cached_runtime_disposition(source, result)
            }
            _ => self.redact_native_for_sharing(database, labels, lookup, request, compiler_row),
        }
    }
}

fn project_cache(
    read: &mut CachedRuntimeRead,
    labels: &mut SourceLabels<'_, '_>,
    lookup: &StampLookup<'_>,
) -> Result<()> {
    // Captured reads are indivisible. A new source or key must never acquire
    // the original receipt, nor repair an invalid uncaptured payload.
    if !read.is_valid() || read.is_captured() {
        return Err(CollectionStop::InvalidPage.error());
    }
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut read.description.observation
    else {
        return Err(CollectionStop::InvalidPage.error());
    };
    snapshot::CacheRead {
        target: &mut read.description.target,
        partition: &mut read.description.partition,
        source: &mut read.description.source,
        sources: &mut header.sources,
        observations: &mut read.observations,
    }
    .redact(labels, lookup, |row| match &mut row.body {
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCachedRuntime(runtime))) => Some(runtime.as_mut()),
        _ => None,
    })?;
    read.is_valid().then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
}
