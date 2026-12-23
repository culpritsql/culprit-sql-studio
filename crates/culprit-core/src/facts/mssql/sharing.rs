//! Bind the policy owner's typed native readers to the host observation union.
use super::MssqlFact;
use crate::facts::NativeSlot;
use crate::facts::{EngineFact, required::RequiredAnswers};
use crate::redact::visit::{visit_activity_context, visit_observation};
use crate::redact::{SourceLabels, redact_activity_context_for_sharing};
use crate::telemetry::{ActivityObservation, CachedRuntimeRead, SourceObservation, publication::PreparedNative};
use crate::{Observation, ObservationBody};
use culprit_model::MeasurementScope;
use culprit_model::{GrammarProfile, Result, SensitiveKind, StampLookup};
use culprit_mssql::redact::snapshot;
use culprit_protocol::{DefinitionFields, redact::FactShareDisposition};
use std::mem::discriminant;

impl RequiredAnswers for MssqlFact {
    fn snapshot_slot(&self) -> Option<(NativeSlot, (&str, MeasurementScope))> {
        Some((NativeSlot::Mssql(discriminant(self)), self.singleton_envelope()?))
    }

    fn redact_sample(&mut self, grammar: &GrammarProfile) {
        self.redact_sample(grammar);
    }

    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        self.record_definitions(fields);
    }

    fn prepare_publication(&self, row: &mut PreparedNative) -> Result<()> {
        crate::telemetry::publication::prepare_mssql_publication(self, row)
    }

    fn withdraw_for_sharing(&mut self, _: &StampLookup<'_>) -> FactShareDisposition {
        self.withdraw_for_sharing()
    }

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
    read.redact_uncaptured(
        labels,
        lookup,
        |description| match &mut description.observation {
            SourceObservation::Snapshot { snapshot: header, header: None, scope: None } => Some((
                &mut description.target,
                &mut description.partition,
                &mut description.source,
                header.sources.as_mut_slice(),
            )),
            _ => None,
        },
        |row| match &mut row.body {
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCachedRuntime(runtime))) => {
                Some(runtime.as_mut())
            }
            _ => None,
        },
    )
}
