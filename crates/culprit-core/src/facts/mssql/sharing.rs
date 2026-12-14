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
        let compiler_row = |row: &Observation, visit: &mut dyn FnMut(SensitiveKind, &str)| {
            visit_observation(row, visit);
            if let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::CompilerWaiter(waiter))) = &row.body {
                visit_activity_context(&waiter.request, visit);
            }
        };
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
                    |row, visit| {
                        visit_observation(row, visit);
                        match &row.body {
                            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCachedRuntime(runtime))) => {
                                Some(runtime.as_ref())
                            }
                            _ => None,
                        }
                    },
                    visit,
                );
            }
            MssqlFact::CompilerAdmission(read) => snapshot::visit_compilation(
                &read.source,
                read.context.as_ref(),
                &read.observations,
                compiler_row,
                visit,
            ),
            MssqlFact::QueryCompilation(read) => snapshot::visit_compilation(
                &read.source,
                read.context.as_ref(),
                &read.observations,
                compiler_row,
                visit,
            ),
            _ => self.visit_native_sensitive(visit, visit_activity_context),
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
                return snapshot::cached_runtime_disposition(source, result);
            }
            MssqlFact::AgentJobs { snapshot, read_complete } => {
                return snapshot::agent_jobs_disposition(snapshot.is_valid_read(*read_complete));
            }
            MssqlFact::CompilerAdmission(read) => {
                let result = labels.project_database_read(
                    read.as_mut(),
                    &database.database,
                    |read, database| read.is_valid() && read.fits_database(database),
                    |read, labels| {
                        snapshot::redact_compilation(
                            &mut read.source,
                            read.context.as_mut(),
                            &mut read.observations,
                            labels,
                            lookup,
                            compiler_row,
                        )
                    },
                );
                return snapshot::RequestRead::CompilerAdmission.disposition(result);
            }
            MssqlFact::QueryCompilation(read) => {
                let result = labels.try_read(|labels| {
                    if !read.is_valid_for_database(database) {
                        return Err(CollectionStop::InvalidPage.error());
                    }
                    snapshot::redact_compilation(
                        &mut read.source,
                        read.context.as_mut(),
                        &mut read.observations,
                        labels,
                        lookup,
                        compiler_row,
                    );
                    read.is_valid().then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
                });
                return snapshot::RequestRead::QueryCompilation.disposition(result);
            }
            MssqlFact::PageWaits(read) => {
                let result = labels.project_database_read(
                    read.as_mut(),
                    &database.database,
                    |read, database| read.is_valid_for_database(database),
                    |read, labels| read.redact_for_sharing(labels, lookup, request),
                );
                return snapshot::RequestRead::PageWaits.disposition(result);
            }
            MssqlFact::TaskSpaceRead(read) => {
                let result = labels.project_database_read(
                    read.as_mut(),
                    &database.database,
                    |read, database| read.is_valid_for_database(database),
                    |read, labels| read.redact_for_sharing(labels, request),
                );
                return snapshot::RequestRead::TaskSpace.disposition(result);
            }
            _ => self.redact_native_for_sharing(lookup, |raw| labels.name(raw)),
        }
        FactShareDisposition::Keep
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
