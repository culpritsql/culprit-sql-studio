//! Bind the policy owner's typed native readers to the host observation union.
use super::MssqlFact;
use crate::facts::NativeSlot;
use crate::facts::{EngineFact, required::RequiredAnswers};
use crate::redact::visit::{visit_activity_context, visit_observation};
use crate::redact::{SourceLabels, redact_activity_context_for_sharing};
use crate::telemetry::{
    ActivityObservation, CachedRuntimeRead, CollectionDescription, RecordedOperationalRead, SourceObservation,
    TelemetryRecord, publication::PreparedNative,
};
use crate::{Observation, ObservationBody};
use culprit_model::MeasurementScope;
use culprit_model::redact::public;
use culprit_model::{
    GrammarProfile, Result, SensitiveKind, StampLookup, catalog::CatalogExpression, i18n::Message, message,
};
use culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE;
use culprit_mssql::catalog::indexes::MssqlIndexedViewCatalog;
use culprit_mssql::operations::storage::FILE_CAPACITY;
use culprit_mssql::read_sources::resources;
use culprit_mssql::redact::snapshot;
use culprit_mssql::resources::hyperscale_log_components::HYPERSCALE_LOG_COMPONENTS_SOURCE;
use culprit_protocol::{
    DefinitionFields,
    capture_history::RecordedRead,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
    redact::FactShareDisposition,
};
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
        self.snapshot_disposition()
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
            MssqlFact::IndexedViewOriginal(read) => {
                hide_filter_versions(read, message!("view.indexed_views.invalid"), grammar)
            }
            MssqlFact::IndexConfiguration(read) => {
                hide_filter_versions(read, message!("view.index_configuration.invalid"), grammar)
            }
            MssqlFact::ManagedInstanceResources(read) => recorded(read, message!("view.mi_resources.invalid"), grammar),
            MssqlFact::PoolSettings(read) => recorded(read, message!("view.pool_settings.invalid"), grammar),
            MssqlFact::TableMemory(read) => recorded(read, message!("view.table_memory.invalid"), grammar),
            MssqlFact::FullTextPopulation(read) => {
                recorded(read, message!("view.full_text_populations.invalid"), grammar)
            }
            MssqlFact::NumaNodes(read) => recorded(read, message!("view.numa_nodes.invalid"), grammar),
            MssqlFact::ProcessCpuOriginal(read) => recorded(read, message!("view.process_cpu.invalid"), grammar),
            MssqlFact::DatabasePerformanceCounters(read) => {
                recorded(read, message!("view.performance_counters.invalid"), grammar)
            }
            MssqlFact::IndexedViews(catalog) => {
                let MssqlIndexedViewCatalog { source, retained_index_rows, parent_prefix_complete, indexes } =
                    catalog.as_mut();
                // SQL Server allows no filter on the index of a view, so its rows hold only names and counts.
                public((retained_index_rows, parent_prefix_complete, indexes));
                labels.outcome(source);
                FactShareDisposition::Keep
            }
            MssqlFact::ChangeCapture(histories) => {
                histories.prepare_for_sharing(grammar);
                FactShareDisposition::Keep
            }
            MssqlFact::HyperscaleLogComponents(read) => valid_read(
                read.is_valid(),
                (0, HYPERSCALE_LOG_COMPONENTS_SOURCE),
                message!("view.hyperscale_log_components.invalid"),
            ),
            MssqlFact::Storage(read) => valid_read(
                crate::analysis::storage::explain(read).is_ok(),
                (1, FILE_CAPACITY.name),
                message!("view.storage.invalid"),
            ),
            MssqlFact::TempdbMetadataMemory(read) => valid_read(
                read.is_valid(),
                (2, resources::TEMPDB_METADATA_MEMORY.id),
                message!("view.tempdb_metadata_memory.invalid"),
            ),
            MssqlFact::MemoryClerks(read) => valid_read(
                read.is_valid(),
                (3, resources::MEMORY_CLERKS.id),
                message!("collected.memory_clerks.invalid"),
            ),
            MssqlFact::DatabasePropertiesRead(read) => valid_read(
                read.is_valid(),
                (5, DATABASE_PROPERTIES_SOURCE),
                message!("view.database_properties.invalid"),
            ),
            _ => self.redact_native_for_sharing(database, labels, lookup, request, compiler_row),
        }
    }
}

fn recorded<Row: Clone>(
    read: &mut RecordedRead<CapturedSnapshotRead<CollectionDescription, Row>>,
    invalid: Message,
    grammar: &GrammarProfile,
) -> FactShareDisposition
where
    CollectionDescription: CapturedPopulation<Row>,
    TelemetryRecord: From<Row>,
{
    read.keep_valid_for_sharing(CapturedSnapshotRead::is_valid, invalid, grammar);
    FactShareDisposition::Keep
}

/// A read without a place for a reason leaves the report if it doesn't prove itself. Its source says why.
fn valid_read(valid: bool, (order, source): (u8, &'static str), message: Message) -> FactShareDisposition {
    if valid {
        FactShareDisposition::Keep
    } else {
        FactShareDisposition::DropAndRecordUnavailable { order, source, message }
    }
}

/// Both reads hold the indexes of tables too. The filter of such an index has a digest of its SQL with the literals.
fn hide_filter_versions(
    read: &mut RecordedOperationalRead,
    invalid: Message,
    grammar: &GrammarProfile,
) -> FactShareDisposition {
    read.prepare_for_sharing(invalid.clone(), grammar);
    if let RecordedOperationalRead::Captured { read: rows } = read {
        let hidden = rows.hide_for_sharing(|row| match &mut row.body {
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlIndex(index))) => {
                index.filter.as_mut().is_some_and(CatalogExpression::hide_native_version)
            }
            _ => false,
        });
        if hidden.is_err() {
            *read = RecordedOperationalRead::Unavailable { reason: invalid };
        }
    }
    FactShareDisposition::Keep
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
