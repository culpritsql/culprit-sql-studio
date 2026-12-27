//! Every field of a snapshot and of its rows, each masked or passed to `public`.

use super::{Snapshot, SnapshotShare};
use crate::ObservationBody;
use crate::redact::catalog;
use culprit_model::catalog::{ColumnHistogram, ConstraintIssue, StatisticsInfo};
use culprit_model::identity::ScanReference;
use culprit_model::own_facts::ShareOwn;
use culprit_model::redact::{
    public, redact_catalog_settings, redact_identity, redact_measurement, redact_native_identity, redact_reference,
    redact_space_usage, sanitize_partition_expiry,
};
use culprit_model::resources::{CountBaseline, OperationalCounter, SizeBaseline};
use culprit_model::snapshot_options::SnapshotOptions;
use culprit_model::workload::{LoggedFailure, QueryFamily};
use culprit_model::{MissingCapability, ServerInfo, hide_secrets};

/// Fields an earlier pass masked, because withdrawing one read also records a gap in the coverage fields.
fn masked<T>(_: T) {}

impl SnapshotShare<'_> {
    pub(super) fn fields(&mut self, shared: &mut Snapshot) {
        let (profile, grammar) = (self.profile, self.profile.grammar());
        let expiring = crate::analysis::partition_tail::for_sharing(self.partition, self.original);
        let Snapshot {
            observations,
            format,
            id,
            connection,
            environment,
            taken_at,
            duration_ms,
            server,
            runtime_populations,
            workload,
            tables,
            indexes,
            columns,
            foreign_keys,
            missing_indexes,
            statistics,
            waits,
            resources,
            settings,
            notes,
            pressure,
            options,
            query_families,
            native,
            deadlocks,
            constraints,
            histograms,
            evictions_before,
            sizes_before,
            sources,
            closed,
            identity,
        } = shared;
        public((format, id, connection, environment, taken_at, duration_ms));
        masked((runtime_populations, workload, resources, notes, pressure, sources, closed));

        for observation in observations {
            self.observation_body(&mut observation.body);
        }
        self.server(server);
        self.options(options);
        if let Some(identity) = identity {
            redact_identity(identity);
        }

        for table in &mut *tables {
            catalog::table(table, grammar, |text| self.statement(text));
        }
        for (table, facts) in expiring {
            if let Some(storage) = tables.get_mut(table).and_then(|table| table.storage.as_mut()) {
                storage.partition_expiry = sanitize_partition_expiry(&facts, grammar);
            }
        }
        let original = self.original;
        for index in indexes {
            let queries = || original.queries().iter().map(|q| (q.id.as_str(), q.text.as_str())).collect::<Vec<_>>();
            catalog::index(index, queries, grammar, &mut self.hidden);
        }
        columns.iter_mut().for_each(|column| catalog::column(column, grammar));
        foreign_keys.iter_mut().for_each(catalog::foreign_key);
        missing_indexes.iter_mut().for_each(catalog::missing_index);
        for row in statistics {
            let StatisticsInfo { schema, table, name, last_updated, rows, rows_sampled, modifications, auto_created } =
                row;
            public((schema, table, name, last_updated, rows, rows_sampled, modifications, auto_created));
        }
        for ConstraintIssue { schema, table, name, kind, disabled, inheritance_child } in constraints {
            public((schema, table, name, kind, disabled, inheritance_child));
        }
        for ColumnHistogram { schema, table, column, kind, buckets } in histograms.iter_mut().flatten() {
            public((schema, table, column, kind, buckets));
        }
        if let Some(SizeBaseline { taken_at, tables: sizes, reference }) = sizes_before {
            public(taken_at);
            self.reference(reference.as_mut());
            public(sizes);
        }
        redact_catalog_settings(settings);

        public(waits);
        if let Some(own) = native {
            own.share(grammar);
        }
        for QueryFamily { key, sample, variants, executions, total_time_ms, cached_bytes, query_ids } in query_families
        {
            public((key, variants, executions, total_time_ms, cached_bytes, query_ids));
            *sample = self.statement(sample);
        }
        if let Some(report) = deadlocks {
            report.redact(profile.plan, grammar);
        }

        if let Some(CountBaseline { reference, measurement, count, restarted }) = evictions_before {
            public((count, restarted));
            self.reference(Some(reference));
            redact_measurement(measurement);
        }
    }

    fn observation_body(&self, body: &mut ObservationBody) {
        match body {
            ObservationBody::Space(space) => redact_space_usage(space),
            ObservationBody::Counter(counter) => {
                let OperationalCounter { kind, subject, scope, count, since, last_event_at, before } = counter;
                public((kind, subject, scope, count, since, last_event_at));
                self.reference(before.as_mut().and_then(|before| before.reference.as_mut()));
            }
            ObservationBody::LogFailure(failure) => {
                let LoggedFailure { query_id, statement, code, count, first_at, last_at } = failure;
                public((query_id, code, count, first_at, last_at));
                *statement = self.statement(statement);
            }
            ObservationBody::Sequence(sequence) => public(sequence),
            ObservationBody::IndexUsageScope(scope) => public(scope),
            // Earlier passes masked the first five and withdrew the rest.
            ObservationBody::Engine(_)
            | ObservationBody::Posture(_)
            | ObservationBody::StatementWork(_)
            | ObservationBody::SourceAcquisition(_)
            | ObservationBody::ProviderAcquisition(_)
            | ObservationBody::CounterSample(_)
            | ObservationBody::CounterSet(_)
            | ObservationBody::CatalogCounters(_)
            | ObservationBody::StatementCounters(_)
            | ObservationBody::StatementCounterBlock(_)
            | ObservationBody::StatementPopulation(_)
            | ObservationBody::ShownStatements(_)
            | ObservationBody::RuntimeDistribution(_)
            | ObservationBody::DiagnosticRevision(_) => {}
        }
    }

    fn reference(&self, reference: Option<&mut ScanReference>) {
        if let Some(reference) = reference {
            redact_reference(reference);
        }
    }

    fn server(&self, server: &mut ServerInfo) {
        server.clean_banner();
        let ServerInfo {
            engine,
            product,
            version,
            edition,
            cloud,
            platform,
            database,
            database_size_bytes,
            started_at,
            read_only_session,
            capabilities,
            missing,
        } = server;
        public((
            engine,
            product,
            version,
            edition,
            cloud,
            platform,
            database_size_bytes,
            started_at,
            read_only_session,
            capabilities,
        ));
        hide_secrets([database]);
        let grammar = self.profile.grammar();
        for MissingCapability { capability, reason, fix, action } in missing {
            public(capability);
            if !reason.share(grammar) {
                reason.set(culprit_model::message!("core.redact.capability_omitted"));
            }
            *fix = fix.take().and_then(|mut fix| fix.share(grammar).then_some(fix));
            *action = action.take().and_then(|culprit_model::CapabilityAction { sql, detail }| {
                let sql =
                    sql.redact(culprit_model::AdviceDisclosure::Redacted, self.profile.dialect(), grammar).ok()?;
                let detail = detail.and_then(|mut detail| detail.share(grammar).then_some(detail));
                Some(culprit_model::CapabilityAction { sql, detail })
            });
        }
    }

    fn options(&self, options: &mut Option<SnapshotOptions>) {
        let Some(options) = options else { return };
        let SnapshotOptions {
            workload_population,
            window_minutes,
            top_queries,
            plans,
            collect_shared_resources,
            collect_request_memory,
            collect_memory_failures,
            collect_native_failures,
            collect_session_memory,
            collect_page_wait_targets,
            collect_task_space,
        } = options;
        public((window_minutes, top_queries, plans, collect_shared_resources, collect_request_memory));
        public((collect_memory_failures, collect_native_failures, collect_session_memory));
        public((collect_page_wait_targets, collect_task_space));
        if let Some(population) = workload_population {
            redact_native_identity(population);
        }
    }
}
