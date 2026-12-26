//! Every field of a snapshot and of its rows, each masked or passed to `public`.

use super::{Snapshot, SnapshotShare};
use crate::model::{IndexStat, TableStat};
use crate::{NativeIndexFacts, NativeTableFacts, ObservationBody};
use culprit_model::catalog::{ColumnHistogram, ColumnInfo, ConstraintIssue, ForeignKey, MissingIndex, StatisticsInfo};
use culprit_model::identity::ScanReference;
use culprit_model::redact::{
    public, redact_catalog_settings, redact_identity, redact_measurement, redact_native_identity,
    redact_partition_parent, redact_reference, redact_resource_identity, redact_space_usage,
    redact_table_storage_partitions, sanitize_partition_expiry,
};
use culprit_model::resources::{CountBaseline, OperationalCounter, SizeBaseline};
use culprit_model::snapshot_options::SnapshotOptions;
use culprit_model::sql::redact_expression_for_grammar;
use culprit_model::workload::{LoggedFailure, QueryFamily};
use culprit_model::{MissingCapability, ServerInfo, SharedResourceIdentity, hide_secrets};
use culprit_mssql::catalog::{index_operations::contention::IndexContention, projection::MssqlIndexExt};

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
            identity,
        } = shared;
        public((format, id, connection, environment, taken_at, duration_ms));
        masked((runtime_populations, workload, resources, notes, pressure, sources));

        for observation in observations {
            self.observation_body(&mut observation.body);
        }
        self.server(server);
        self.options(options);
        if let Some(identity) = identity {
            redact_identity(identity);
        }

        for table in &mut *tables {
            self.table(table);
        }
        for (table, facts) in expiring {
            if let Some(storage) = tables.get_mut(table).and_then(|table| table.storage.as_mut()) {
                storage.partition_expiry = sanitize_partition_expiry(&facts, grammar);
            }
        }
        for index in indexes {
            self.index(index);
        }
        for ColumnInfo { schema, table, name, data_type, nullable, default, generated, ordinal } in columns {
            public((schema, table, name, data_type, nullable, generated, ordinal));
            *default = default.as_deref().map(|expr| redact_expression_for_grammar(expr, grammar));
        }
        for ForeignKey { name, schema, table, columns, ref_schema, ref_table, ref_columns, delete_rule } in foreign_keys
        {
            public((name, schema, table, columns, ref_schema, ref_table, ref_columns, delete_rule));
        }
        for missing in missing_indexes {
            let MissingIndex {
                schema,
                table,
                equality,
                inequality,
                include,
                seeks,
                scans,
                avg_query_cost,
                avg_impact_pct,
                last_used,
                query_hashes,
            } = missing;
            public((table, equality, inequality, include, seeks, scans, avg_query_cost, avg_impact_pct));
            public((schema, last_used, query_hashes));
        }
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
        self.redaction.snapshot_facts(native, grammar);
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
            | ObservationBody::OperationalSpace(_)
            | ObservationBody::CounterSample(_)
            | ObservationBody::CounterSet(_)
            | ObservationBody::CatalogCounters(_)
            | ObservationBody::StatementCounters(_)
            | ObservationBody::StatementCounterBlock(_)
            | ObservationBody::StatementPopulation(_)
            | ObservationBody::ShownStatements(_)
            | ObservationBody::RuntimeDistribution(_)
            | ObservationBody::DiagnosticRevision(_)
            | ObservationBody::DeclaredSample(_) => {}
        }
    }

    fn reference(&self, reference: Option<&mut ScanReference>) {
        if let Some(reference) = reference {
            redact_reference(reference);
        }
    }

    fn resource_owner(&self, owner: Option<&mut SharedResourceIdentity>) {
        if let Some(owner) = owner {
            redact_resource_identity(owner);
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

    fn table(&self, table: &mut TableStat) {
        let grammar = self.profile.grammar();
        let TableStat { base, native } = table;
        let culprit_model::catalog::TableStat {
            schema,
            name,
            rows,
            total_bytes,
            data_bytes,
            index_bytes,
            has_primary_key,
            is_heap,
            seq_scans,
            seq_rows_read,
            index_scans,
            inserts,
            updates,
            deletes,
            dead_rows,
            modifications_since_analyze,
            last_vacuum,
            last_analyze,
            forwarded_records,
            xid_age,
            forwarded_fetches,
            storage,
            in_row_bytes,
            lob_bytes,
            overflow_bytes,
            partition_of,
            counters_since,
            kind,
            definition,
        } = base;
        masked(schema);
        public((name, rows, total_bytes, data_bytes, index_bytes, in_row_bytes, lob_bytes, overflow_bytes));
        public((has_primary_key, is_heap, seq_scans, seq_rows_read, index_scans, inserts, updates, deletes, dead_rows));
        public((modifications_since_analyze, last_vacuum, last_analyze, xid_age, counters_since, kind));
        public((forwarded_records, forwarded_fetches));
        redact_partition_parent(partition_of, grammar);
        *definition = definition.as_deref().map(|text| self.statement(text));
        if let Some(storage) = storage {
            // Only facts recomputed from the original tables survive, never a stored `partition_expiry`.
            redact_table_storage_partitions(storage, grammar);
        }
        // Names, settings and counts, so nothing of the customer's data. A new engine has to be judged here.
        match native {
            None | Some(NativeTableFacts::Mssql(_) | NativeTableFacts::Postgres(_) | NativeTableFacts::Yugabyte(_)) => {
            }
        }
    }

    fn index(&mut self, index: &mut IndexStat) {
        let IndexStat { base, native } = index;
        // Settings, counts and column names, so nothing of the customer's data. A new engine has to be judged here.
        let contention = match native {
            None | Some(NativeIndexFacts::Yugabyte(_)) => None,
            Some(NativeIndexFacts::Mssql(facts)) => {
                let MssqlIndexExt { columnstore, configuration, contention } = &mut **facts;
                public((columnstore, configuration));
                contention.as_mut()
            }
        };
        if let Some(contention) = contention {
            let IndexContention {
                source_owner,
                reset,
                row_lock_waits,
                row_lock_wait_ms,
                page_lock_waits,
                page_lock_wait_ms,
                page_latch_waits,
                page_latch_wait_ms,
                lock_escalations,
                lock_escalation_attempts,
                leaf_inserts,
                sequential_key,
                optimize_for_sequential_key,
            } = contention;
            public((reset, row_lock_waits, row_lock_wait_ms, page_lock_waits, page_lock_wait_ms, page_latch_waits));
            public((page_latch_wait_ms, lock_escalations, lock_escalation_attempts, leaf_inserts, sequential_key));
            public(optimize_for_sequential_key);
            self.resource_owner(source_owner.as_mut());
        }
        culprit_check_kit::index_filter::redact_index_stat(
            base,
            || self.original.queries().iter().map(|q| (q.id.as_str(), q.text.as_str())).collect(),
            self.profile.grammar(),
            &mut self.hidden,
        );
    }
}
