//! Redact literal values before a plan, a comparison or a finding leaves the machine (a PR, a ticket, a chat). Strings
//! and numbers in SQL text and predicates become `'?'` and `?`; names (tables, columns, indexes) and parameter markers
//! (`@P1`, `$1`, `?`, `:name`) stay, so the text still explains the query. Each engine's quoting is followed: SQL
//! Server's `[names]` and `N'…'`, Postgres's `"names"`, `E'…'` and `$$…$$`, MySQL's `` `names` ``, `"…"` strings and
//! backslash escapes.

use crate::dialect::GrammarProfile;
use crate::finding::Finding;
use crate::model::SnapshotDraft as Snapshot;
#[cfg(test)]
use culprit_model::redact::redact_identity;
pub(crate) use culprit_model::redact::redact_scoped_message;
pub(in crate::redact) use culprit_model::redact::{
    redact_baseline_with, redact_identity_with, redact_measurement_with, redact_native_identity, redact_reference,
    redact_resource_identity, redact_scope,
};
use culprit_model::{RedactionStamps, SensitiveKind, StampLookup};
pub(in crate::redact) use culprit_protocol::redact::{redact_partition, redact_read_context, redact_target};

mod catalog;
mod connection_outcomes;
mod labels;
mod page_server_reads;
mod plan;
mod pressure;
mod replication;
mod resource_counters;
mod resources;
mod sources;
mod statement_work;
pub(crate) mod visit;
mod wait_counters;
mod withdrawal;

use culprit_model::sql::{redact_expression_for_grammar, redact_sql_for_grammar};
pub use plan::redact_plan_in;
pub use pressure::redact_pressure_signal;
pub(crate) use sources::SourceLabels;
pub use visit::visit_snapshot_sensitive;
pub use wait_counters::redact_wait_stat;

use culprit_protocol::redact::FactShareDisposition;

#[cfg(test)]
pub(crate) fn stamp_snapshot_for_test(snapshot: &mut Snapshot) {
    visit::test_stamps::stamp_snapshot(snapshot);
}

/// Ordinary export retains native evidence. Only this explicit sharing boundary withdraws private context.
pub(crate) fn redact_activity_context_for_sharing(
    observation: &mut crate::telemetry::ActivityObservation,
    lookup: &StampLookup<'_>,
) {
    culprit_model::redact::redact_database_name(&mut observation.database, lookup);
    observation.client = None;
    if let Some(session) = observation.session_context.as_deref_mut() {
        session.redact_for_sharing(|native| native.redact_for_sharing(lookup));
    }
}

pub(crate) fn redact_counter_reference(
    reading: &mut Option<culprit_model::measurement::CounterReading>,
    lookup: &StampLookup<'_>,
) -> FactShareDisposition {
    if let Some(reference) = reading.as_mut().and_then(|reading| reading.reference.as_mut()) {
        redact_reference(reference, lookup);
    }
    FactShareDisposition::Keep
}

/// Only fixed, argument-free evidence rejection messages may survive sharing unchanged.
fn public_evidence_issue(source: &str, message: Option<&crate::i18n::Message>) -> bool {
    if source == culprit_mssql::suspect_pages::SOURCE
        && message == Some(&culprit_mssql::suspect_pages::sharing_withheld())
    {
        return true;
    }
    let Some(crate::i18n::Message::Catalog { key, arguments }) = message else { return false };
    arguments.is_empty()
        && matches!(
            (source, key.as_str()),
            (crate::source_id::SESSIONS, "view.connection_outcomes.invalid")
                | (crate::source_id::RESOURCES, "collection.invalid_source")
                | (crate::telemetry::CONFIGURED_LOG_RATES_SOURCE, "view.configured_log_rates.invalid")
                | (crate::telemetry::HYPERSCALE_LOG_COMPONENTS_SOURCE, "view.hyperscale_log_components.invalid")
                | (
                    crate::telemetry::HYPERSCALE_LOG_COMPONENTS_SOURCE,
                    "view.hyperscale_log_components.sharing_withheld"
                )
                | (crate::source_id::PERFORMANCE_COUNTERS, "view.counter_ratios.invalid")
                | (crate::source_id::PERFORMANCE_COUNTERS, "view.performance_counters.invalid")
                | (crate::source_id::TEMPDB_METADATA_MEMORY, "view.tempdb_metadata_memory.invalid")
                | (crate::source_id::TEMPDB_METADATA_MEMORY, "view.tempdb_metadata_memory.sharing_withheld")
                | (crate::source_id::MEMORY_CLERKS, "collected.memory_clerks.invalid")
                | (crate::source_id::MEMORY_CLERKS, "collected.memory_clerks.sharing_withheld")
                | (crate::telemetry::DATABASE_PROPERTIES_SOURCE, "view.database_properties.invalid")
                | (crate::telemetry::INSTANCE_RESOURCES_SOURCE, "view.instance_resources.invalid")
                | (crate::source_id::FILE_CAPACITY, "view.storage.invalid")
                | (crate::source_id::FILE_CAPACITY, "view.storage.sharing_withheld")
                | (crate::telemetry::DATABASE_PROPERTIES_SOURCE, "view.database_properties.sharing_withheld")
                | (crate::source_id::SUSPECT_PAGES, "view.suspect_pages.invalid")
                | (crate::source_id::WAITS, "view.wait_counters.invalid")
                | (crate::telemetry::RetentionCoverage::SOURCE, "view.cleanup.invalid")
                | (crate::telemetry::TIMESCALE_JOBS_SOURCE, "view.jobs.invalid")
                | (crate::telemetry::MSSQL_AGENT_JOBS_SOURCE, "view.jobs.invalid")
                | (crate::telemetry::MSSQL_AGENT_JOBS_SOURCE, "view.mssql_agent_jobs.sharing_withheld")
                | (crate::telemetry::CACHED_RUNTIME_READ_SOURCE, "view.completed_spills.invalid")
                | (crate::source_id::COMPILATION_GATEWAYS, "view.compiler_admission.invalid")
                | (crate::source_id::QUERY_COMPILATION, "view.compilation.invalid")
                | (crate::source_id::PAGE_WAIT_TARGETS, "view.page_waits.invalid_capture")
                | (crate::source_id::TASK_SPACE, "view.task_space.invalid_capture")
                | (crate::source_id::CURRENT_REQUEST_MEMORY, "view.request_memory.invalid_capture")
                | (crate::source_id::QUERY_STORE, "view.page_server_reads.invalid")
        )
}

fn admit_shared_evidence<T>(
    snapshot: &mut Snapshot,
    source: &str,
    message: crate::i18n::Message,
    result: crate::Result<T>,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(_) => {
            snapshot.record_unavailable_evidence(source, message);
            None
        }
    }
}

/// Redact a checked snapshot and its plans under the same roster.
/// Check each plan again as it enters the redaction code.
pub fn redact_snapshot_in(snapshot: &crate::ResolvedSnapshot<'_>) -> crate::Result<Snapshot> {
    redact_snapshot_with(snapshot.wire(), snapshot.engine().spec(), |plan| {
        redact_plan_in_roster(plan, snapshot.roster())
    })
}

fn redact_plan_in_roster(plan: &crate::Plan, roster: &crate::Roster) -> crate::Result<crate::Plan> {
    let engine = roster.require(&plan.engine)?;
    let view = crate::engines::PlanView::open(plan, engine.plan_policy())?;
    Ok(redact_plan_in(view))
}

fn redact_snapshot_with<E>(
    snapshot: &Snapshot,
    profile: &crate::Profile,
    redact_nested_plan: impl Fn(&crate::Plan) -> std::result::Result<crate::Plan, E>,
) -> std::result::Result<Snapshot, E> {
    let mut s = snapshot.clone();
    let stamps = s.redaction_stamps.take().unwrap_or_default();
    let lookup = stamps.lookup();
    let mut source_labels = SourceLabels::new(profile.id, &lookup);
    s.withdraw_declared_originals_for_sharing();
    if page_server_reads::redact(&mut s).is_err() {
        s.record_unavailable_evidence(crate::source_id::QUERY_STORE, crate::message!("view.page_server_reads.invalid"));
    }
    if !s.runtime_populations.as_ref().is_some_and(|catalog| catalog.is_valid() && !catalog.partitioned) {
        s.runtime_populations = None;
    }
    let resources = std::mem::take(&mut s.resources);
    s.resources = admit_shared_evidence(
        &mut s,
        crate::source_id::RESOURCES,
        crate::message!("collection.invalid_source"),
        resources::redact(resources, &lookup),
    )
    .unwrap_or_default();
    if let Some(read) = s.pressure.as_mut().and_then(|pressure| pressure.native.wait_counters.take()) {
        // The raw carrier is validated before masking. Sharing never repairs an invalid original population.
        let result = source_labels.try_read(|labels| wait_counters::redact(read, &snapshot.server, &lookup, labels));
        let redacted = admit_shared_evidence(
            &mut s,
            crate::source_id::WAITS,
            crate::message!("view.wait_counters.invalid"),
            result,
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.native.wait_counters = redacted;
        }
    }
    let mut withheld_before_scrub = Vec::new();
    s.observations.retain_mut(|obs| match &mut obs.body {
        crate::ObservationBody::ProviderAcquisition(recorded) => {
            **recorded = crate::RecordedProviderAcquisition::Unavailable {
                reason: crate::message!("view.provider_acquisition.sharing_withheld"),
            };
            true
        }
        crate::ObservationBody::SourceAcquisition(recorded) => {
            *recorded = crate::RecordedSourceAcquisition::Unavailable {
                reason: crate::message!("view.source_overhead.sharing_withheld"),
            };
            true
        }
        crate::ObservationBody::Engine(fact) => match fact.withdraw_for_sharing(&lookup) {
            FactShareDisposition::Keep => true,
            FactShareDisposition::DropAndRecordUnavailable { order, source, message } => {
                withheld_before_scrub.push((order, source, message));
                false
            }
        },
        _ => true,
    });
    withheld_before_scrub.sort_by_key(|(order, _, _)| *order);
    for (_, source, message) in withheld_before_scrub {
        s.record_unavailable_evidence(source, message);
    }
    if let Some(read) = s.pressure.as_mut().and_then(|pressure| pressure.native.instance_resources.take()) {
        let retained = admit_shared_evidence(
            &mut s,
            crate::telemetry::INSTANCE_RESOURCES_SOURCE,
            crate::message!("view.instance_resources.invalid"),
            culprit_mssql::redact::redact_instance_resources(read, &lookup),
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.native.instance_resources = retained;
        }
    }
    let counters = s.pressure.as_mut().and_then(|pressure| pressure.native.resource_counters.take());
    if let Some(counters) = counters {
        let (clerks, counters): (Vec<_>, Vec<_>) =
            counters.into_iter().partition(crate::telemetry::memory_clerk_candidate);
        if !clerks.is_empty() {
            s.record_unavailable_evidence(
                crate::source_id::MEMORY_CLERKS,
                crate::message!("collected.memory_clerks.sharing_withheld"),
            );
        }
        let result = resource_counters::redact(
            counters,
            culprit_mssql::resources::performance::profile_for_owner(profile),
            &lookup,
        );
        let redacted = admit_shared_evidence(
            &mut s,
            crate::source_id::PERFORMANCE_COUNTERS,
            crate::message!("view.counter_ratios.invalid"),
            result,
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.native.resource_counters = redacted;
        }
    }
    if let Some(identity) = &mut s.identity {
        redact_identity_with(identity, &lookup);
    }
    if let Some(population) = s.options.as_mut().and_then(|options| options.workload_population.as_mut()) {
        redact_native_identity(population, &lookup);
    }
    for note in &mut s.notes {
        source_labels.note(note, profile.grammar());
    }
    for source in &mut s.sources {
        source_labels.outcome(source);
    }
    for missing in &mut s.server.missing {
        missing.reason.set(crate::message!("core.redact.capability_omitted"));
        missing.fix = None;
        missing.action = None;
    }
    let grammar = profile.grammar();
    // Never trust a snapshot's sql_mode to disable double-quote redaction: other sessions may run without ANSI_QUOTES.
    let redact_stmt = |text: &str| redact_sql_for_grammar(text, grammar);
    let redact_expr = |text: &str| redact_expression_for_grammar(text, grammar);
    for failure in s.log_failures_mut() {
        failure.statement = redact_stmt(&failure.statement);
    }
    // The statement roster owns its outer observation label and publishes it with the native rows below.
    let statement_work = s.take_statement_work();
    let mut withheld_after_scrub = Vec::new();
    let mut observations = std::mem::take(&mut s.observations);
    observations.retain_mut(|obs| match &mut obs.body {
        crate::ObservationBody::Engine(fact) => {
            match fact.redact_for_sharing(
                grammar,
                &snapshot.server.database,
                &mut obs.source,
                &mut source_labels,
                &lookup,
            ) {
                FactShareDisposition::Keep => true,
                FactShareDisposition::DropAndRecordUnavailable { order, source, message } => {
                    withheld_after_scrub.push((order, source, message));
                    false
                }
            }
        }
        _ => true,
    });
    for observation in &mut observations {
        source_labels.observation(observation);
    }
    s.observations = observations;
    withheld_after_scrub.sort_by_key(|(order, _, _)| *order);
    for (_, source, message) in withheld_after_scrub {
        s.record_unavailable_evidence(source, message);
    }
    let configured = s.pressure.as_mut().and_then(|pressure| pressure.native.configured_log_rates.take());
    if let Some(mut evidence) = configured {
        let redacted = admit_shared_evidence(
            &mut s,
            crate::telemetry::CONFIGURED_LOG_RATES_SOURCE,
            crate::message!("view.configured_log_rates.invalid"),
            culprit_mssql::redact::redact_configured_log_rates(&mut evidence, &lookup).map(|()| evidence),
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.native.configured_log_rates = redacted;
        }
    }
    let connections = s.pressure.as_mut().and_then(|pressure| pressure.native.connection_outcomes.take());
    if let Some(evidence) = connections {
        let redacted = admit_shared_evidence(
            &mut s,
            crate::source_id::SESSIONS,
            crate::message!("view.connection_outcomes.invalid"),
            connection_outcomes::redact(evidence, &lookup),
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.native.connection_outcomes = redacted;
        }
    }
    let redacted_statement_work = statement_work.map(|read| {
        // Invalid original evidence remains an explicit gap; masking must not repair it into native proof.
        let source = source_labels.name(&read.source);
        source_labels.try_read(|labels| statement_work::redact(read, &lookup, labels)).unwrap_or_else(|error| {
            Box::new(crate::telemetry::StatementCounterSnapshot::unavailable(
                &source,
                error.code,
                Some(crate::telemetry::CollectionStop::InvalidPage),
            ))
        })
    });
    s.set_statement_work(redacted_statement_work);
    if let Some(context) = s.compilations_before.as_mut().and_then(|baseline| baseline.context.as_mut()) {
        redact_read_context(context, &lookup);
    }
    if let Some(evidence) = s.maintenance_progress_mut() {
        redact_read_context(&mut evidence.context, &lookup);
        if let Some(focus) = &mut evidence.result.focus {
            redact_target(&mut focus.target, &lookup);
            redact_partition(&mut focus.partition, &lookup);
            focus.epoch = lookup.mask(SensitiveKind::Epoch, &focus.epoch);
            focus.original.redact_for_grammar(grammar);
            redact_activity_context_for_sharing(&mut focus.original, &lookup);
            redact_native_identity(&mut focus.statement_identity, &lookup);
            focus.original.statement_identity = Some(focus.statement_identity.clone());
        }
        for row in &mut evidence.observations {
            if let Some(fact) = row.body.engine_fact_mut() {
                fact.redact_maintenance_statement(&|id| redact_native_identity(id, &lookup));
            }
        }
    }
    s.render_observation_messages();
    let sanitize_expiry = |facts: &culprit_model::catalog::PartitionExpiryFacts| {
        if !facts.is_valid() {
            return None;
        }
        let parent = culprit_model::sql::redact_identifier_chain_for_grammar(&facts.parent, grammar)?;
        let last_part = culprit_model::sql::redact_identifier_chain_for_grammar(&facts.last_part, grammar)?;
        let sanitized = culprit_model::catalog::PartitionExpiryFacts {
            parent,
            parts: facts.parts,
            last_part,
            ends_on: facts.ends_on.clone(),
            days_remaining: facts.days_remaining,
        };
        sanitized.is_valid().then_some(sanitized)
    };
    let precomputed_expiry = crate::analysis::partition_tail::compute_partition_expiry_facts(&s, profile);
    for table in &mut s.tables {
        table.definition = table.definition.as_deref().map(redact_stmt);
        if let Some(storage) = &mut table.storage {
            // Never trust a stored PartitionExpiryFacts; only facts recomputed from unredacted tables survive.
            storage.partition_expiry = None;
            for option in &mut storage.options {
                if let Some(bound) = option.strip_prefix("partition_bound=") {
                    *option = format!("partition_bound={}", redact_partition_bound_for_grammar(bound, grammar));
                }
            }
        }
    }
    for (idx, facts) in precomputed_expiry {
        if let Some(storage) = s.tables.get_mut(idx).and_then(|table| table.storage.as_mut()) {
            storage.partition_expiry = sanitize_expiry(&facts);
        }
    }
    for index in &mut s.indexes {
        if let Some(owner) = index.contention.as_mut().and_then(|counters| counters.source_owner.as_mut()) {
            redact_resource_identity(owner, &lookup);
        }
        if let Some(facts) = &mut index.filter_facts {
            facts.fingerprint = lookup.mask(SensitiveKind::FilterFingerprint, &facts.fingerprint);
            if let Some(equalities) = &mut facts.equalities {
                for (_, value) in equalities {
                    *value = redact_expr(value);
                }
            }
        } else if let Some(filter) = &index.filter {
            index.filter_facts = Some(culprit_model::catalog::IndexFilterFacts {
                fingerprint: lookup.mask(SensitiveKind::FilterFingerprint, filter),
                matching_queries: snapshot
                    .queries()
                    .iter()
                    .filter(|q| culprit_mssql::index_filter::matches(&index.table, filter, &q.text))
                    .map(|q| q.id.clone())
                    .collect(),
                equalities: culprit_mssql::index_filter::filter_equalities(filter)
                    .map(|pairs| pairs.into_iter().map(|(column, value)| (column, redact_expr(&value))).collect()),
            });
        }
        index.filter = index.filter.as_deref().map(redact_expr);
        index.definition = index.definition.as_deref().map(redact_stmt);
    }
    for column in &mut s.columns {
        column.default = column.default.as_deref().map(redact_expr);
    }
    for point in s.contention_before.iter_mut().flat_map(|baseline| baseline.indexes.values_mut()) {
        if let Some(owner) = &mut point.source_owner {
            redact_resource_identity(owner, &lookup);
        }
    }
    for point in s
        .escalations_before
        .iter_mut()
        .flat_map(|baseline| baseline.tables.values_mut())
        .flat_map(|indexes| indexes.values_mut())
    {
        redact_resource_identity(&mut point.source_owner, &lookup);
    }
    for reference in s
        .escalations_before
        .iter_mut()
        .filter_map(|b| b.reference.as_mut())
        .chain(s.contention_before.iter_mut().filter_map(|b| b.reference.as_mut()))
        .chain(s.sizes_before.iter_mut().filter_map(|b| b.reference.as_mut()))
        .chain(s.evictions_before.iter_mut().filter_map(|b| b.reference.as_mut()))
        .chain(s.compilations_before.iter_mut().filter_map(|b| b.reference.as_mut()))
    {
        redact_reference(reference, &lookup);
    }
    for counter in s.counters_mut() {
        if let Some(reference) = counter.before.as_mut().and_then(|b| b.reference.as_mut()) {
            redact_reference(reference, &lookup);
        }
    }
    if let Some(measurement) = s.evictions_before.as_mut().and_then(|b| b.measurement.as_mut()) {
        redact_measurement_with(measurement, &lookup);
    }
    for wait in &mut s.waits {
        redact_wait_stat(wait, profile);
    }
    if let Some(w) = &mut s.workload {
        if let Some(population) = &mut w.population {
            redact_native_identity(population, &lookup);
        }
        // Partitioned catalog history can contain endpoints and replica names. An empty, positively unpartitioned
        // catalog has no private population data and retains the native proof used by independent plan advice.
        if !w.population_catalog.as_ref().is_some_and(|catalog| catalog.is_valid() && !catalog.partitioned) {
            w.population_catalog = None;
        }
        w.source = redact_scope(&w.source, &lookup);
        w.source_label = None;
        if let Some(counters) = &mut w.counter_set {
            counters.members = std::mem::take(&mut counters.members)
                .into_iter()
                .map(|(node, epoch)| (lookup.mask(SensitiveKind::Node, &node), epoch))
                .collect();
        }
        for reference in &mut w.history_inputs {
            redact_baseline_with(reference, &lookup);
        }
        for q in &mut w.queries {
            for wait in &mut q.waits {
                redact_wait_stat(wait, profile);
            }
            // Shared query labels and metrics are not authority for a current native lookup.
            if let Some(costs) = q.costs.as_mut() {
                if let Some(resources) = costs.clickhouse.as_mut() {
                    resources.redact_examples(&lookup);
                }
                if let Some(error) = &mut costs.top_error
                    && !error.is_empty()
                {
                    *error = culprit_mysql_knowledge::failure_advice::shared_error_label(profile, error)
                        .unwrap_or_else(|| culprit_model::REDACTED_PLACEHOLDER.into());
                }
            }
            q.native_identity = None;
            q.native_plan_identity = None;
            q.text = redact_stmt(&q.text);
            let redact_object = |name: &str| culprit_model::sql::redact_identifier_chain_for_grammar(name, grammar);
            q.object_name = q.object_name.as_deref().and_then(redact_object);
            q.resolved_write_target = q.resolved_write_target.as_deref().and_then(redact_object);
            q.parameters = q.parameters.as_ref().map(|_| "?".into());
            q.plan = q.plan.as_ref().map(&redact_nested_plan).transpose()?;
            if let Some(history) = &mut q.plan_history {
                history.source.redact(|message| redact_scoped_message(message, &lookup));
                history.note.redact(|message| redact_scoped_message(message, &lookup));
                history.captured_plan = history.captured_plan.as_ref().map(&redact_nested_plan).transpose()?;
            }
            for p in &mut q.plans {
                p.native_identity = None;
                p.compiled = None;
            }
        }
    }
    if let Some(tuning) = &mut s.tuning {
        for option in &mut tuning.automatic_tuning {
            option.reason = option.reason.as_deref().map(|reason| {
                match culprit_mssql::workload_advice::AutomaticTuningReason::classify(reason) {
                    culprit_mssql::workload_advice::AutomaticTuningReason::Code(code) => code.as_str().into(),
                    culprit_mssql::workload_advice::AutomaticTuningReason::Other(_) => {
                        crate::t!("core.redact.failure_omitted")
                    }
                }
            });
        }
        for recommendation in &mut tuning.recommendations {
            recommendation.script = recommendation.script.as_deref().map(redact_stmt);
            recommendation.reason = recommendation.reason.as_deref().map(|reason| {
                if reason.is_empty() { String::new() } else { crate::t!("core.redact.recommendation_reason_omitted") }
            });
        }
        for forced in &mut tuning.forced_plans {
            forced.last_failure_reason = forced.last_failure_reason.as_deref().map(|reason| {
                match culprit_mssql::workload_advice::FailureReason::classify(reason) {
                    culprit_mssql::workload_advice::FailureReason::Code(code) => code.as_str().into(),
                    culprit_mssql::workload_advice::FailureReason::Other(_) => {
                        crate::t!("core.redact.failure_omitted")
                    }
                }
            });
        }
        for hint in &mut tuning.hints {
            hint.hint = redact_expr(&hint.hint);
            hint.last_failure_reason = hint.last_failure_reason.as_deref().map(|reason| {
                match culprit_mssql::workload_advice::FailureReason::classify(reason) {
                    culprit_mssql::workload_advice::FailureReason::Code(code) => code.as_str().into(),
                    culprit_mssql::workload_advice::FailureReason::Other(_) => {
                        crate::t!("core.redact.failure_omitted")
                    }
                }
            });
        }
    }
    if let Some(p) = &mut s.pressure {
        let mut labels = pressure::redact(&mut p.base, &snapshot.server.database, profile, &lookup);
        if let Some(retention) = p.native.retention.take() {
            let states = crate::engines::native_spec_for_id(profile.id).transaction_states();
            let result = source_labels.try_read(|sources| {
                retention.redact_for_sharing(&snapshot.server.database, states, &mut |kind, value| match kind {
                    SensitiveKind::SourceName => sources.name(value),
                    _ => labels.distinct(kind, value),
                })
            });
            let redacted = admit_shared_evidence(
                &mut s,
                crate::telemetry::RetentionCoverage::SOURCE,
                crate::message!("view.cleanup.invalid"),
                result,
            );
            if let Some(pressure) = &mut s.pressure {
                pressure.native.retention = redacted;
            }
        }
    }
    if let Some(mut grants) = s.pressure.as_mut().and_then(|pressure| pressure.native.request_memory.take()) {
        let result = source_labels.project_database_read(
            &mut grants,
            &snapshot.server.database,
            |read, database| read.is_valid_for_database(database),
            |read, labels| {
                read.redact_for_sharing(labels, &lookup, |request| {
                    request.redact_for_grammar(grammar);
                    redact_activity_context_for_sharing(request, &lookup);
                });
            },
        );
        let redacted = admit_shared_evidence(
            &mut s,
            crate::source_id::CURRENT_REQUEST_MEMORY,
            crate::message!("view.request_memory.invalid_capture"),
            result.map(|()| grants),
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.native.request_memory = redacted;
        }
    }
    if let Some(p) = &mut s.pressure {
        for read in &mut p.native.grants {
            redact_target(&mut read.description.target, &lookup);
            redact_partition(&mut read.description.partition, &lookup);
            read.capture.observation_id = lookup.mask(SensitiveKind::ObservationId, &read.capture.observation_id);
            // A shared artifact retains read distinction, not an address into the owner's private outbox.
            read.capture.revision = None;
            for row in &mut read.observations {
                row.statement.redact_for_grammar(grammar);
            }
        }
        // A failed re-key cannot leave a raw native identity in the shared snapshot.
        p.native.replication = p
            .native
            .replication
            .take()
            .and_then(|read| source_labels.try_read(|labels| replication::redact(read, &lookup, labels)).ok());
    }
    for space in s.spaces_mut() {
        space.origin = None;
        if space.name.contains(['/', '\\']) {
            space.name = if let Some(token) = &space.name_token {
                token.as_str().to_owned()
            } else {
                lookup.mask(SensitiveKind::FilePath, &space.name)
            };
        }
        for part in &mut space.parts {
            if part.name.contains(['/', '\\']) {
                part.name = if let Some(token) = &part.name_token {
                    token.as_str().to_owned()
                } else {
                    lookup.mask(SensitiveKind::FilePath, &part.name)
                };
            }
        }
    }
    for f in &mut s.query_families {
        f.sample = redact_stmt(&f.sample);
    }
    if let Some(report) = &mut s.deadlocks {
        report.source = culprit_model::plan::deadlock::disclosure::source(&report.source).to_owned();
        report.counted_since = report.counted_since.take().filter(|at| culprit_model::redact::is_valid_timestamp(at));
        for d in &mut report.deadlocks {
            crate::deadlock::redact_in(d, profile);
        }
        if report.note.is_some() {
            report.note =
                Some(profile.deadlock_limitation().unwrap_or_else(|| crate::t!("core.redact.deadlock_omitted")));
        }
    }
    catalog::redact_namespaces(&mut s, grammar, &lookup);
    catalog::redact_settings(&mut s, profile);
    s.server.redact_banner(profile);
    s.server.database = lookup.mask(SensitiveKind::DatabaseName, &s.server.database);
    s.redaction_stamps = Some(RedactionStamps::shared());
    Ok(s)
}

use culprit_model::sql::redact_partition_bound_for_grammar;

/// Build a detached sharing projection under the admitted snapshot and evidence grammars.
/// Admit the finding's engine-bearing references, including any statement grant, before masking
/// and removing its private receipts. Unresolved provenance requires every grammar in the roster.
/// Display names can survive a literal-looking spelling when the admitted catalog corroborates
/// them. Use the original for joins.
pub fn redact_finding_in(finding: &Finding, snapshot: &crate::ResolvedSnapshot<'_>) -> crate::Result<Finding> {
    let mut grammars = vec![snapshot.engine().grammar()];
    add_finding_evidence_grammars(finding, snapshot.wire(), snapshot.roster(), &mut grammars)?;
    let display_grammars: Vec<_> = snapshot.roster().engines().map(|owner| owner.grammar()).collect();
    redact_finding_with_grammars(finding, &grammars, &display_grammars, Some(snapshot.wire()), snapshot.engine().spec())
}

fn add_finding_evidence_grammars(
    finding: &Finding,
    snapshot: &Snapshot,
    roster: &crate::Roster,
    grammars: &mut Vec<&'static GrammarProfile>,
) -> crate::Result<()> {
    use std::collections::BTreeSet;

    let mut add = |grammar: &'static GrammarProfile| {
        if !grammars.iter().any(|existing| std::ptr::eq(*existing, grammar)) {
            grammars.push(grammar);
        }
    };
    let has_grant = finding.facts.statement_grant.is_some();
    if has_grant {
        add(roster.require(&crate::StatementGrantReference::ENGINE)?.grammar());
    }

    // Bare plan IDs in these facts have no query identity of their own. A baseline query
    // supplies context and cannot establish which query an explicit plan belongs to.
    let primary_query = finding
        .queries
        .first()
        .map(|query| query.id.as_str())
        .filter(|id| finding.queries.iter().all(|query| query.id == *id));
    let baseline = finding.facts.plan_baseline.as_ref().map(|baseline| baseline.query.as_str());
    let disjoint_baseline = baseline.is_some_and(|id| Some(id) != primary_query);
    let referenced: BTreeSet<_> = finding.queries.iter().map(|query| query.id.as_str()).chain(baseline).collect();
    let mut missing = referenced.clone();
    let mut seen = BTreeSet::new();
    let mut ambiguous_query = false;
    // QueryRef stores a node ID without the plan ID. A new plan may reuse the same node ID.
    let unbound_node = finding.queries.iter().any(|query| query.plan_node.is_some());
    // A timing comparison relates measurements, and neither ID binds the finding's text.
    let timing_comparison =
        matches!(finding.facts.runtime_variation, Some(crate::FindingRuntimeVariation::PlanAverages { .. }));
    let mut plan_ids: BTreeSet<_> = finding
        .facts
        .plan_change
        .iter()
        .flat_map(|change| [change.from.as_str(), change.to.as_str()])
        .chain(finding.facts.recommended_plan.iter().map(|plan| plan.plan.as_str()))
        .collect();
    let unbound_text = plan_ids.is_empty();

    for query in snapshot.queries() {
        if !referenced.contains(query.id.as_str()) {
            continue;
        }
        ambiguous_query |= !seen.insert(query.id.as_str());
        let current = query.plan.as_ref().map(|plan| (plan, query.plan_id.as_deref()));
        let retained = query
            .plan_history
            .as_ref()
            .and_then(|history| history.captured_plan.as_ref().map(|plan| (plan, history.captured_plan_id.as_deref())));
        if current.is_some() {
            missing.remove(query.id.as_str());
        }
        for (plan, id) in current.into_iter().chain(retained) {
            add(roster.require(&plan.engine)?.grammar());
            if primary_query == Some(query.id.as_str())
                && let Some(id) = id
            {
                plan_ids.remove(id);
            }
        }
    }
    // A grant belongs to an admitted read, but the finding does not bind its wording
    // to that read instead of the linked plans.
    if has_grant
        || unbound_text
        || unbound_node
        || timing_comparison
        || disjoint_baseline
        || ambiguous_query
        || !missing.is_empty()
        || !plan_ids.is_empty()
    {
        for engine in roster.engines() {
            add(engine.grammar());
        }
    }
    Ok(())
}

pub(crate) fn redact_finding_for_profile(finding: &Finding, profile: &crate::Profile) -> crate::Result<Finding> {
    let grammar = profile.grammar();
    redact_finding_with_grammars(finding, &[grammar], &[grammar], None, profile)
}

/// A label in prose may only denote the one query that this finding and the admitted scan agree on.
fn referenced_query_object<'a>(finding: &Finding, snapshot: &'a Snapshot) -> Option<&'a str> {
    let id = &finding.queries.first()?.id;
    if finding.queries.iter().any(|reference| &reference.id != id) {
        return None;
    }
    let mut matches = snapshot.queries().iter().filter(|query| &query.id == id);
    let name = matches.next()?.object_name.as_deref()?;
    matches.next().is_none().then_some(name)
}

/// A label that happens to look like a file token is no evidence of its origin. Bind it
/// to the current subject, the storage reading and this snapshot's file-path stamp.
fn subject_file_token<'a>(finding: &Finding, snapshot: &'a Snapshot) -> Option<&'a culprit_model::RedactionToken> {
    let subject = &finding.subject.name;
    let stamps = snapshot.redaction_stamps.as_ref()?;
    let (raw, token) = snapshot.spaces().find_map(|space| {
        let token = space.name_token.as_ref()?;
        (subject == &space.name || subject == token.as_str()).then_some((&space.name, token))
    })?;
    (stamps.lookup().mask(SensitiveKind::FilePath, raw) == token.as_str()).then_some(token)
}

fn finding_prose_labels(
    finding: &Finding,
    snapshot: &Snapshot,
    profile: &culprit_model::Profile,
) -> culprit_model::sql::FindingProseLabels {
    let mut labels = culprit_model::sql::FindingProseLabels::default();
    if let Some(name) = referenced_query_object(finding, snapshot) {
        labels.include_query_object(name, profile.grammar());
    }
    let objects = culprit_checks::deadlocks::deadlock_tables(&finding.base);
    if !objects.is_empty()
        && snapshot.deadlocks.as_ref().is_some_and(|report| {
            report.has_database_scope() && report.deadlocks.iter().any(|graph| graph.objects == objects)
        })
    {
        for name in objects {
            labels.include_deadlock_object(&name, profile);
        }
    }
    if let Some(token) = subject_file_token(finding, snapshot) {
        labels.include_file(token);
    }
    labels
}

fn redact_finding_with_grammars(
    finding: &Finding,
    grammars: &[&GrammarProfile],
    display_grammars: &[&GrammarProfile],
    snapshot: Option<&Snapshot>,
    profile: &culprit_model::Profile,
) -> crate::Result<Finding> {
    let mut f = finding.clone();
    // A standalone finding has no shared snapshot against which to rebuild its private read/row reference.
    f.facts.statement_grant = None;
    let mut evidence = snapshot.map(|snapshot| culprit_checks::finding_names::CatalogNameEvidence {
        database: &snapshot.server.database,
        storage: snapshot.pressure.as_ref().zip(snapshot.redaction_stamps.as_ref()).map(|(pressure, stamps)| {
            culprit_checks::slow_storage::StorageEvidence {
                files: &pressure.files,
                database: &snapshot.server.database,
                grouping: profile.storage_file_grouping(),
                stamps,
            }
        }),
        prose_labels: finding_prose_labels(finding, snapshot, profile),
        query_ids: snapshot.queries().iter().map(|q| q.id.as_str()).collect(),
        tables: snapshot.tables.iter().map(|t| (t.schema.as_str(), t.name.as_str())).collect(),
        columns: snapshot.columns.iter().map(|c| (c.schema.as_str(), c.table.as_str(), c.name.as_str())).collect(),
        indexes: snapshot.indexes.iter().map(|i| (i.schema.as_str(), i.table.as_str(), i.name.as_str())).collect(),
        settings: snapshot.settings.iter().map(|s| s.name.as_str()).collect(),
        sequences: snapshot.sequences().map(|s| s.name.as_str()).collect(),
    });
    if let Some(catalog) = &mut evidence {
        catalog.bind_display_names(&finding.subject, &finding.facts.base, profile.grammar());
    }
    culprit_checks::finding_names::redact_finding_fields(
        &mut f.base,
        |facts| &mut facts.base,
        grammars,
        display_grammars,
        evidence.as_ref(),
        profile,
    )?;
    Ok(f)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[test]
fn admitted_snapshot_redaction_matches_saved_snapshot_redaction() {
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    stamp_snapshot_for_test(&mut snapshot);
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_snapshot_in(&admitted).unwrap();
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(!wire.contains("127.0.0.1"));
    assert!(shared.redaction_stamps.as_ref().is_some_and(RedactionStamps::is_already_shared));
    assert_eq!(shared.redaction_stamps.as_ref().unwrap().len(), 0);
    let again = redact_snapshot_in(&crate::ResolvedSnapshot::resolve(&shared, &roster).unwrap()).unwrap();
    assert_eq!(serde_json::to_string(&again).unwrap(), wire);
}

#[cfg(test)]
#[test]
fn admitted_postgres_snapshot_redaction_matches_saved_output() {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    stamp_snapshot_for_test(&mut snapshot);
    let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_snapshot_in(&admitted).unwrap();
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(!wire.contains("127.0.0.1"));
    assert!(shared.redaction_stamps.as_ref().is_some_and(RedactionStamps::is_already_shared));
    let again = redact_snapshot_in(&crate::ResolvedSnapshot::resolve(&shared, &roster).unwrap()).unwrap();
    assert_eq!(serde_json::to_string(&again).unwrap(), wire);
}

#[cfg(test)]
#[test]
fn admitted_mssql_snapshot_redaction_keeps_plan_identity_and_measurements() {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let position = queries.iter().position(|q| q.plan.is_some()).unwrap();
    let query = &mut queries[position];
    query.text = "SELECT 'fixture-value'".into();
    let plan = query.plan.as_mut().unwrap();
    plan.edit_portable(|plan| {
        plan.statement = Some("SELECT 'fixture-plan-value'".into());
        Ok(())
    })
    .unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_snapshot_in(&admitted).unwrap();
    let original = &snapshot.queries()[position];
    let masked = &shared.queries()[position];
    assert_eq!(masked.id, original.id);
    assert_eq!(masked.plan_id, original.plan_id);
    assert_eq!(masked.total_time_ms, original.total_time_ms);
    assert_eq!(masked.text, "SELECT '?'");
    let plan = masked.plan.as_ref().unwrap();
    assert_eq!(plan.engine, crate::engine_ids::MSSQL);
    assert_eq!(plan.root.id, original.plan.as_ref().unwrap().root.id);
    assert_eq!(plan.statement.as_deref(), Some("SELECT '?'"));
    let wire = serde_json::to_vec(&shared).unwrap();
    assert!(!String::from_utf8_lossy(&wire).contains("fixture-value"));
    assert!(!String::from_utf8_lossy(&wire).contains("fixture-plan-value"));
    let reopened: Snapshot = serde_json::from_slice(&wire).unwrap();
    assert_eq!(serde_json::to_vec(&reopened).unwrap(), wire);
}
