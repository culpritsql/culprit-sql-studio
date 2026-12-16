//! Redact literal values before a plan, a comparison or a finding leaves the machine (a PR, a ticket, a chat). Strings
//! and numbers in SQL text and predicates become `'?'` and `?`; names (tables, columns, indexes) and parameter markers
//! (`@P1`, `$1`, `?`, `:name`) stay, so the text still explains the query. Each engine's quoting is followed: SQL
//! Server's `[names]` and `N'…'`, Postgres's `"names"`, `E'…'` and `$$…$$`, MySQL's `` `names` ``, `"…"` strings and
//! backslash escapes.

use crate::finding::Finding;
use crate::model::SnapshotDraft as Snapshot;
use culprit_model::dialect::grammar::GrammarProfile;
#[cfg(test)]
use culprit_model::redact::redact_identity;
pub(crate) use culprit_model::redact::redact_scoped_message;
pub(in crate::redact) use culprit_model::redact::{
    redact_baseline_with, redact_identity_with, redact_measurement_with, redact_native_identity, redact_reference,
    redact_resource_identity, redact_scope,
};
use culprit_model::{RedactionStamps, SensitiveKind, StampLookup};
pub(in crate::redact) use culprit_protocol::redact::redact_read_context;

mod catalog;
mod connection_outcomes;
#[cfg(test)]
mod page_server_reads;
mod plan;
mod pressure;
mod replication;
#[cfg(test)]
mod resource_counters;
mod resources;
mod sources;
mod statement_work;
pub(crate) mod visit;
mod wait_counters;

use culprit_model::sql::{redact_expression_for_grammar, redact_sql_for_grammar};
pub use plan::redact_plan_in;
pub use pressure::redact_pressure_signal;
pub(crate) use sources::SourceLabels;
pub use sources::public_source_name;
pub use visit::visit_snapshot_sensitive;
pub use wait_counters::redact_wait_stat;

/// Validate a live `QueryProgress::wait` token against the owner's `wait_rules()` and closed public progress wait set.
/// Prefix-wildcard wait classes in `wait_rules()` cannot admit open database, relation, or file identifiers unless the
/// owner's closed progress wait predicate also accepts the token.
pub fn is_public_progress_wait(profile: &culprit_model::Profile, wait: &str) -> bool {
    let trimmed = wait.trim();
    if trimmed.is_empty() {
        return false;
    }
    let rules = crate::engines::native_spec_for_id(profile.id).wait_rules();
    let exact_native_wait = rules.client_output.is_some_and(|w| trimmed.eq_ignore_ascii_case(w))
        || rules.mechanism(trimmed).is_some()
        || rules.commit_stage(trimmed).is_some();
    exact_native_wait || profile.is_public_progress_wait(trimmed)
}

fn admit_owner_progress_field(value: &mut Option<String>, allow: impl FnOnce(&str) -> bool) {
    if let Some(text) = value
        && !text.is_empty()
        && !allow(text)
    {
        *text = culprit_model::REDACTED_PLACEHOLDER.to_owned();
    }
}

/// Validate `QueryProgress` `state`, `wait`, `phase`, and `phase_percent_basis` strictly against the owner's declared
/// session states, `wait_rules()`, and closed progress vocabularies.
pub fn redact_query_progress_fields(
    profile: &culprit_model::Profile,
    state: &mut Option<String>,
    wait: &mut Option<String>,
    phase: &mut Option<String>,
    phase_percent_basis: &mut Option<String>,
) {
    admit_owner_progress_field(state, |text| profile.is_public_session_state(text));
    admit_owner_progress_field(wait, |text| is_public_progress_wait(profile, text));
    admit_owner_progress_field(phase, |text| profile.is_public_progress_phase(text));
    admit_owner_progress_field(phase_percent_basis, |text| profile.is_public_progress_phase_basis(text));
}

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

fn admit_shared_evidence<T>(
    snapshot: &mut Snapshot,
    source: &str,
    message: culprit_model::i18n::Message,
    result: culprit_model::error::Result<T>,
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
pub fn redact_snapshot_in(snapshot: &crate::ResolvedSnapshot<'_>) -> culprit_model::error::Result<Snapshot> {
    redact_snapshot_with(snapshot.wire(), snapshot.engine(), |plan| redact_plan_in_roster(plan, snapshot.roster()))
}

fn redact_plan_in_roster(
    plan: &culprit_portable_roster::BuiltinPlan,
    roster: &culprit_model::Roster,
) -> culprit_model::error::Result<culprit_portable_roster::BuiltinPlan> {
    let engine = roster.require(&plan.engine)?;
    let view = crate::engines::PlanView::open(plan, engine.plan_policy())?;
    Ok(redact_plan_in(view))
}

fn redact_snapshot_with<E>(
    snapshot: &Snapshot,
    owner: culprit_model::Engine,
    redact_nested_plan: impl Fn(
        &culprit_portable_roster::BuiltinPlan,
    ) -> std::result::Result<culprit_portable_roster::BuiltinPlan, E>,
) -> std::result::Result<Snapshot, E> {
    let profile = owner.spec();
    let mut s = snapshot.clone();
    let stamps = s.redaction_stamps.take().unwrap_or_default();
    let lookup = stamps.lookup();
    let mut source_labels = SourceLabels::new(profile.id, &lookup);
    s.withdraw_declared_originals_for_sharing();
    let native = crate::native_spec(owner);
    if native.redact_workload_page_server_reads(&mut s).is_err() {
        s.record_unavailable_evidence(
            crate::source_id::QUERY_STORE,
            culprit_model::message!("view.page_server_reads.invalid"),
        );
    }
    if !s.runtime_populations.as_ref().is_some_and(|catalog| catalog.is_valid() && !catalog.partitioned) {
        s.runtime_populations = None;
    }
    let resources = std::mem::take(&mut s.resources);
    s.resources = admit_shared_evidence(
        &mut s,
        crate::source_id::RESOURCES,
        culprit_model::message!("collection.invalid_source"),
        resources::redact(resources, &lookup),
    )
    .unwrap_or_default();
    if let Some(read) = s.pressure.as_mut().and_then(|pressure| pressure.native.wait_counters.take()) {
        // The raw carrier is validated before masking. Sharing never repairs an invalid original population.
        let result = source_labels.try_read(|labels| wait_counters::redact(read, &snapshot.server, &lookup, labels));
        let redacted = admit_shared_evidence(
            &mut s,
            crate::source_id::WAITS,
            culprit_model::message!("view.wait_counters.invalid"),
            result,
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.native.wait_counters = redacted;
        }
    }
    let mut withheld_before_scrub = Vec::new();
    let mut invalid_progress = Vec::new();
    s.observations.retain_mut(|obs| match &mut obs.body {
        crate::ObservationBody::ProviderAcquisition(recorded) => {
            **recorded = crate::RecordedProviderAcquisition::Unavailable {
                reason: culprit_model::message!("view.provider_acquisition.sharing_withheld"),
            };
            true
        }
        crate::ObservationBody::SourceAcquisition(recorded) => {
            recorded.withhold_for_sharing(culprit_model::message!("view.source_overhead.sharing_withheld"));
            true
        }
        crate::ObservationBody::Engine(fact) => match fact.withdraw_for_sharing(&lookup) {
            FactShareDisposition::Keep => {
                if fact
                    .redact_maintenance_progress_for_sharing(
                        &obs.source,
                        profile.grammar(),
                        &lookup,
                        &mut source_labels,
                    )
                    .is_err()
                {
                    invalid_progress.push(obs.source.clone());
                    return false;
                }
                true
            }
            FactShareDisposition::OutsideSnapshot => false,
            FactShareDisposition::DropAndRecordUnavailable { order, source, message } => {
                withheld_before_scrub.push((order, source, message));
                false
            }
        },
        crate::ObservationBody::Posture(posture) => {
            // Control-plane coverage can include a provider error and a hint.
            if !posture.coverage_notes.is_empty() {
                posture.coverage_notes.fill(culprit_model::message!("core.redact.collection_omitted").into());
            }
            true
        }
        crate::ObservationBody::Space(_)
        | crate::ObservationBody::Counter(_)
        | crate::ObservationBody::Sequence(_)
        | crate::ObservationBody::LogFailure(_)
        | crate::ObservationBody::IndexUsageScope(_)
        | crate::ObservationBody::StatementWork(_) => true,
        // A bare sample has no enclosing read to establish its publication
        // policy. Classify by payload, independent of source, key or validity.
        crate::ObservationBody::OperationalSpace(_)
        | crate::ObservationBody::CounterSample(_)
        | crate::ObservationBody::CounterSet(_)
        | crate::ObservationBody::CatalogCounters(_)
        | crate::ObservationBody::StatementCounters(_)
        | crate::ObservationBody::RuntimeDistribution(_)
        | crate::ObservationBody::DiagnosticRevision(_)
        | crate::ObservationBody::DeclaredSample(_) => false,
    });
    withheld_before_scrub.sort_by_key(|(order, _, _)| *order);
    for (_, source, message) in withheld_before_scrub {
        s.record_unavailable_evidence(source, message);
    }
    for source in invalid_progress {
        s.record_unavailable_evidence(&source, culprit_model::message!("view.maintenance_progress.invalid"));
    }
    if let Some(read) = s.pressure.as_mut().and_then(|pressure| pressure.native.instance_resources.take()) {
        let retained = admit_shared_evidence(
            &mut s,
            culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE,
            culprit_model::message!("view.instance_resources.invalid"),
            culprit_mssql::redact::redact_instance_resources(read, &lookup),
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.native.instance_resources = retained;
        }
    }
    let counters = s.pressure.as_mut().and_then(|pressure| pressure.native.resource_counters.take());
    if let Some(counters) = counters {
        let (clerk_gap, error_source, error_message, result) =
            native.redact_snapshot_resource_counters(counters, profile, &lookup);
        if let Some((source, message)) = clerk_gap {
            s.record_unavailable_evidence(source, message);
        }
        let redacted = admit_shared_evidence(&mut s, error_source, error_message, result);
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
        missing.reason.set(culprit_model::message!("core.redact.capability_omitted"));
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
    let database = snapshot.database_identity();
    let mut observations = std::mem::take(&mut s.observations);
    observations.retain_mut(|obs| match &mut obs.body {
        crate::ObservationBody::Engine(fact) => {
            match fact.redact_for_sharing(grammar, &database, &mut obs.source, &mut source_labels, &lookup) {
                FactShareDisposition::Keep => true,
                FactShareDisposition::OutsideSnapshot => false,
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
            culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
            culprit_model::message!("view.configured_log_rates.invalid"),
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
            culprit_model::message!("view.connection_outcomes.invalid"),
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
                Some(culprit_model::error_detail::CollectionStop::InvalidPage),
            ))
        })
    });
    s.set_statement_work(redacted_statement_work);
    if let Some(baseline) = &mut s.compilations_before {
        baseline.source = source_labels.name(&baseline.source);
        if let Some(context) = &mut baseline.context {
            redact_read_context(context, &lookup);
        }
    }
    s.render_observation_messages();
    let precomputed_expiry = crate::analysis::partition_tail::for_sharing(owner, &s);
    for table in &mut s.tables {
        culprit_model::redact::redact_partition_parent(&mut table.partition_of, grammar);
        table.definition = table.definition.as_deref().map(redact_stmt);
        if let Some(storage) = &mut table.storage {
            // Never trust a stored PartitionExpiryFacts; only facts recomputed from unredacted tables survive.
            culprit_model::redact::redact_table_storage_partitions(storage, grammar);
        }
    }
    for (idx, facts) in precomputed_expiry {
        if let Some(storage) = s.tables.get_mut(idx).and_then(|table| table.storage.as_mut()) {
            storage.partition_expiry = culprit_model::redact::sanitize_partition_expiry(&facts, grammar);
        }
    }
    for index in &mut s.indexes {
        if let Some(owner) = index.contention.as_mut().and_then(|counters| counters.source_owner.as_mut()) {
            redact_resource_identity(owner, &lookup);
        }
        culprit_check_kit::index_filter::redact_index_stat(
            &mut index.base,
            || snapshot.queries().iter().map(|q| (q.id.as_str(), q.text.as_str())).collect(),
            grammar,
            &lookup,
        );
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
        .chain(s.evictions_before.iter_mut().map(|b| &mut b.reference))
        .chain(s.compilations_before.iter_mut().filter_map(|b| b.reference.as_mut()))
    {
        redact_reference(reference, &lookup);
    }
    for counter in s.counters_mut() {
        if let Some(reference) = counter.before.as_mut().and_then(|b| b.reference.as_mut()) {
            redact_reference(reference, &lookup);
        }
    }
    if let Some(measurement) = s.evictions_before.as_mut().map(|b| &mut b.measurement) {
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
                    *error = source_labels.statement_error(profile, error);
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
    native.redact_snapshot_tuning(&mut s.tuning, grammar);
    if let Some(p) = &mut s.pressure {
        let mut labels = pressure::redact(&mut p.base, &snapshot.server.database, profile, &lookup);
        if let Some(retention) = p.native.retention.take() {
            let states = source_labels.transaction_states();
            let result = source_labels.try_read(|sources| {
                retention.redact_for_sharing(&snapshot.server.database, states, &mut |kind, value| match kind {
                    SensitiveKind::SourceName => sources.name(value),
                    _ => labels.distinct(kind, value),
                })
            });
            let redacted = admit_shared_evidence(
                &mut s,
                culprit_postgres_knowledge::retention::RetentionCoverage::SOURCE,
                culprit_model::message!("view.cleanup.invalid"),
                result,
            );
            if let Some(pressure) = &mut s.pressure {
                pressure.native.retention = redacted;
            }
        }
    }
    if let Some(mut grants) = s.pressure.as_mut().and_then(|pressure| pressure.native.request_memory.take()) {
        let result = grants.share_for_database(&snapshot.server.database, &mut source_labels, &lookup, |request| {
            request.redact_for_grammar(grammar);
            redact_activity_context_for_sharing(request, &lookup);
        });
        let redacted = admit_shared_evidence(
            &mut s,
            crate::source_id::CURRENT_REQUEST_MEMORY,
            culprit_model::message!("view.request_memory.invalid_capture"),
            result.map(|()| grants),
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.native.request_memory = redacted;
        }
    }
    if let Some(p) = &mut s.pressure {
        native.redact_snapshot_statement_grants(&mut p.native.grants, grammar, &lookup);
    }
    // A failed re-key cannot leave a raw native identity in the shared snapshot.
    if let Some(read) = s.pressure.as_mut().and_then(|pressure| pressure.native.replication.take()) {
        let result = source_labels.try_read(|labels| replication::redact(read, &lookup, labels));
        let issue = culprit_model::message!("view.replication.invalid");
        let gap_message = if source_labels.public_evidence_issue(crate::source_id::REPLICATION, Some(&issue)) {
            issue
        } else {
            culprit_model::message!("core.redact.collection_omitted")
        };
        let redacted = admit_shared_evidence(&mut s, crate::source_id::REPLICATION, gap_message, result);
        if let Some(pressure) = &mut s.pressure {
            pressure.native.replication = redacted;
        }
    }
    for space in s.spaces_mut() {
        culprit_model::redact::redact_space_usage(space, &lookup);
    }
    for f in &mut s.query_families {
        f.sample = redact_stmt(&f.sample);
    }
    if let Some(report) = &mut s.deadlocks {
        culprit_model::redact::redact_deadlock_report(report, profile, || {
            culprit_model::t!("core.redact.deadlock_omitted")
        });
    }
    catalog::redact_namespaces(&mut s, grammar, &lookup);
    catalog::redact_settings(&mut s, profile);
    s.server.redact_banner(profile);
    s.server.database = lookup.mask(SensitiveKind::DatabaseName, &s.server.database);
    s.redaction_stamps = Some(RedactionStamps::shared());
    Ok(s)
}

/// Build a detached sharing projection under the admitted snapshot and evidence grammars.
/// Admit the finding's engine-bearing references, including any statement grant, before masking
/// and removing its private receipts. Unresolved provenance requires every grammar in the roster.
/// Display names can survive a literal-looking spelling when the admitted catalog corroborates
/// them. Use the original for joins.
pub fn redact_finding_in(
    finding: &Finding,
    snapshot: &crate::ResolvedSnapshot<'_>,
) -> culprit_model::error::Result<Finding> {
    let mut grammars = vec![snapshot.engine().grammar()];
    add_finding_evidence_grammars(finding, snapshot.wire(), snapshot.roster(), &mut grammars)?;
    let display_grammars: Vec<_> = snapshot.roster().engines().map(|owner| owner.grammar()).collect();
    redact_finding_with_grammars(finding, &grammars, &display_grammars, Some(snapshot.wire()), snapshot.engine().spec())
}

fn add_finding_evidence_grammars(
    finding: &Finding,
    snapshot: &Snapshot,
    roster: &culprit_model::Roster,
    grammars: &mut Vec<&'static GrammarProfile>,
) -> culprit_model::error::Result<()> {
    let queries = snapshot.queries().iter().map(|query| culprit_checks::finding_names::FindingQueryEvidence {
        id: query.id.as_str(),
        current_plan: query.plan.as_ref().map(|plan| (&plan.engine, query.plan_id.as_deref())),
        retained_plan: query.plan_history.as_ref().and_then(|history| {
            history.captured_plan.as_ref().map(|plan| (&plan.engine, history.captured_plan_id.as_deref()))
        }),
    });
    culprit_checks::finding_names::collect_finding_evidence_grammars(
        &finding.base,
        &finding.facts.base,
        queries,
        roster,
        grammars,
    )
}

pub(crate) fn redact_finding_for_profile(
    finding: &Finding,
    profile: &culprit_model::Profile,
) -> culprit_model::error::Result<Finding> {
    let grammar = profile.grammar();
    redact_finding_with_grammars(finding, &[grammar], &[grammar], None, profile)
}

fn finding_prose_labels(
    finding: &Finding,
    snapshot: &Snapshot,
    profile: &culprit_model::Profile,
) -> culprit_model::sql::FindingProseLabels {
    let primary_query = finding
        .queries
        .first()
        .filter(|first| finding.queries.iter().all(|other| other.id == first.id))
        .and_then(|reference| snapshot.workload.as_ref()?.query(&reference.id))
        .map(|query| culprit_checks::finding_names::FindingQueryLabelInput {
            object_name: query.object_name.as_deref(),
            plan_engine: query.plan.as_ref().map(|plan| &plan.engine),
            plan_nodes: query.plan.as_ref().map(|plan| plan.nodes()).unwrap_or_default(),
        });
    let lookup_table = |schema: &str, relation: &str| {
        snapshot.table(schema, relation).map(|row| (row.schema.as_str(), row.name.as_str()))
    };
    culprit_checks::finding_names::finding_prose_labels(
        &finding.base,
        &finding.facts.base,
        culprit_checks::finding_names::FindingProseInput {
            database: &snapshot.server.database,
            engine: &snapshot.server.engine,
            redaction_stamps: snapshot.redaction_stamps.as_ref(),
            deadlocks: snapshot.deadlocks.as_ref(),
            spaces: snapshot.spaces().collect(),
            primary_query,
            lookup_table: &lookup_table,
        },
        profile,
    )
}

fn redact_finding_with_grammars(
    finding: &Finding,
    grammars: &[&GrammarProfile],
    display_grammars: &[&GrammarProfile],
    snapshot: Option<&Snapshot>,
    profile: &culprit_model::Profile,
) -> culprit_model::error::Result<Finding> {
    let mut f = finding.clone();
    // A standalone finding has no shared snapshot against which to rebuild its private read/row reference.
    f.facts.statement_grant = None;
    let mut evidence = snapshot.map(|snapshot| culprit_checks::finding_names::CatalogNameEvidence {
        database: &snapshot.server.database,
        storage: snapshot.pressure.as_ref().zip(snapshot.redaction_stamps.as_ref()).map(|(pressure, stamps)| {
            culprit_checks::slow_storage::StorageEvidence {
                files: &pressure.files,
                database: &snapshot.server.database,
                taken_at: &snapshot.taken_at,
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
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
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
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    let shared = redact_snapshot_in(&admitted).unwrap();
    let original = &snapshot.queries()[position];
    let masked = &shared.queries()[position];
    assert_eq!(masked.id, original.id);
    assert_eq!(masked.plan_id, original.plan_id);
    assert_eq!(masked.total_time_ms, original.total_time_ms);
    assert_eq!(masked.text, "SELECT '?'");
    let plan = masked.plan.as_ref().unwrap();
    assert_eq!(plan.engine, culprit_portable_roster::engine_ids::MSSQL);
    assert_eq!(plan.root.id, original.plan.as_ref().unwrap().root.id);
    assert_eq!(plan.statement.as_deref(), Some("SELECT '?'"));
    let wire = serde_json::to_vec(&shared).unwrap();
    assert!(!String::from_utf8_lossy(&wire).contains("fixture-value"));
    assert!(!String::from_utf8_lossy(&wire).contains("fixture-plan-value"));
    let reopened: Snapshot = serde_json::from_slice(&wire).unwrap();
    assert_eq!(serde_json::to_vec(&reopened).unwrap(), wire);
}
