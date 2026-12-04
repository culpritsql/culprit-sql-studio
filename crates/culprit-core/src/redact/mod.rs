//! Redact literal values before a plan, a comparison or a finding leaves the machine (a PR, a ticket, a chat). Strings
//! and numbers in SQL text and predicates become `'?'` and `?`; names (tables, columns, indexes) and parameter markers
//! (`@P1`, `$1`, `?`, `:name`) stay, so the text still explains the query. Each engine's quoting is followed: SQL
//! Server's `[names]` and `N'…'`, Postgres's `"names"`, `E'…'` and `$$…$$`, MySQL's `` `names` ``, `"…"` strings and
//! backslash escapes.

use crate::dialect::GrammarProfile;
#[cfg(feature = "telemetry")]
use crate::finding::Finding;
#[cfg(feature = "telemetry")]
use crate::model::{Engine, Snapshot};

#[cfg(feature = "telemetry")]
pub(crate) mod clickhouse;
#[cfg(feature = "telemetry")]
mod connection_outcomes;
#[cfg(feature = "telemetry")]
mod finding_names;
#[cfg(feature = "telemetry")]
mod instance_resources;
pub(crate) mod mssql;
#[cfg(feature = "telemetry")]
pub(crate) mod mysql;
#[cfg(feature = "telemetry")]
mod page_server_reads;
mod plan;
#[cfg(feature = "telemetry")]
pub(crate) mod postgres;
#[cfg(feature = "telemetry")]
mod replication;
#[cfg(feature = "telemetry")]
mod resource_counters;
#[cfg(feature = "telemetry")]
mod resources;
mod sql;
#[cfg(feature = "telemetry")]
pub(crate) mod sqlite;
#[cfg(feature = "telemetry")]
mod statement_work;
#[cfg(feature = "telemetry")]
mod wait_counters;
#[cfg(feature = "telemetry")]
pub(crate) mod yugabyte;

#[cfg(feature = "telemetry")]
pub(crate) use plan::redact_mssql_parameter_context;
pub(crate) use plan::redact_native_for_profile;
pub use plan::{is_showplan_xml_document, redact_native, redact_parameter_context, redact_plan};
pub use plan::{redact_native_in, redact_parameter_context_in, redact_plan_in};
pub(crate) use sql::redact_sql_with_grammar;
pub use sql::{redact_prose, redact_prose_for_grammar, redact_sql, redact_sql_in_mode, redact_strings, strip_database};
pub use sql::{
    redact_prose_in_mode_for_grammar, redact_sql_for_grammar, redact_sql_in_mode_for_grammar,
    redact_strings_for_grammar,
};

#[cfg(feature = "telemetry")]
pub(crate) enum FactShareDisposition {
    Keep,
    DropAndRecordUnavailable { order: u8, source: &'static str, message: crate::i18n::Message },
}

pub(crate) fn opaque(value: &str) -> String {
    use sha2::{Digest, Sha256};
    // Preserve our own tokens when a shared artifact is read again.
    if value.strip_prefix("redacted-").is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())) {
        value.into()
    } else {
        let digest: String = Sha256::digest(value.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect();
        format!("redacted-{digest}")
    }
}

/// Physical paths are not public finding identifiers. Logical catalog names remain recognizable.
pub fn shareable_name(value: &str) -> String {
    if value.contains(['/', '\\']) { opaque(value) } else { value.into() }
}

/// Keep database labels and equality relationships, without retaining connection endpoints or file paths.
pub fn redact_identity(identity: &mut crate::DatabaseIdentity) {
    use crate::DatabaseLocation;
    match &mut identity.location {
        DatabaseLocation::Server { host, port, instance } => {
            if !host.trim().is_empty() {
                let canonical = host.trim().trim_end_matches('.').to_ascii_lowercase();
                *host = if canonical.starts_with("redacted-") && *port == 1 {
                    opaque(&canonical)
                } else {
                    opaque(&format!("{canonical}:{port}"))
                };
            }
            if *port != 0 {
                *port = 1;
            }
            *instance = instance.as_deref().map(opaque);
        }
        DatabaseLocation::Socket { directory, port } => {
            if !directory.is_empty() {
                *directory = if directory.starts_with("redacted-") && *port == 1 {
                    opaque(directory)
                } else {
                    opaque(&format!("{directory}:{port}"))
                };
            }
            if *port != 0 {
                *port = 1;
            }
        }
        DatabaseLocation::File { path } if !path.is_empty() => *path = opaque(path),
        _ => {}
    }
    identity.incarnation = identity.incarnation.as_deref().map(opaque);
}

/// Keep a shared resource's kind and equality relationships without publishing its physical native identity.
pub fn redact_resource_identity(identity: &mut crate::telemetry::SharedResourceIdentity) {
    for native in [&mut identity.namespace, &mut identity.native] {
        redact_native_identity(native);
    }
}

/// Keep equality and repeat-sharing stability without publishing a physical source's native identity.
pub(in crate::redact) fn redact_native_identity(identity: &mut crate::telemetry::NativeIdentity) {
    identity.id = opaque(&identity.id);
    redact_native_qualifiers(identity);
}

pub(in crate::redact) fn redact_native_qualifiers(identity: &mut crate::telemetry::NativeIdentity) {
    for value in identity.qualifiers.values_mut() {
        *value = opaque(value);
    }
}

#[cfg(feature = "telemetry")]
pub(in crate::redact) fn redact_page_target(target: &mut crate::telemetry::MappedPageTarget) -> bool {
    use crate::telemetry::{PageTargetIdentityBasis, PageTargetScope};
    if !target.is_valid() {
        return false;
    }
    // Fixed system coordinates, native kinds and the creation clock are structural facts. Preserve them only
    // after validating this narrow basis; physical identifiers and the native process epoch remain opaque.
    let primary = target.identity_basis == PageTargetIdentityBasis::LocalTempdbPrimaryFileEpoch;
    if let PageTargetScope::SharedResource { context } = &mut target.scope {
        redact_read_context(context);
    }
    if primary {
        redact_qualifiers_except(&mut target.database, &["kind", "database_created_without_offset"]);
        redact_qualifiers_except(&mut target.file, &["kind", "file_type", "file_state"]);
    } else {
        redact_native_identity(&mut target.database);
        redact_native_identity(&mut target.file);
    }
    if let Some(object) = &mut target.object {
        redact_native_qualifiers(&mut object.native);
    }
    let Ok((database, file)) = target.scope.bind_identities(target.database.clone(), target.file.clone()) else {
        return false;
    };
    target.database = database;
    target.file = file;
    target.is_valid()
}

#[cfg(feature = "telemetry")]
fn redact_qualifiers_except(identity: &mut crate::telemetry::NativeIdentity, structural: &[&str]) {
    for (key, value) in &mut identity.qualifiers {
        if !structural.contains(&key.as_str()) {
            *value = opaque(value);
        }
    }
}

/// Ordinary export retains native evidence. Only this explicit sharing boundary withdraws private context.
#[cfg(feature = "telemetry")]
pub(in crate::redact) fn redact_activity_context_for_sharing(observation: &mut crate::telemetry::ActivityObservation) {
    observation.client = None;
    if let Some(crate::telemetry::SessionNativeContext::Mssql(native)) =
        observation.session_context.as_deref_mut().and_then(|context| context.native.as_deref_mut())
    {
        native.idle_connection = None;
    }
}

#[cfg(feature = "telemetry")]
pub(in crate::redact) fn redact_target(target: &mut crate::telemetry::CollectionTarget) {
    match target {
        crate::telemetry::CollectionTarget::Database(identity) => redact_identity(identity),
        crate::telemetry::CollectionTarget::Shared(identity) => redact_resource_identity(identity),
        crate::telemetry::CollectionTarget::ConfiguredConnection(identity) => identity.name = opaque(&identity.name),
    }
}

#[cfg(feature = "telemetry")]
pub(in crate::redact) fn redact_partition(partition: &mut crate::telemetry::SourcePartition) {
    if let crate::telemetry::SourcePartition::InstanceLocal { member, epoch } = partition {
        if let Some(member) = member {
            redact_resource_identity(member);
        }
        *epoch = epoch.as_deref().map(opaque);
    }
}

#[cfg(feature = "telemetry")]
pub(in crate::redact) fn redact_read_context(context: &mut crate::telemetry::NativeReadContext) {
    redact_target(&mut context.target);
    redact_partition(&mut context.partition);
}

pub fn redact_measurement(measurement: &mut crate::MeasurementContext) {
    redact_identity(&mut measurement.database);
    if let Some(population) = &mut measurement.population {
        redact_native_identity(population);
    }
    if let crate::MeasurementSource::Named(source) = &mut measurement.source {
        *source = redact_scope(source);
    }
}

// Native scope labels retain node/role visibility without publishing physical UUIDs or catalog role ids.
fn redact_scope(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((at, label)) = ["node ", "role "]
        .into_iter()
        .filter_map(|label| rest.find(label).map(|at| (at, label)))
        .min_by_key(|(at, _)| *at)
    {
        out.push_str(&rest[..at + label.len()]);
        let boundary = rest[..at].chars().next_back().is_none_or(|c| !c.is_alphanumeric() && c != '_');
        rest = &rest[at + label.len()..];
        let end = rest
            .bytes()
            .take_while(|b| if label == "node " { b.is_ascii_hexdigit() || *b == b'-' } else { b.is_ascii_digit() })
            .count();
        let value = &rest[..end];
        let valid = boundary && if label == "node " { value.replace('-', "").len() == 32 } else { !value.is_empty() };
        if valid {
            out.push_str(&if label == "node " { opaque(value) } else { "[redacted]".into() });
        } else {
            out.push_str(value);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

// Retained observation labels carry private scope identifiers separately from translated words.
#[cfg(feature = "telemetry")]
pub(in crate::redact) fn redact_scoped_message(message: &mut crate::i18n::Message) {
    use crate::i18n::{Message, MessageValue};
    match message {
        Message::Text { text } => *text = redact_scope(text),
        Message::Sequence { messages, .. } => {
            for message in messages {
                redact_scoped_message(message);
            }
        }
        Message::Catalog { arguments, .. } => {
            for (name, value) in arguments {
                match value {
                    MessageValue::Text(text) if name == "node" && !text.is_empty() => *text = opaque(text),
                    MessageValue::Text(text) if name == "role" && !text.is_empty() => *text = "[redacted]".into(),
                    MessageValue::Message(message) => redact_scoped_message(message),
                    _ => {}
                }
            }
        }
    }
}

pub(in crate::redact) fn redact_reference(reference: &mut crate::ScanReference) {
    reference.id = reference.id.as_deref().map(opaque);
    if let Some(database) = &mut reference.database {
        redact_identity(database);
    }
}

pub fn redact_baseline(reference: &mut crate::BaselineReference) {
    redact_reference(&mut reference.scan);
    if let Some(measurement) = &mut reference.measurement {
        redact_measurement(measurement);
    }
}

/// Only fixed, argument-free evidence rejection messages may survive sharing unchanged.
#[cfg(feature = "telemetry")]
fn public_evidence_issue(source: &str, message: Option<&crate::i18n::Message>) -> bool {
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
                | (crate::source_id::SUSPECT_PAGES, "view.suspect_pages.sharing_withheld")
                | (crate::source_id::WAITS, "view.wait_counters.invalid")
                | (crate::telemetry::TIMESCALE_JOBS_SOURCE, "view.jobs.invalid")
                | (crate::telemetry::MSSQL_AGENT_JOBS_SOURCE, "view.jobs.invalid")
                | (crate::telemetry::MSSQL_AGENT_JOBS_SOURCE, "view.mssql_agent_jobs.sharing_withheld")
                | (crate::telemetry::CACHED_RUNTIME_READ_SOURCE, "view.completed_spills.invalid")
                | (crate::source_id::QUERY_STORE, "view.page_server_reads.invalid")
        )
}

#[cfg(feature = "telemetry")]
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

/// A snapshot to build text that leaves the machine from (an export, a digest posted to chat): statements, plans,
/// query samples and deadlock statements go through the SQL lexer, so their literals become placeholders, and the
/// parameter values plans were compiled for are dropped. Findings checked from it can only quote what is left, so
/// nothing has to be picked back out of their prose: re-check this, don't redact the findings of the original.
#[cfg(feature = "telemetry")]
pub fn redact_snapshot(snapshot: &Snapshot) -> Snapshot {
    match redact_snapshot_with(snapshot, snapshot.server.engine.spec(), |plan| {
        Ok::<_, std::convert::Infallible>(redact_plan(plan))
    }) {
        Ok(redacted) => redacted,
        Err(never) => match never {},
    }
}

/// Redact a checked snapshot and its plans under the same roster.
/// Check each plan again as it enters the redaction code.
#[cfg(feature = "telemetry")]
pub fn redact_snapshot_in(snapshot: &crate::ResolvedSnapshot<'_>) -> crate::Result<Snapshot> {
    redact_snapshot_with(snapshot.wire(), snapshot.engine().spec(), |plan| {
        redact_plan_in_roster(plan, snapshot.roster())
    })
}

#[cfg(feature = "telemetry")]
fn redact_plan_in_roster(plan: &crate::Plan, roster: &crate::Roster) -> crate::Result<crate::Plan> {
    let engine = roster.require(&plan.engine)?;
    let view = crate::engines::PlanView::open(plan, engine.plan_policy())?;
    Ok(redact_plan_in(view))
}

#[cfg(feature = "telemetry")]
fn redact_snapshot_with<E>(
    snapshot: &Snapshot,
    profile: &crate::Profile,
    redact_nested_plan: impl Fn(&crate::Plan) -> std::result::Result<crate::Plan, E>,
) -> std::result::Result<Snapshot, E> {
    let mut s = snapshot.clone();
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
        resources::redact(resources),
    )
    .unwrap_or_default();
    if let Some(read) = s.pressure.as_mut().and_then(|pressure| pressure.wait_counters.take()) {
        // The raw carrier is validated before masking. Sharing never repairs an invalid original population.
        let names = read.sources.iter().map(|source| source.source.clone()).collect::<Vec<_>>();
        let result = wait_counters::redact(read, &snapshot.server);
        let redacted = admit_shared_evidence(
            &mut s,
            crate::source_id::WAITS,
            crate::message!("view.wait_counters.invalid"),
            result,
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.wait_counters = redacted;
        }
        for source in &mut s.sources {
            if names.contains(&source.source) {
                source.source = wait_counters::source_name(&source.source);
            }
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
        crate::ObservationBody::Engine(fact) => match fact.withdraw_for_sharing() {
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
    if let Some(read) = s.pressure.as_mut().and_then(|pressure| pressure.instance_resources.take()) {
        let retained = admit_shared_evidence(
            &mut s,
            crate::telemetry::INSTANCE_RESOURCES_SOURCE,
            crate::message!("view.instance_resources.invalid"),
            instance_resources::redact(read),
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.instance_resources = retained;
        }
    }
    let counters = s.pressure.as_mut().and_then(|pressure| pressure.resource_counters.take());
    if let Some(counters) = counters {
        let (clerks, counters): (Vec<_>, Vec<_>) =
            counters.into_iter().partition(crate::telemetry::memory_clerk_candidate);
        if !clerks.is_empty() {
            s.record_unavailable_evidence(
                crate::source_id::MEMORY_CLERKS,
                crate::message!("collected.memory_clerks.sharing_withheld"),
            );
        }
        let result =
            resource_counters::redact(counters, crate::native_spec(snapshot.server.engine).performance_counters());
        let redacted = admit_shared_evidence(
            &mut s,
            crate::source_id::PERFORMANCE_COUNTERS,
            crate::message!("view.counter_ratios.invalid"),
            result,
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.resource_counters = redacted;
        }
    }
    if let Some(identity) = &mut s.identity {
        redact_identity(identity);
    }
    if let Some(population) = s.options.as_mut().and_then(|options| options.workload_population.as_mut()) {
        redact_native_identity(population);
    }
    for note in &mut s.notes {
        if note.table.is_none() && public_evidence_issue(&note.collector, note.message.source()) {
            note.refresh_language();
            continue;
        }
        note.message.set("Collection details omitted from shared data.");
    }
    for source in &mut s.sources {
        if public_evidence_issue(&source.source, source.reason.as_ref().and_then(crate::LocalizedText::source)) {
            source.refresh_language();
            continue;
        }
        if let Some(reason) = &mut source.reason {
            reason.set("Collection details omitted from shared data.");
        }
    }
    for missing in &mut s.server.missing {
        missing.reason.set("This capability was not collected; diagnostic details omitted from shared data.");
        missing.fix = None;
        missing.action = None;
    }
    let grammar = profile.grammar();
    let ansi_quotes = grammar.ansi_quotes_sql_mode
        && snapshot
            .setting("sql_mode")
            .is_some_and(|m| m.value.split(',').any(|f| f.trim().eq_ignore_ascii_case("ANSI_QUOTES")));
    let redact_stmt = |text: &str| redact_sql_in_mode_for_grammar(text, grammar, ansi_quotes);
    let redact_words = |text: &str| redact_prose_in_mode_for_grammar(text, grammar, ansi_quotes);
    for failure in s.log_failures_mut() {
        failure.statement = redact_stmt(&failure.statement);
    }
    let mut withheld_after_scrub = Vec::new();
    let mut observations = std::mem::take(&mut s.observations);
    observations.retain_mut(|obs| match &mut obs.body {
        crate::ObservationBody::Engine(fact) => {
            match fact.redact_for_sharing(grammar, &mut obs.source, &mut s.sources) {
                FactShareDisposition::Keep => true,
                FactShareDisposition::DropAndRecordUnavailable { order, source, message } => {
                    withheld_after_scrub.push((order, source, message));
                    false
                }
            }
        }
        _ => true,
    });
    s.observations = observations;
    withheld_after_scrub.sort_by_key(|(order, _, _)| *order);
    for (_, source, message) in withheld_after_scrub {
        s.record_unavailable_evidence(source, message);
    }
    let configured = s.pressure.as_mut().and_then(|pressure| pressure.configured_log_rates.take());
    if let Some(evidence) = configured {
        let redacted = admit_shared_evidence(
            &mut s,
            crate::telemetry::CONFIGURED_LOG_RATES_SOURCE,
            crate::message!("view.configured_log_rates.invalid"),
            mssql::configured_log_rates::redact(evidence),
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.configured_log_rates = redacted;
        }
    }
    let connections = s.pressure.as_mut().and_then(|pressure| pressure.connection_outcomes.take());
    if let Some(evidence) = connections {
        let redacted = admit_shared_evidence(
            &mut s,
            crate::source_id::SESSIONS,
            crate::message!("view.connection_outcomes.invalid"),
            connection_outcomes::redact(evidence),
        );
        if let Some(pressure) = &mut s.pressure {
            pressure.connection_outcomes = redacted;
        }
    }
    let redacted_statement_work = s.take_statement_work().map(|read| {
        // Invalid original evidence remains an explicit gap; masking must not repair it into native proof.
        let source = opaque(&read.source);
        statement_work::redact(read).unwrap_or_else(|error| {
            Box::new(crate::telemetry::StatementCounterSnapshot::unavailable(
                &source,
                error.code,
                Some(crate::telemetry::CollectionStop::InvalidPage),
            ))
        })
    });
    s.set_statement_work(redacted_statement_work);
    if let Some(context) = s.compilations_before.as_mut().and_then(|baseline| baseline.context.as_mut()) {
        redact_read_context(context);
    }
    if let Some(evidence) = s.maintenance_progress_mut() {
        redact_read_context(&mut evidence.context);
        if let Some(focus) = &mut evidence.result.focus {
            redact_target(&mut focus.target);
            redact_partition(&mut focus.partition);
            focus.epoch = opaque(&focus.epoch);
            focus.original.redact_for_grammar(grammar);
            redact_activity_context_for_sharing(&mut focus.original);
            redact_native_identity(&mut focus.statement_identity);
            focus.original.statement_identity = Some(focus.statement_identity.clone());
        }
        for row in &mut evidence.observations {
            if let Some(fact) = row.body.engine_fact_mut() {
                fact.redact_maintenance_statement(redact_native_identity);
            }
        }
    }
    s.render_observation_messages();
    for table in &mut s.tables {
        table.definition = table.definition.as_deref().map(redact_stmt);
        if let Some(storage) = &mut table.storage {
            for option in &mut storage.options {
                if let Some(bound) = option.strip_prefix("partition_bound=") {
                    *option = format!("partition_bound={}", redact_partition_bound_for_grammar(bound, grammar));
                }
            }
        }
    }
    for index in &mut s.indexes {
        if let Some(owner) = index.contention.as_mut().and_then(|counters| counters.source_owner.as_mut()) {
            redact_resource_identity(owner);
        }
        if index.filter_facts.is_none()
            && let Some(filter) = &index.filter
        {
            index.filter_facts = Some(crate::IndexFilterFacts {
                fingerprint: opaque(filter),
                matching_queries: snapshot
                    .queries()
                    .iter()
                    .filter(|q| crate::index_filter::matches(&index.table, filter, &q.text))
                    .map(|q| q.id.clone())
                    .collect(),
                equalities: crate::index_filter::filter_equalities(filter)
                    .map(|pairs| pairs.into_iter().map(|(column, value)| (column, redact_stmt(&value))).collect()),
            });
        }
        if let Some(facts) = &mut index.filter_facts {
            facts.fingerprint = opaque(&facts.fingerprint);
            if let Some(equalities) = &mut facts.equalities {
                for (_, value) in equalities {
                    *value = redact_stmt(value);
                }
            }
        }
        index.filter = index.filter.as_deref().map(redact_stmt);
        index.definition = index.definition.as_deref().map(redact_stmt);
    }
    for column in &mut s.columns {
        column.default = column.default.as_deref().map(redact_stmt);
    }
    for point in s.contention_before.iter_mut().flat_map(|baseline| baseline.indexes.values_mut()) {
        if let Some(owner) = &mut point.source_owner {
            redact_resource_identity(owner);
        }
    }
    for point in s
        .escalations_before
        .iter_mut()
        .flat_map(|baseline| baseline.tables.values_mut())
        .flat_map(|indexes| indexes.values_mut())
    {
        redact_resource_identity(&mut point.source_owner);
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
        redact_reference(reference);
    }
    for counter in s.counters_mut() {
        if let Some(reference) = counter.before.as_mut().and_then(|b| b.reference.as_mut()) {
            redact_reference(reference);
        }
    }
    if let Some(measurement) = s.evictions_before.as_mut().and_then(|b| b.measurement.as_mut()) {
        redact_measurement(measurement);
    }
    if let Some(w) = &mut s.workload {
        if let Some(population) = &mut w.population {
            redact_native_identity(population);
        }
        // Partitioned catalog history can contain endpoints and replica names. An empty, positively unpartitioned
        // catalog has no private population data and retains the native proof used by independent plan advice.
        if !w.population_catalog.as_ref().is_some_and(|catalog| catalog.is_valid() && !catalog.partitioned) {
            w.population_catalog = None;
        }
        w.source = redact_scope(&w.source);
        w.source_label = None;
        if let Some(counters) = &mut w.counter_set {
            counters.members =
                std::mem::take(&mut counters.members).into_iter().map(|(node, epoch)| (opaque(&node), epoch)).collect();
        }
        for reference in &mut w.history_inputs {
            redact_baseline(reference);
        }
        for q in &mut w.queries {
            // Shared query labels and metrics are not authority for a current native lookup.
            if let Some(resources) = q.costs.as_mut().and_then(|c| c.clickhouse.as_mut()) {
                resources.redact_examples(opaque);
            }
            q.native_identity = None;
            q.native_plan_identity = None;
            q.text = redact_stmt(&q.text);
            q.plan = q.plan.as_ref().map(&redact_nested_plan).transpose()?;
            if let Some(history) = &mut q.plan_history {
                history.source.redact(redact_scoped_message);
                history.note.redact(redact_scoped_message);
                history.captured_plan = history.captured_plan.as_ref().map(&redact_nested_plan).transpose()?;
            }
            for p in &mut q.plans {
                p.native_identity = None;
                p.compiled = None;
            }
        }
    }
    if let Some(tuning) = &mut s.tuning {
        for recommendation in &mut tuning.recommendations {
            recommendation.script = recommendation.script.as_deref().map(redact_stmt);
            recommendation.reason = recommendation.reason.as_deref().map(redact_words);
        }
        for forced in &mut tuning.forced_plans {
            forced.last_failure_reason =
                forced.last_failure_reason.as_deref().map(|_| "Failure details omitted from shared data.".into());
        }
        for hint in &mut tuning.hints {
            hint.hint = redact_stmt(&hint.hint);
            hint.last_failure_reason =
                hint.last_failure_reason.as_deref().map(|_| "Failure details omitted from shared data.".into());
        }
    }
    if let Some(p) = &mut s.pressure {
        if let Some(transaction) = &mut p.oldest_transaction {
            transaction.program = None;
        }
        if let Some(retention) = &mut p.retention {
            for holder in &mut retention.holders {
                holder.redact_context();
            }
        }
        if let Some(grants) = &mut p.request_memory {
            redact_read_context(&mut grants.context);
            for grant in &mut grants.observations {
                if let Some(request) = &mut grant.request {
                    request.redact_for_grammar(grammar);
                    redact_activity_context_for_sharing(request);
                }
            }
        }
        for read in &mut p.grants {
            redact_target(&mut read.description.target);
            redact_partition(&mut read.description.partition);
            read.capture.observation_id = opaque(&read.capture.observation_id);
            // A shared artifact retains read distinction, not an address into the owner's private outbox.
            read.capture.revision = None;
            for row in &mut read.observations {
                if let crate::telemetry::DefinitionPayload::Available { text, .. } = &row.statement {
                    row.statement = crate::telemetry::DefinitionPayload::sql_with_grammar(text, grammar);
                }
            }
        }
        for file in &mut p.files {
            file.name = shareable_name(&file.name);
        }
        for replica in &mut p.replicas {
            replica.error = replica.error.as_deref().map(|e| {
                if e.is_empty() { "".into() } else { "Replication error details omitted from shared data.".into() }
            });
        }
        // A failed re-key cannot leave a raw native identity in the shared snapshot.
        p.replication = p.replication.take().and_then(|read| replication::redact(read).ok());
    }
    for space in s.spaces_mut() {
        space.origin = None;
        space.name = shareable_name(&space.name);
        for part in &mut space.parts {
            part.name = shareable_name(&part.name);
        }
    }
    for f in &mut s.query_families {
        f.sample = redact_stmt(&f.sample);
    }
    if let Some(report) = &mut s.deadlocks {
        for d in &mut report.deadlocks {
            d.redact_in(profile);
        }
        if report.note.is_some() {
            report.note = Some(
                profile
                    .deadlock_limitation()
                    .unwrap_or_else(|| "Deadlock collection was limited; details omitted from shared data.".into()),
            );
        }
    }
    Ok(s)
}

/// Redact literal values in a partition bound expression (`FOR VALUES IN ('tenant_a', 'tenant_b')`) while keeping
/// `DEFAULT`, `MAXVALUE`, and ISO date/timestamp range bounds (`'2026-10-01'`) so partition expiry checks still work
/// on shared snapshots.
pub(crate) fn redact_partition_bound_for_grammar(bound: &str, grammar: &GrammarProfile) -> String {
    if bound.eq_ignore_ascii_case("default") || bound.eq_ignore_ascii_case("maxvalue") {
        return bound.to_string();
    }
    let mut dates: Vec<String> = Vec::new();
    let mut masked = String::with_capacity(bound.len());
    let mut rest = bound;
    while let Some(open) = rest.find('\'') {
        masked.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = find_closing_single_quote(after_open) {
            let candidate = &after_open[..close];
            if is_iso_date_or_timestamp(candidate) {
                let idx = dates.len();
                dates.push(format!("'{candidate}'"));
                masked.push_str(&format!("__culprit_date_{idx}__"));
            } else {
                masked.push_str(&rest[open..open + 1 + close + 1]);
            }
            rest = &after_open[close + 1..];
            continue;
        }
        masked.push_str(&rest[open..]);
        rest = "";
        break;
    }
    masked.push_str(rest);
    let mut redacted = redact_sql_for_grammar(&masked, grammar);
    for (idx, date_lit) in dates.iter().enumerate() {
        redacted = redacted.replace(&format!("__culprit_date_{idx}__"), date_lit);
    }
    redacted
}

fn find_closing_single_quote(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_iso_date_or_timestamp(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 10 || trimmed.len() > 35 {
        return false;
    }
    let b = trimmed.as_bytes();
    let is_ymd = b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4] == b'-'
        && b[5].is_ascii_digit()
        && b[6].is_ascii_digit()
        && b[7] == b'-'
        && b[8].is_ascii_digit()
        && b[9].is_ascii_digit();
    if !is_ymd {
        return false;
    }
    if trimmed.len() == 10 {
        crate::format::epoch_seconds(&format!("{trimmed}T00:00:00Z")).is_some()
    } else {
        crate::format::epoch_seconds(trimmed).is_some()
    }
}

/// A second layer over [`redact_snapshot`], for text from a finding that wasn't checked from a redacted snapshot (a
/// plug-in check an export can't re-run): its prose redacted with [`redact_prose`], which reads SQL out of prose by
/// heuristics and so can't be the only layer. Fix SQL can also quote catalog predicates or plugin-supplied values.
#[cfg(feature = "telemetry")]
pub fn redact_finding(finding: &Finding, engine: Engine) -> Finding {
    redact_finding_for_grammar(finding, engine.grammar())
}

/// Build a detached sharing projection under the admitted snapshot and evidence grammars.
/// Admit the finding's engine-bearing references, including any statement grant, before masking
/// and removing its private receipts. Unresolved provenance requires every grammar in the roster.
/// Display names can survive a literal-looking spelling when the admitted catalog corroborates
/// them. Use the original for joins.
#[cfg(feature = "telemetry")]
pub fn redact_finding_in(finding: &Finding, snapshot: &crate::ResolvedSnapshot<'_>) -> crate::Result<Finding> {
    let mut grammars = vec![snapshot.engine().grammar()];
    add_finding_evidence_grammars(finding, snapshot.wire(), snapshot.roster(), &mut grammars)?;
    let display_grammars: Vec<_> = snapshot.roster().engines().map(crate::ResolvedEngine::grammar).collect();
    Ok(redact_finding_with_grammars(finding, &grammars, &display_grammars, Some(snapshot.wire())))
}

#[cfg(feature = "telemetry")]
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

#[cfg(feature = "telemetry")]
pub(crate) fn redact_finding_for_grammar(finding: &Finding, grammar: &GrammarProfile) -> Finding {
    redact_finding_with_grammars(finding, &[grammar], &[grammar], None)
}

#[cfg(feature = "telemetry")]
fn redact_finding_with_grammars(
    finding: &Finding,
    grammars: &[&GrammarProfile],
    display_grammars: &[&GrammarProfile],
    snapshot: Option<&Snapshot>,
) -> Finding {
    let prose = |text: &str| mask_finding_text(text, grammars, redact_prose_for_grammar).unwrap_or_else(|| "…".into());
    let sql = |text: &str| mask_finding_text(text, grammars, redact_sql_for_grammar);
    let redact_label = |text: &mut String| {
        if display_grammars.iter().any(|grammar| sql::redact_finding_label_for_grammar(text, grammar) != *text) {
            *text = "…".into();
        }
    };
    let mut f = finding.clone();
    // Original editor locations authorize edits only in the original private document.
    f.facts.statement = None;
    // A standalone finding has no shared snapshot against which to rebuild its private read/row reference.
    f.facts.statement_grant = None;
    f.title = prose(&f.title);
    f.summary = prose(&f.summary);
    f.caveats = f.caveats.iter().map(|c| prose(c)).collect();
    f.verify = f.verify.iter().map(|v| prose(v)).collect();
    redact_label(&mut f.impact.label);
    for m in &mut f.metrics {
        redact_label(&mut m.label);
        m.text = m.text.as_deref().map(prose);
    }
    for q in &mut f.queries {
        q.note = q.note.as_deref().map(prose);
    }
    if let Some(fix) = &mut f.fix {
        fix.summary = prose(&fix.summary);
        fix.cost = fix.cost.as_deref().map(prose);
        fix.sql = fix.sql.as_deref().and_then(sql);
    }
    finding_names::redact_display_names(&mut f, snapshot, display_grammars);
    f
}

#[cfg(feature = "telemetry")]
fn mask_finding_text(
    text: &str,
    grammars: &[&GrammarProfile],
    redact: fn(&str, &GrammarProfile) -> String,
) -> Option<String> {
    let mut masked = None;
    for grammar in grammars {
        let candidate = redact(text, grammar);
        if candidate == text {
            continue;
        }
        // Every reader sees the original bytes. If two masks disagree, withhold the field
        // so an earlier substitution cannot hide a literal from another reader.
        if masked.as_ref().is_some_and(|previous| previous != &candidate) {
            return None;
        }
        masked = Some(candidate);
    }
    Some(masked.unwrap_or_else(|| text.to_owned()))
}

#[cfg(all(test, feature = "telemetry"))]
mod tests;

#[cfg(all(test, feature = "telemetry"))]
#[test]
fn admitted_snapshot_redaction_matches_saved_snapshot_redaction() {
    let snapshot: crate::Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    let roster = crate::Roster::new([snapshot.server.engine]).unwrap();
    let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
    assert_eq!(
        crate::telemetry::digest(serde_json::to_string(&redact_snapshot_in(&admitted).unwrap()).unwrap().as_bytes()),
        "ed6e85f44951a0a6432925186df6e83b817826ff799e3b56963e81f9d45d9a3b"
    );
}

#[cfg(all(test, feature = "telemetry"))]
#[test]
fn admitted_postgres_and_mssql_snapshot_redaction_matches_saved_output() {
    let mut expected = [
        "4e2d56c14ffcec17a4f525143b5d5581ff7fcc403167fb391693f66b98f34ac8",
        "b570e7213b48ed25102105809a4168ff838ed77a72cfb885234b2bb3060d56bf",
    ]
    .into_iter();
    for fixture in
        [include_str!("../../../../fixtures/postgres-demo.json"), include_str!("../../../../fixtures/mssql-demo.json")]
    {
        let snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
        let roster = crate::Roster::new([snapshot.server.engine]).unwrap();
        let admitted = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        assert_eq!(
            crate::telemetry::digest(
                serde_json::to_string(&redact_snapshot_in(&admitted).unwrap()).unwrap().as_bytes()
            ),
            expected.next().unwrap(),
            "{:?}",
            snapshot.server.engine
        );
    }
    assert!(expected.next().is_none());
}
