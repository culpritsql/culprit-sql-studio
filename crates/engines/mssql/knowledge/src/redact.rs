//! SQL Server keyless redaction and sensitive-identity traversal for engine-owned telemetry facts.

pub mod snapshot;

use crate::catalog::index_operations::contention::{
    IndexEscalationCounts, IndexLockCounts,
    history::{ContentionBaseline, EscalationBaseline},
};
use crate::query_store::compilation::baseline::CompilationBaseline;
use crate::request_work::page_waits::{MappedPageIdentity, PageScopeAdmission};
use culprit_model::redact::{
    ReplicaStatuses, redact_native_identity, redact_native_qualifiers, redact_resource_identity,
};
use culprit_model::redact::{visit_native_identity, visit_native_qualifiers, visit_resource_identity};
use culprit_model::resources::ReplicaRole;
use culprit_model::{NativeIdentity, Result, SensitiveKind, StampLookup};
use culprit_protocol::redact::{redact_read_context, visit_read_context};
use culprit_protocol::{CollectionStop, ObservationReadContext};

use crate::memory_failures::MemoryFailureSnapshot;
use crate::native_failures::extended_events::MssqlExtendedEventsSnapshot;
use crate::replication::samples::{AvailabilityReplicaSample, GeoReplicationSample};
use crate::request_work::page_waits::{MappedPageTarget, PageTargetIdentityBasis, PageTargetScope};
use crate::resources::instance::InstanceResourceRead;
use crate::resources::log_rates::ConfiguredLogRateRead;
use culprit_mssql_portable::reports::page_reads::PageServerReadSummary;

pub fn replica_statuses(role: ReplicaRole) -> ReplicaStatuses {
    if role != ReplicaRole::Replica {
        return ReplicaStatuses::default();
    }
    ReplicaStatuses {
        states: &[
            "NOT SYNCHRONIZING",
            "SYNCHRONIZING",
            "SYNCHRONIZED",
            "REVERTING",
            "INITIALIZING",
            "PENDING",
            "SEEDING",
            "CATCH_UP",
            "SUSPENDED",
        ],
        sync_modes: &["SYNCHRONOUS_COMMIT", "ASYNCHRONOUS_COMMIT", "CONFIGURATION_ONLY"],
        wal_states: &[],
    }
}

/// An unavailable source retains only its own fixed, argument-free reason after publication.
pub fn public_evidence_issues(source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
    use crate::read_sources::{activity, query_store, resources};
    use culprit_model::catalog_key;
    const ISSUES: &[(&str, &[culprit_model::i18n::CatalogKey<'static>])] = &[
        (resources::CONFIGURED_LOG_RATES.id, &[catalog_key!("view.configured_log_rates.invalid")]),
        (
            resources::HYPERSCALE_LOG_COMPONENTS.id,
            &[
                catalog_key!("view.hyperscale_log_components.invalid"),
                catalog_key!("view.hyperscale_log_components.sharing_withheld"),
            ],
        ),
        (
            resources::PERFORMANCE_COUNTERS.id,
            &[catalog_key!("view.counter_ratios.invalid"), catalog_key!("view.performance_counters.invalid")],
        ),
        (
            resources::TEMPDB_METADATA_MEMORY.id,
            &[
                catalog_key!("view.tempdb_metadata_memory.invalid"),
                catalog_key!("view.tempdb_metadata_memory.sharing_withheld"),
            ],
        ),
        (
            resources::MEMORY_CLERKS.id,
            &[
                catalog_key!("collected.memory_clerks.invalid"),
                catalog_key!("collected.memory_clerks.sharing_withheld"),
            ],
        ),
        (
            crate::catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
            &[
                catalog_key!("view.database_properties.invalid"),
                catalog_key!("view.database_properties.sharing_withheld"),
            ],
        ),
        (resources::INSTANCE_RESOURCES.id, &[catalog_key!("view.instance_resources.invalid")]),
        (
            crate::operations::storage::FILE_CAPACITY.name,
            &[catalog_key!("view.storage.invalid"), catalog_key!("view.storage.sharing_withheld")],
        ),
        (
            crate::suspect_pages::SOURCE,
            &[catalog_key!("view.suspect_pages.invalid"), catalog_key!("view.suspect_pages.sharing_withheld")],
        ),
        (
            crate::agent_jobs::JOBS,
            &[catalog_key!("view.jobs.invalid"), catalog_key!("view.mssql_agent_jobs.sharing_withheld")],
        ),
        (crate::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE, &[catalog_key!("view.completed_spills.invalid")]),
        (query_store::COMPILATION_GATEWAYS.id, &[catalog_key!("view.compiler_admission.invalid")]),
        (query_store::QUERY_COMPILATION.id, &[catalog_key!("view.compilation.invalid")]),
        (activity::PAGE_WAIT_TARGETS.id, &[catalog_key!("view.page_waits.invalid_capture")]),
        (activity::TASK_SPACE.id, &[catalog_key!("view.task_space.invalid_capture")]),
        (culprit_model::Source::CURRENT_REQUEST_MEMORY.name, &[catalog_key!("view.request_memory.invalid_capture")]),
        (query_store::QUERY_STORE.id, &[catalog_key!("view.page_server_reads.invalid")]),
        (crate::read_sources::replication::REPLICATION.id, &[catalog_key!("view.replication.invalid")]),
    ];
    ISSUES.iter().find_map(|&(id, keys)| (id == source).then_some(keys)).unwrap_or_default()
}

pub fn redact_availability_replica(sample: &mut AvailabilityReplicaSample, lookup: &StampLookup<'_>) {
    // Native GUIDs are already opaque identifiers with a validated representation. Keep their equality/key.
    pseudonymize(&mut sample.database_name, SensitiveKind::DatabaseName, lookup);
    pseudonymize(&mut sample.native_name, SensitiveKind::Replica, lookup);
    if let Some(group) = &mut sample.group {
        pseudonymize(&mut group.name, SensitiveKind::AvailabilityGroup, lookup);
        pseudonymize(&mut group.primary_replica, SensitiveKind::Replica, lookup);
    }
    if let Some(replica) = &mut sample.replica {
        for url in [&mut replica.endpoint_url, &mut replica.read_only_routing_url, &mut replica.read_write_routing_url]
        {
            pseudonymize(url, SensitiveKind::EndpointUrl, lookup);
        }
    }
}

pub fn visit_availability_replica(sample: &AvailabilityReplicaSample, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(name) = &sample.database_name {
        visit(SensitiveKind::DatabaseName, name);
    }
    if let Some(name) = &sample.native_name {
        visit(SensitiveKind::Replica, name);
    }
    if let Some(group) = &sample.group {
        if let Some(name) = &group.name {
            visit(SensitiveKind::AvailabilityGroup, name);
        }
        if let Some(primary) = &group.primary_replica {
            visit(SensitiveKind::Replica, primary);
        }
    }
    if let Some(replica) = &sample.replica {
        for url in [&replica.endpoint_url, &replica.read_only_routing_url, &replica.read_write_routing_url]
            .into_iter()
            .flatten()
        {
            visit(SensitiveKind::EndpointUrl, url);
        }
    }
}

pub fn redact_geo_link(sample: &mut GeoReplicationSample, lookup: &StampLookup<'_>) {
    pseudonymize(&mut sample.partner_server, SensitiveKind::HostEndpoint, lookup);
    pseudonymize(&mut sample.partner_database, SensitiveKind::DatabaseName, lookup);
}

pub fn visit_geo_link(sample: &GeoReplicationSample, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let Some(server) = &sample.partner_server {
        visit(SensitiveKind::HostEndpoint, server);
    }
    if let Some(database) = &sample.partner_database {
        visit(SensitiveKind::DatabaseName, database);
    }
}

pub fn redact_instance_resources(
    mut read: Box<InstanceResourceRead>,
    lookup: &StampLookup<'_>,
) -> Result<Box<InstanceResourceRead>> {
    if !read.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let ObservationReadContext::Native { context } = &mut read.context {
        redact_read_context(context, lookup);
    }
    read.is_valid().then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
}

pub fn visit_instance_resources(read: &InstanceResourceRead, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let ObservationReadContext::Native { context } = &read.context {
        visit_read_context(context, visit);
    }
}

pub fn redact_page_target(target: &mut MappedPageTarget, lookup: &StampLookup<'_>) -> bool {
    if !target.is_valid() {
        return false;
    }
    // Fixed system coordinates, native kinds and the creation clock are structural facts. Preserve them only
    // after validating this narrow basis; physical identifiers and the native process epoch remain opaque.
    let primary = target.identity_basis == PageTargetIdentityBasis::LocalTempdbPrimaryFileEpoch;
    if let PageTargetScope::SharedResource { context } = &mut target.scope {
        redact_read_context(context, lookup);
    }
    if primary {
        redact_qualifiers_except(&mut target.database, &["kind", "database_created_without_offset"], lookup);
        redact_qualifiers_except(&mut target.file, &["kind", "file_type", "file_state"], lookup);
    } else {
        target.database.id = lookup.mask(SensitiveKind::NativeIdentity, &target.database.id);
        redact_qualifiers_except(&mut target.database, &[], lookup);
        redact_native_identity(&mut target.file, lookup);
    }
    if let Some(object) = &mut target.object {
        redact_native_qualifiers(&mut object.native, lookup);
    }
    let Ok((database, file)) = target.scope.bind_identities(target.database.clone(), target.file.clone()) else {
        return false;
    };
    target.database = database;
    target.file = file;
    target.is_valid()
}

pub fn visit_page_target(target: &MappedPageTarget, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    if let PageTargetScope::SharedResource { context } = &target.scope {
        visit_read_context(context, visit);
    }
    visit(SensitiveKind::NativeIdentity, &target.database.id);
    for (key, value) in &target.database.qualifiers {
        let kind = if key == "instance_epoch" { SensitiveKind::Epoch } else { SensitiveKind::NativeQualifierValue };
        visit(kind, value);
    }
    visit_native_identity(&target.file, visit);
    if let Some(object) = &target.object {
        visit_native_qualifiers(&object.native, visit);
    }
}

pub fn redact_page_server_read_summary(summary: &mut PageServerReadSummary) -> Result<()> {
    if !summary.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    if let PageServerReadSummary::NativeFragment { native, .. } = summary {
        *native = None;
    }
    Ok(())
}

/// Partition memory-clerk candidates from MSSQL performance-counter sets and mask remaining counters.
pub fn redact_mssql_resource_counters(
    samples: Vec<culprit_model::native_counters::NativeCounterSet>,
    profile: &culprit_model::Profile,
    lookup: &StampLookup<'_>,
) -> (bool, Result<Vec<culprit_model::native_counters::NativeCounterSet>>) {
    let (clerks, counters): (Vec<_>, Vec<_>) =
        samples.into_iter().partition(crate::resources::memory_clerks::memory_clerk_candidate);
    let perf_profile = crate::resources::performance::profile_for_owner(profile);
    let redacted = culprit_model::redact::redact_resource_counters(
        counters,
        crate::resources::performance::PERFORMANCE_COUNTER_WITHHELD_PROPERTY,
        |sample| match perf_profile.filter(|profile| profile.matches(sample)) {
            Some(profile) => {
                profile.validate(sample)?;
                Ok(true)
            }
            None => Ok(false),
        },
        lookup,
    );
    (!clerks.is_empty(), redacted)
}

/// Every fact is masked here or said to be public.
pub fn redact_snapshot_facts(
    facts: &mut crate::snapshot_facts::MssqlSnapshotFacts,
    grammar: &culprit_model::dialect::grammar::GrammarProfile,
    lookup: &StampLookup<'_>,
    failure_omitted: impl Fn() -> String,
    recommendation_reason_omitted: impl Fn() -> String,
) {
    let crate::snapshot_facts::MssqlSnapshotFacts {
        plan_cache,
        tuning,
        suspect_pages,
        escalations_before,
        compilations_before,
        contention_before,
    } = facts;
    culprit_model::redact::public(plan_cache);
    // Never shared. The snapshot has recorded the gap by now.
    *suspect_pages = None;
    if let Some(tuning) = tuning {
        redact_tuning_advice(tuning, grammar, failure_omitted, recommendation_reason_omitted);
    }
    if let Some(EscalationBaseline { taken_at, tables, reference }) = escalations_before {
        culprit_model::redact::public(taken_at);
        for IndexEscalationCounts { source_owner, reset, count } in
            tables.values_mut().flat_map(|indexes| indexes.values_mut())
        {
            culprit_model::redact::public((reset, count));
            redact_resource_identity(source_owner, lookup);
        }
        redact_scan(reference, lookup);
    }
    if let Some(CompilationBaseline { reference, source, context, source_state, points }) = compilations_before {
        // The snapshot masks the source's name by its own list of sources.
        culprit_model::redact::public((source, source_state, points));
        if let Some(context) = context {
            culprit_protocol::redact::redact_read_context(context, lookup);
        }
        redact_scan(reference, lookup);
    }
    if let Some(ContentionBaseline { taken_at, indexes, reference }) = contention_before {
        culprit_model::redact::public(taken_at);
        for IndexLockCounts { source_owner, reset, waits, wait_ms } in indexes.values_mut() {
            culprit_model::redact::public((reset, waits, wait_ms));
            if let Some(owner) = source_owner {
                redact_resource_identity(owner, lookup);
            }
        }
        redact_scan(reference, lookup);
    }
}

fn redact_scan(reference: &mut Option<culprit_model::identity::ScanReference>, lookup: &StampLookup<'_>) {
    if let Some(reference) = reference {
        culprit_model::redact::redact_reference(reference, lookup);
    }
}

fn redact_tuning_advice(
    tuning: &mut crate::workload_advice::TuningAdvice,
    grammar: &culprit_model::dialect::grammar::GrammarProfile,
    failure_omitted: impl Fn() -> String,
    recommendation_reason_omitted: impl Fn() -> String,
) {
    for option in &mut tuning.automatic_tuning {
        option.reason = option.reason.as_deref().map(|reason| {
            match crate::workload_advice::AutomaticTuningReason::classify(reason) {
                crate::workload_advice::AutomaticTuningReason::Code(code) => code.as_str().into(),
                crate::workload_advice::AutomaticTuningReason::Other(_) => failure_omitted(),
            }
        });
    }
    for recommendation in &mut tuning.recommendations {
        recommendation.script =
            recommendation.script.as_deref().map(|sql| culprit_model::sql::redact_sql_for_grammar(sql, grammar));
        recommendation.reason = recommendation
            .reason
            .as_deref()
            .map(|reason| if reason.is_empty() { String::new() } else { recommendation_reason_omitted() });
    }
    for forced in &mut tuning.forced_plans {
        forced.last_failure_reason = forced.last_failure_reason.as_deref().map(|reason| {
            match crate::workload_advice::FailureReason::classify(reason) {
                crate::workload_advice::FailureReason::Code(code) => code.as_str().into(),
                crate::workload_advice::FailureReason::Other(_) => failure_omitted(),
            }
        });
    }
    for hint in &mut tuning.hints {
        hint.hint = culprit_model::sql::redact_expression_for_grammar(&hint.hint, grammar);
        hint.last_failure_reason = hint.last_failure_reason.as_deref().map(|reason| {
            match crate::workload_advice::FailureReason::classify(reason) {
                crate::workload_advice::FailureReason::Code(code) => code.as_str().into(),
                crate::workload_advice::FailureReason::Other(_) => failure_omitted(),
            }
        });
    }
}

pub fn redact_configured_log_rates(read: &mut ConfiguredLogRateRead, lookup: &StampLookup<'_>) -> Result<()> {
    read.redact_for_sharing(|ctx| redact_read_context(ctx, lookup), |inc| lookup.mask(SensitiveKind::Incarnation, inc))
}

pub fn visit_configured_log_rates(read: &ConfiguredLogRateRead, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit_read_context(&read.context, visit);
    if let Some(point) = &read.observation {
        visit(SensitiveKind::Incarnation, &point.database_incarnation);
    }
}

pub fn redact_memory_failures(evidence: &mut MemoryFailureSnapshot, lookup: &StampLookup<'_>) {
    for row in &mut evidence.observations {
        row.redact_for_sharing();
    }
    if let Some(resource) = &mut evidence.resource {
        redact_resource_identity(resource, lookup);
    }
}

pub fn visit_memory_failures(evidence: &MemoryFailureSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::SourceName, &evidence.source);
    if let Some(resource) = &evidence.resource {
        visit_resource_identity(resource, visit);
    }
}

pub fn redact_extended_events(evidence: &mut MssqlExtendedEventsSnapshot, lookup: &StampLookup<'_>) {
    evidence.redact_for_sharing();
    if let Some(resource) = &mut evidence.resource {
        redact_resource_identity(resource, lookup);
    }
}

pub fn visit_extended_events(evidence: &MssqlExtendedEventsSnapshot, visit: &mut dyn FnMut(SensitiveKind, &str)) {
    visit(SensitiveKind::SourceName, &evidence.source);
    if let Some(resource) = &evidence.resource {
        visit_resource_identity(resource, visit);
    }
}

fn redact_qualifiers_except(identity: &mut NativeIdentity, structural: &[&str], lookup: &StampLookup<'_>) {
    for (key, value) in &mut identity.qualifiers {
        if !structural.contains(&key.as_str()) {
            let kind = if key == "instance_epoch" { SensitiveKind::Epoch } else { SensitiveKind::NativeQualifierValue };
            *value = lookup.mask(kind, value);
        }
    }
}

fn pseudonymize(value: &mut Option<String>, kind: SensitiveKind, lookup: &StampLookup<'_>) {
    if let Some(value) = value {
        *value = lookup.mask(kind, value);
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::Counter;
    use std::collections::BTreeMap;

    use culprit_model::time::canonical_time;
    use culprit_model::{DatabaseIdentity, RedactionStamps, RedactionToken, StateSourceCoverage};
    use culprit_protocol::{NativeReadContext, SourcePartition};

    use super::*;
    use crate::replication::samples::{AvailabilityGroupContext, AvailabilityReplicaContext};
    use crate::resources::log_rates::{CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateLimits};
    use culprit_mssql_portable::reports::page_reads::{PageServerReadAvailability, PageServerReadStatistics};

    fn stamps_for(visit_fn: impl FnOnce(&mut dyn FnMut(SensitiveKind, &str))) -> RedactionStamps {
        let mut entries = BTreeMap::new();
        let mut next = 0u64;
        visit_fn(&mut |kind, raw| {
            entries.entry((kind, raw.to_owned())).or_insert_with(|| {
                next += 1;
                RedactionToken::parse(&format!("redacted-{next:064x}")).unwrap()
            });
        });
        RedactionStamps::from_entries(entries)
    }

    fn configured_log_rate_read() -> Box<ConfiguredLogRateRead> {
        let secret = "credential-and-path-canary:/private/db/password";
        let mut database = DatabaseIdentity::server(crate::ID, "app", "private-host-canary", 1433, None);
        database.incarnation = Some(secret.into());
        Box::new(ConfiguredLogRateRead {
            context: NativeReadContext {
                target: database.into(),
                partition: SourcePartition::Target,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                database_writable: None,
            },
            source: StateSourceCoverage::observed(CONFIGURED_LOG_RATES_SOURCE.into(), 1, false),
            observation: Some(Box::new(ConfiguredLogRateLimits {
                observed_at: Some(canonical_time("2020-01-01T12:00:00Z").unwrap()),
                database_id: "7".into(),
                database_incarnation: secret.into(),
                workload_group_id: None,
                workload_group_bytes_per_second: Some(Counter::new(9_007_199_254_740_993)),
                resource_pool_bytes_per_second: Some(Counter::new(0)),
                instance_bytes_per_second: None,
            })),
        })
    }

    #[test]
    fn sharing_keeps_exact_values_and_source_clocks_while_opaque_native_namespace_is_idempotent() {
        let original = configured_log_rate_read();
        assert!(original.is_valid_read(true));
        let stamps = stamps_for(|record| visit_configured_log_rates(&original, record));
        let lookup = stamps.lookup();
        let mut shared = original;
        redact_configured_log_rates(&mut shared, &lookup).unwrap();
        let text = serde_json::to_string(&shared).unwrap();
        for secret in ["private-host-canary", "credential-and-path-canary", "/private/db/password"] {
            assert!(!text.contains(secret));
        }
        assert!(text.contains("9007199254740993"));
        assert_eq!(shared.observation.as_ref().unwrap().resource_pool_bytes_per_second, Some(Counter::new(0)));
        assert_eq!(shared.context.observed_from, "2020-01-01T12:00:00Z");
        let already_shared = RedactionStamps::shared();
        let repeat = already_shared.lookup();
        redact_configured_log_rates(&mut shared, &repeat).unwrap();
        assert_eq!(serde_json::to_string(&shared).unwrap(), text);
    }

    #[test]
    fn sharing_does_not_repair_a_foreign_original_namespace_or_invalid_rate() {
        let mut foreign = configured_log_rate_read();
        foreign.observation.as_mut().unwrap().database_incarnation = "another-original-database".into();
        let foreign_stamps = stamps_for(|record| visit_configured_log_rates(&foreign, record));
        assert!(redact_configured_log_rates(&mut foreign, &foreign_stamps.lookup()).is_err());

        let mut invalid = configured_log_rate_read();
        invalid.observation.as_mut().unwrap().instance_bytes_per_second = Some(Counter::new(u64::MAX));
        let invalid_stamps = stamps_for(|record| visit_configured_log_rates(&invalid, record));
        assert!(redact_configured_log_rates(&mut invalid, &invalid_stamps.lookup()).is_err());
    }

    #[test]
    fn replication_samples_visit_and_redact_consistently() {
        let mut ag = AvailabilityReplicaSample {
            group_id: "11111111-1111-1111-1111-111111111111".into(),
            group_database_id: "22222222-2222-2222-2222-222222222222".into(),
            replica_id: "33333333-3333-3333-3333-333333333333".into(),
            database_id: Some(7),
            database_name: Some("private-db".into()),
            group: Some(Box::new(AvailabilityGroupContext {
                catalog_observed: true,
                state_observed: true,
                name: Some("private-ag".into()),
                primary_replica: Some("primary-node.invalid".into()),
                primary_recovery_health: None,
                native_primary_recovery_health: None,
                secondary_recovery_health: None,
                native_secondary_recovery_health: None,
                synchronization_health: None,
                native_synchronization_health: None,
                failure_condition_level: None,
                health_check_timeout_ms: None,
                automated_backup_preference: None,
                native_automated_backup_preference: None,
                is_distributed: None,
                is_basic: None,
                dtc_support: None,
                database_failover: None,
                cluster_type: None,
                native_cluster_type: None,
                required_synchronized_secondaries_to_commit: None,
                configuration_sequence: None,
            })),
            replica: Some(Box::new(AvailabilityReplicaContext {
                catalog_observed: true,
                state_observed: false,
                role: None,
                native_role: None,
                operational_state: None,
                native_operational_state: None,
                connected_state: None,
                native_connected_state: None,
                recovery_health: None,
                native_recovery_health: None,
                synchronization_health: None,
                native_synchronization_health: None,
                last_connect_error_number: None,
                last_connect_error_without_offset: None,
                failover_mode: None,
                native_failover_mode: None,
                session_timeout_seconds: None,
                primary_role_allow_connections: None,
                native_primary_role_allow_connections: None,
                secondary_role_allow_connections: None,
                native_secondary_role_allow_connections: None,
                seeding_mode: None,
                native_seeding_mode: None,
                endpoint_url: Some("TCP://private-node.invalid:5022".into()),
                read_only_routing_url: Some("TCP://ro-node.invalid:1433".into()),
                read_write_routing_url: Some("TCP://rw-node.invalid:1433".into()),
                backup_priority: None,
                created_without_offset: None,
                modified_without_offset: None,
            })),
            native_name: Some("primary-node.invalid".into()),
            is_local: Some(true),
            progress: Default::default(),
        };
        let mut geo = GeoReplicationSample {
            link_id: "44444444-4444-4444-4444-444444444444".into(),
            partner_server: Some("partner.private.invalid".into()),
            partner_database: Some("private-db".into()),
            ..Default::default()
        };
        let stamps = stamps_for(|visit| {
            visit_availability_replica(&ag, visit);
            visit_geo_link(&geo, visit);
        });
        redact_availability_replica(&mut ag, &stamps.lookup());
        redact_geo_link(&mut geo, &stamps.lookup());
        assert_eq!(ag.database_name, geo.partner_database);
        assert_eq!(ag.native_name, ag.group.as_ref().unwrap().primary_replica);
        let wire = format!("{} {}", serde_json::to_string(&ag).unwrap(), serde_json::to_string(&geo).unwrap());
        for secret in [
            "private-db",
            "private-ag",
            "primary-node.invalid",
            "ro-node.invalid",
            "rw-node.invalid",
            "partner.private.invalid",
        ] {
            assert!(!wire.contains(secret), "leaked {secret}");
        }
    }

    #[test]
    fn page_server_read_summary_strips_native_identity_and_rejects_invalid() {
        let mut summary = PageServerReadSummary::NativeFragment {
            native: Some(NativeIdentity::new("private-handle")),
            executions: "42".into(),
            statistics: Box::new(PageServerReadStatistics {
                availability: PageServerReadAvailability::Available,
                last_pages: Some("100".into()),
                ..Default::default()
            }),
        };
        redact_page_server_read_summary(&mut summary).unwrap();
        assert!(matches!(summary, PageServerReadSummary::NativeFragment { native: None, .. }));

        let mut invalid = PageServerReadSummary::NativeFragment {
            native: Some(NativeIdentity::new("")),
            executions: "42".into(),
            statistics: Box::new(PageServerReadStatistics::default()),
        };
        assert!(redact_page_server_read_summary(&mut invalid).is_err());
    }
}
