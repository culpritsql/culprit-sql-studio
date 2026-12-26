//! What a shared copy of SQL Server's own facts says.

pub mod snapshot;

use crate::catalog::index_operations::contention::{
    IndexContention, IndexEscalationCounts, IndexLockCounts,
    history::{ContentionBaseline, EscalationBaseline},
};
use crate::catalog::projection::{MssqlIndexExt, MssqlTableExt};
use crate::query_store::compilation::{CompileHistory, baseline::CompilationBaseline};
use crate::snapshot_facts::MssqlSnapshotFacts;
use culprit_model::own_facts::{ShareOwn, ShareRead};
use culprit_model::redact::{public, redact_native_identity, redact_resource_identity};
use culprit_model::sql::ProseSource;
use culprit_model::{GrammarProfile, Result, hide_secrets, i18n::Message, message, native_counters::NativeCounterSet};
use culprit_protocol::redact::{SharingGap, redact_read_context};
use culprit_protocol::{CollectionStop, ObservationReadContext};

use crate::memory_failures::MemoryFailureSnapshot;
use crate::native_failures::extended_events::MssqlExtendedEventsSnapshot;
use crate::read_sources::resources::{MEMORY_CLERKS, PERFORMANCE_COUNTERS};
use crate::replication::hyperscale::MssqlHyperscaleReplica;
use crate::replication::samples::{AvailabilityReplicaSample, GeoReplicationSample};
use crate::request_work::page_waits::{MappedPageIdentity, MappedPageTarget, PageScopeAdmission, PageTargetScope};
use crate::resources::instance::{INSTANCE_RESOURCES_SOURCE, InstanceResourceRead};
use crate::resources::log_rates::{CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateRead};
use crate::resources::memory_clerks::memory_clerk_candidate;
use crate::resources::performance::{
    DATABASE_PERFORMANCE_NAME_PROPERTY, MSSQL_RESOURCE_GOVERNOR_REQUEST_PROPERTY, PERFORMANCE_COUNTER_CLOCK_PROPERTY,
    PERFORMANCE_COUNTER_PROFILE_PROPERTY, PERFORMANCE_COUNTER_ROWS_PROPERTY,
};
use crate::resources::schedulers::MSSQL_SCHEDULER_FIELDS;
use culprit_mssql_portable::reports::page_reads::PageServerReadSummary;

/// Whether each performance counter fits the list that Culprit reads. Other counters have checks of their own.
fn valid_performance_counters(samples: &[NativeCounterSet]) -> bool {
    use crate::resources::performance::PROFILE;
    samples.iter().filter(|sample| PROFILE.matches(sample)).all(|sample| PROFILE.validate(sample).is_ok())
}

/// What our readers write beside a counter: names, clocks, states and counts. Schedulers list their own fields.
#[rustfmt::skip]
const COUNTER_PROPERTIES: &[&str] = &[
    // Memory clerks.
    "aggregation", "memory_node_id", "name", "type",
    // Performance counters and Resource Governor.
    PERFORMANCE_COUNTER_CLOCK_PROPERTY, PERFORMANCE_COUNTER_PROFILE_PROPERTY, PERFORMANCE_COUNTER_ROWS_PROPERTY,
    DATABASE_PERFORMANCE_NAME_PROPERTY, "catalog_name_matches", "catalog_visibility",
    MSSQL_RESOURCE_GOVERNOR_REQUEST_PROPERTY, "resource_governor_native_rows", "resource_governor_instance_id",
    "resource_governor_instance_epoch", "resource_governor_elastic_pool_id", "resource_governor_anchor_id",
    "resource_governor_pool_process_epoch", "group_id", "pool_id", "resource_name",
    // Processors.
    "observed_at", "started_at_ticks", "sample_ms_ticks", "engine_edition", "major", "host_logical_processors",
    "host_platform", "process_utilization", "record_ms_ticks", "statistics_started_without_offset", "system_idle",
    "native_null_columns", "unavailable_columns",
];

pub fn known_counter_property(name: &str) -> bool {
    COUNTER_PROPERTIES.contains(&name) || MSSQL_SCHEDULER_FIELDS.iter().any(|field| field.name == name)
}

/// The counters as a shared copy may show them, or the sources that are missing from it because a counter isn't valid.
/// A property whose name isn't `known` is hidden.
pub fn share_resource_counters(
    counters: Vec<NativeCounterSet>,
    known: Option<fn(&str) -> bool>,
) -> Result<Vec<NativeCounterSet>, Vec<SharingGap>> {
    let clerks = counters.iter().any(memory_clerk_candidate);
    let known = |name: &str| known.is_some_and(|known| known(name));
    if valid_performance_counters(&counters)
        && let Ok(shared) = culprit_model::redact::redact_resource_counters(counters, known)
    {
        return Ok(shared);
    }
    let mut gaps =
        vec![SharingGap { source: PERFORMANCE_COUNTERS.id, reason: message!("view.counter_ratios.invalid") }];
    if clerks {
        gaps.push(SharingGap { source: MEMORY_CLERKS.id, reason: message!("collected.memory_clerks.invalid") });
    }
    Err(gaps)
}

pub fn redact_availability_replica(sample: &mut AvailabilityReplicaSample) {
    // Native GUIDs are already opaque identifiers with a validated representation. Keep their equality/key.
    hide_secrets(&mut sample.database_name);
    hide_secrets(&mut sample.native_name);
    if let Some(group) = &mut sample.group {
        hide_secrets(&mut group.name);
        hide_secrets(&mut group.primary_replica);
    }
    if let Some(replica) = &mut sample.replica {
        for url in [&mut replica.endpoint_url, &mut replica.read_only_routing_url, &mut replica.read_write_routing_url]
        {
            hide_secrets(url);
        }
    }
}

pub fn redact_geo_link(sample: &mut GeoReplicationSample) {
    hide_secrets(&mut sample.partner_server);
    hide_secrets(&mut sample.partner_database);
}

pub fn redact_hyperscale_replica(replica: &mut MssqlHyperscaleReplica) {
    hide_secrets(&mut replica.replica_server_name);
    hide_secrets(&mut replica.replica_database_name);
}

impl ShareRead for Box<InstanceResourceRead> {
    const SOURCE: &'static str = INSTANCE_RESOURCES_SOURCE;

    fn refusal() -> Message {
        message!("view.instance_resources.invalid")
    }

    fn share(mut self, _: &str) -> Result<Self> {
        if !self.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        if let ObservationReadContext::Native { context } = &mut self.context {
            redact_read_context(context);
        }
        self.is_valid().then_some(self).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}

pub fn redact_page_target(target: &mut MappedPageTarget) -> bool {
    if !target.is_valid() {
        return false;
    }
    if let PageTargetScope::SharedResource { context } = &mut target.scope {
        redact_read_context(context);
    }
    redact_native_identity(&mut target.database);
    redact_native_identity(&mut target.file);
    if let Some(object) = &mut target.object {
        redact_native_identity(&mut object.native);
    }
    let Ok((database, file)) = target.scope.bind_identities(target.database.clone(), target.file.clone()) else {
        return false;
    };
    target.database = database;
    target.file = file;
    target.is_valid()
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

/// Every fact is masked here or said to be public.
impl ShareOwn for MssqlSnapshotFacts {
    fn share(&mut self, grammar: &GrammarProfile) {
        let Self { plan_cache, tuning, suspect_pages, escalations_before, compilations_before, contention_before } =
            self;
        public((plan_cache, suspect_pages));
        if let Some(tuning) = tuning {
            redact_tuning_advice(tuning, grammar);
        }
        if let Some(EscalationBaseline { taken_at, tables, reference }) = escalations_before {
            public(taken_at);
            for IndexEscalationCounts { source_owner, reset, count } in
                tables.values_mut().flat_map(|indexes| indexes.values_mut())
            {
                public((reset, count));
                redact_resource_identity(source_owner);
            }
            redact_scan(reference);
        }
        if let Some(CompilationBaseline { reference, source, context, source_state, points }) = compilations_before {
            public((source_state, points));
            hide_secrets([source]);
            if let Some(context) = context {
                redact_read_context(context);
            }
            redact_scan(reference);
        }
        if let Some(ContentionBaseline { taken_at, indexes, reference }) = contention_before {
            public(taken_at);
            for IndexLockCounts { source_owner, reset, waits, wait_ms } in indexes.values_mut() {
                public((reset, waits, wait_ms));
                if let Some(owner) = source_owner {
                    redact_resource_identity(owner);
                }
            }
            redact_scan(reference);
        }
    }
}

/// Names, settings and counts.
impl ShareOwn for MssqlTableExt {
    fn share(&mut self, _: &GrammarProfile) {
        let Self { full_text, storage_configuration, tracked_by_cdc, temporal_configuration, heap_configuration } =
            self;
        public((full_text, storage_configuration, tracked_by_cdc, temporal_configuration, heap_configuration));
    }
}

impl ShareOwn for MssqlIndexExt {
    fn share(&mut self, _: &GrammarProfile) {
        let Self { columnstore, configuration, contention } = self;
        public((columnstore, configuration));
        let Some(IndexContention {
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
        }) = contention
        else {
            return;
        };
        public((reset, row_lock_waits, row_lock_wait_ms, page_lock_waits, page_lock_wait_ms, page_latch_waits));
        public((page_latch_wait_ms, lock_escalations, lock_escalation_attempts, leaf_inserts, sequential_key));
        public(optimize_for_sequential_key);
        if let Some(owner) = source_owner {
            redact_resource_identity(owner);
        }
    }
}

/// Counts and times.
impl ShareOwn for CompileHistory {
    fn share(&mut self, _: &GrammarProfile) {
        let Self { count, total_ms, first_at, last_at, within_window, memory } = self;
        public((count, total_ms, first_at, last_at, within_window, memory));
    }
}

fn redact_scan(reference: &mut Option<culprit_model::identity::ScanReference>) {
    if let Some(reference) = reference {
        culprit_model::redact::redact_reference(reference);
    }
}

fn redact_tuning_advice(tuning: &mut crate::workload_advice::TuningAdvice, grammar: &GrammarProfile) {
    use crate::workload_advice::{AutomaticTuningReason, FailureReason};
    // The server's own words can quote a value. Only the codes that it documents are known not to.
    let words = |text: &str| culprit_model::sql::redact_prose_for_grammar(text, grammar, ProseSource::Engine);
    let failure = |reason: &str| match FailureReason::classify(reason) {
        FailureReason::Code(code) => code.as_str().into(),
        FailureReason::Other(other) => words(&other),
    };
    for option in &mut tuning.automatic_tuning {
        option.reason = option.reason.as_deref().map(|reason| match AutomaticTuningReason::classify(reason) {
            AutomaticTuningReason::Code(code) => code.as_str().into(),
            AutomaticTuningReason::Other(other) => words(&other),
        });
    }
    for recommendation in &mut tuning.recommendations {
        recommendation.script =
            recommendation.script.as_deref().map(|sql| culprit_model::sql::redact_sql_for_grammar(sql, grammar));
        recommendation.reason = recommendation.reason.as_deref().map(words);
    }
    for forced in &mut tuning.forced_plans {
        forced.last_failure_reason = forced.last_failure_reason.as_deref().map(failure);
    }
    for hint in &mut tuning.hints {
        hint.hint = culprit_model::sql::redact_expression_for_grammar(&hint.hint, grammar);
        hint.last_failure_reason = hint.last_failure_reason.as_deref().map(failure);
    }
}

impl ShareRead for Box<ConfiguredLogRateRead> {
    const SOURCE: &'static str = CONFIGURED_LOG_RATES_SOURCE;

    fn refusal() -> Message {
        message!("view.configured_log_rates.invalid")
    }

    fn share(mut self, _: &str) -> Result<Self> {
        self.redact_for_sharing(redact_read_context)?;
        Ok(self)
    }
}

pub fn redact_memory_failures(evidence: &mut MemoryFailureSnapshot) {
    for row in &mut evidence.observations {
        row.redact_for_sharing();
    }
    if let Some(resource) = &mut evidence.resource {
        redact_resource_identity(resource);
    }
}

pub fn redact_extended_events(evidence: &mut MssqlExtendedEventsSnapshot) {
    evidence.redact_for_sharing();
    if let Some(resource) = &mut evidence.resource {
        redact_resource_identity(resource);
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::Counter;
    use culprit_model::time::canonical_time;
    use culprit_model::{DatabaseIdentity, NativeIdentity, StateSourceCoverage};
    use culprit_protocol::{NativeReadContext, SourcePartition};

    use super::*;
    use crate::replication::samples::{AvailabilityGroupContext, AvailabilityReplicaContext};
    use crate::resources::log_rates::ConfiguredLogRateLimits;
    use culprit_mssql_portable::reports::page_reads::{PageServerReadAvailability, PageServerReadStatistics};

    fn configured_log_rate_read() -> Box<ConfiguredLogRateRead> {
        let incarnation = "2019-07-04T08:15:30.123";
        let mut database = DatabaseIdentity::server(crate::ID, "app", "db.example", 1433, None);
        database.incarnation = Some(incarnation.into());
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
                database_incarnation: incarnation.into(),
                workload_group_id: None,
                workload_group_bytes_per_second: Some(Counter::new(9_007_199_254_740_993)),
                resource_pool_bytes_per_second: Some(Counter::new(0)),
                instance_bytes_per_second: None,
            })),
        })
    }

    #[test]
    fn a_shared_log_rate_keeps_its_database_its_values_and_its_clocks() {
        let original = configured_log_rate_read();
        assert!(original.is_valid_read(true));
        let shared = original.clone().share("app").unwrap();
        assert_eq!(serde_json::to_value(&shared).unwrap(), serde_json::to_value(&original).unwrap());
    }

    #[test]
    fn sharing_does_not_repair_a_foreign_original_namespace_or_invalid_rate() {
        let mut foreign = configured_log_rate_read();
        foreign.observation.as_mut().unwrap().database_incarnation = "another-original-database".into();
        assert!(foreign.share("app").is_err());

        let mut invalid = configured_log_rate_read();
        invalid.observation.as_mut().unwrap().instance_bytes_per_second = Some(Counter::new(u64::MAX));
        assert!(invalid.share("app").is_err());
    }

    #[test]
    fn a_shared_replica_keeps_its_names_and_hides_a_password_in_an_address() {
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
                endpoint_url: Some("TCP://sync:pa55@node.invalid:5022".into()),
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
        let wire =
            |ag: &AvailabilityReplicaSample, geo: &GeoReplicationSample| serde_json::to_string(&(ag, geo)).unwrap();
        let expected = wire(&ag, &geo).replace("pa55", "…");
        redact_availability_replica(&mut ag);
        redact_geo_link(&mut geo);
        assert_eq!(wire(&ag, &geo), expected);
    }

    /// A member of a server farm, whose address holds a password.
    fn member() -> culprit_model::SharedResourceIdentity {
        culprit_model::SharedResourceIdentity {
            engine: crate::ID,
            kind: culprit_model::SharedResourceKind::Node,
            namespace: NativeIdentity::new("sales"),
            native: NativeIdentity::new("tds://reader:pa55@node-1.invalid"),
        }
    }

    /// Says what a shared copy of `own` shows, twice shared as once.
    fn shared<Own: ShareOwn + serde::Serialize>(own: &mut Own) -> String {
        own.share(culprit_mssql_portable::PROFILE.grammar());
        let once = serde_json::to_string(own).unwrap();
        own.share(culprit_mssql_portable::PROFILE.grammar());
        assert_eq!(serde_json::to_string(own).unwrap(), once);
        once
    }

    #[test]
    fn what_a_scan_kept_from_before_loses_only_its_passwords() {
        let lock_counts =
            IndexLockCounts { source_owner: Some(member()), reset: Default::default(), waits: 7.0, wait_ms: 90.0 };
        let escalations = IndexEscalationCounts { source_owner: member(), reset: Default::default(), count: 3.0 };
        let mut facts = MssqlSnapshotFacts {
            escalations_before: Some(EscalationBaseline {
                tables: [("orders".to_owned(), [("pk".to_owned(), escalations)].into())].into(),
                ..Default::default()
            }),
            contention_before: Some(ContentionBaseline {
                indexes: [("pk".to_owned(), lock_counts)].into(),
                ..Default::default()
            }),
            compilations_before: Some(CompilationBaseline {
                reference: None,
                source: "Server=db;Password=pa55;".into(),
                context: None,
                source_state: None,
                points: vec![],
            }),
            ..Default::default()
        };
        let original = serde_json::to_string(&facts).unwrap();
        assert_eq!(original.matches("pa55").count(), 3);
        assert_eq!(shared(&mut facts), original.replace("pa55", "…"));
    }

    #[test]
    fn an_index_keeps_its_counters_and_the_name_of_the_member_that_counted_them() {
        let mut index = MssqlIndexExt {
            contention: Some(IndexContention {
                source_owner: Some(member()),
                row_lock_waits: 12.0,
                leaf_inserts: Some(40.0),
                ..Default::default()
            }),
            ..Default::default()
        };
        let original = serde_json::to_string(&index).unwrap();
        assert_eq!(shared(&mut index), original.replace("pa55", "…"));
        let mut table = MssqlTableExt { tracked_by_cdc: Some(true), ..Default::default() };
        let mut compiled = CompileHistory { count: 5.0, total_ms: 80.0, ..Default::default() };
        let originals = (serde_json::to_string(&table).unwrap(), serde_json::to_string(&compiled).unwrap());
        assert_eq!((shared(&mut table), shared(&mut compiled)), originals);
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
