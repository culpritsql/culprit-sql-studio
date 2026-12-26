//! Tests for Core native engine spec dispatch and recorded capability labels.

use crate::test_support::granted_advice;
use culprit_check_kit::SharedCheck;
use culprit_model::identity::{NativeQueryIdentity, SharedResourceIdentity};
use culprit_model::{Capability, EngineId, PartitionTail};
use culprit_mysql_knowledge::activity::wait_category as mysql_wait_category;
use culprit_yugabyte_knowledge::statements::node_member as ysql_node_member;

mod connection_outcomes;

#[test]
fn recorded_capability_labels_match_english_defaults() {
    for (capability, label) in [
        (Capability::IntervalHistory, "Query Store"),
        (Capability::PlanCache, "Plan cache statistics"),
        (Capability::StatementStats, "pg_stat_statements"),
        (Capability::PerformanceSchema, "performance_schema statement digests"),
        (Capability::QueryPlans, "Query plans"),
        (Capability::GenericPlans, "Generic plans"),
        (Capability::TableStats, "Table statistics"),
        (Capability::IndexUsage, "Index usage statistics"),
        (Capability::MissingIndexes, "Missing-index suggestions"),
        (Capability::Statistics, "Optimizer statistics"),
        (Capability::WaitStats, "Wait statistics"),
        (Capability::ResourceUsage, "Resource usage"),
        (Capability::Sessions, "Sessions and blocking"),
        (Capability::EstimatedPlans, "Estimated plans (SHOWPLAN)"),
        (Capability::SlowLog, "Slow query log table"),
        (Capability::QueryLog, "Application query log"),
        (Capability::TerminalQueryLog, "ClickHouse query log"),
    ] {
        assert_eq!(super::recorded_capability_label(capability), label);
    }
}

/// A check that an engine runs must not leave out what only this engine can say.
#[test]
fn every_engine_has_its_own_words_for_the_checks_that_it_runs() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut seen = 0;
    for engine in roster.engines() {
        let policy = super::builtin_analysis_policies().get(engine).unwrap();
        for (check, words) in [
            (SharedCheck::AuditDisabled, policy.audit_log),
            (SharedCheck::LargeRows, policy.large_value_storage),
            (SharedCheck::LogVolume, policy.large_value_storage),
        ] {
            if policy.opt_in_checks.contains(&check) {
                assert!(words.is_some(), "{}: {check:?}", engine.id().as_str());
                seen += 1;
            }
        }
    }
    assert!(seen > 0, "no engine runs any of them");
}

#[test]
fn slot_inspection_replays_only_for_owners_of_the_postgres_grammar() {
    let roster = culprit_portable_roster::builtin_roster();
    let foreign = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL);
    for id in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        let owner = crate::test_support::engine(&roster, &id);
        let inspect = super::replication::policy(&id).unwrap().advice.inspect_slot.unwrap();
        let wire = serde_json::to_vec(&inspect("consumer's_slot")).unwrap();
        let decode = || serde_json::from_slice::<culprit_model::AdviceSql>(&wire);
        let advice = culprit_model::with_engine_advice_fragments(owner, decode).unwrap();
        assert!(culprit_model::with_engine_advice_fragments(foreign, decode).is_err());
        let profile = owner.spec();
        let granted = granted_advice(profile, Some(&advice)).unwrap();
        assert!(granted.ends_with("slot_name='consumer''s_slot';"), "{id:?}: {granted}");
        let redacted =
            advice.render(culprit_model::AdviceDisclosure::Redacted, profile.dialect(), profile.grammar()).unwrap();
        assert_eq!(redacted, granted, "the slot is a name: {id:?}");
    }
}

fn member(engine: &EngineId, identity: &NativeQueryIdentity) -> Option<SharedResourceIdentity> {
    super::own_policies(engine).statement_member?(identity)
}

#[test]
fn statement_counter_members_are_source_facts_without_a_postgres_or_endpoint_fallback() {
    let roster = culprit_portable_roster::builtin_roster();
    let identity = NativeQueryIdentity {
        query_id: "-42".into(),
        qualifiers: [
            ("database_oid".into(), "16384".into()),
            ("userid".into(), "10".into()),
            ("node".into(), "0123456789abcdef0123456789abcdef".into()),
            ("toplevel".into(), "true".into()),
        ]
        .into(),
    };
    for engine in roster.engines().map(|owner| owner.id()) {
        let expected = (engine == culprit_portable_roster::engine_ids::YUGABYTE)
            .then(|| ysql_node_member("0123456789abcdef0123456789abcdef").unwrap());
        assert_eq!(member(&engine, &identity), expected, "{engine:?}");
    }
    let mut legacy = identity.clone();
    legacy.qualifiers.remove("toplevel");
    assert!(member(&culprit_portable_roster::engine_ids::YUGABYTE, &legacy).is_some());
    legacy.qualifiers.insert("future_native_dimension".into(), "retained".into());
    assert!(member(&culprit_portable_roster::engine_ids::YUGABYTE, &legacy).is_some());
    for key in ["node", "userid", "database_oid"] {
        let mut missing = identity.clone();
        missing.qualifiers.remove(key);
        assert!(member(&culprit_portable_roster::engine_ids::YUGABYTE, &missing).is_none(), "{key}");
    }
    for (key, value) in [
        ("node", "00000000000000000000000000000000"),
        ("node", "0123456789ABCDEF0123456789ABCDEF"),
        ("node", "01234567-89ab-cdef-0123-456789abcdef"),
        ("userid", "0"),
        ("userid", "01"),
        ("database_oid", "4294967296"),
        ("database_oid", "+1"),
        ("toplevel", "t"),
        ("toplevel", "unknown"),
    ] {
        let mut changed = identity.clone();
        changed.qualifiers.insert(key.into(), value.into());
        assert!(member(&culprit_portable_roster::engine_ids::YUGABYTE, &changed).is_none(), "{key}={value}");
    }
    for query in ["+42", "042", "9223372036854775808"] {
        let mut changed = identity.clone();
        changed.query_id = query.into();
        assert!(member(&culprit_portable_roster::engine_ids::YUGABYTE, &changed).is_none(), "{query}");
    }
}

#[test]
fn partition_tail_semantics_are_explicit_for_every_engine_and_shared_with_frontend_facts() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let expected = match engine {
            ref owner if *owner == culprit_portable_roster::engine_ids::MSSQL => PartitionTail::Unbounded,
            ref owner
                if *owner == culprit_portable_roster::engine_ids::POSTGRES
                    || *owner == culprit_portable_roster::engine_ids::MYSQL
                    || *owner == culprit_portable_roster::engine_ids::YUGABYTE =>
            {
                PartitionTail::FromCatalog
            }
            ref owner
                if *owner == culprit_portable_roster::engine_ids::SQLITE
                    || *owner == culprit_portable_roster::engine_ids::CLICKHOUSE =>
            {
                PartitionTail::Unsupported
            }
            _ => unreachable!("fixture owner outside the built-in roster"),
        };
        assert_eq!(
            super::own_policies(&fixture_owner.id()).partitions.is_some(),
            expected == PartitionTail::FromCatalog,
            "{engine:?}"
        );
        assert_eq!(fixture_owner.spec().partition_tail(), expected);
        assert_eq!(fixture_owner.facts().partition_tail, expected);
    }
}

/// An engine that compiles its statements says what its compilations mean. One that plans them has nothing to say.
#[test]
fn every_engine_that_compiles_has_words_for_it() {
    for engine in culprit_portable_roster::builtin_roster().engines() {
        let compiles = engine.spec().statement_metrics().planning == culprit_model::PlanningStep::Compiling;
        let words = super::own_policies(&engine.id()).waits.history.compiling;
        assert_eq!(words.is_some(), compiles, "{}", engine.id());
    }
}

#[test]
fn sql_server_native_wait_classes_match_wait_semantics() {
    use culprit_model::waits::WaitClass::*;
    let native = crate::own_policies(&culprit_portable_roster::engine_ids::MSSQL);
    for (name, expected) in [
        ("RBIO_RG_STORAGE", Some(LogGovernance)),
        ("RBIO_RG_REPLICA", Some(LogGovernance)),
        ("RBIO_RG_LOCALDESTAGE", Some(LogGovernance)),
        ("RBIO_RG_DESTAGE", Some(LogGovernance)),
        ("RBIO_RG_GEOREPLICA", Some(LogGovernance)),
        ("RBIO_RG_STORAGE_CHECKPOINT", Some(LogGovernance)),
        ("RBIO_RG_MIGRATION_TARGET", Some(LogGovernance)),
        ("rbio_rg_storage", None),
        ("RBIO_RG_FUTURE_COMPONENT", None),
        ("ASYNC_NETWORK_IO", Some(Network)),
        ("async_network_io", Some(Network)),
        ("NET_WAITFOR_PACKET", Some(Network)),
        ("LCK_M_X", Some(Lock)),
        ("lck_m_s", Some(Lock)),
        ("PAGEIOLATCH_SH", Some(Io)),
        ("PAGEIOLATCH", Some(Io)),
        ("IO_COMPLETION", Some(Io)),
        ("ASYNC_IO_COMPLETION", Some(Io)),
        ("BACKUPIO", Some(Io)),
        ("BACKUPIO_FUTURE", Some(Io)),
        ("PAGELATCH_EX", Some(Latch)),
        ("PAGELATCH", Some(Latch)),
        ("LATCH_SH", Some(Latch)),
        ("WRITELOG", Some(Log)),
        ("LOGBUFFER", Some(Log)),
        ("LOGBUFFER_FUTURE", Some(Log)),
        ("LOG_RATE_GOVERNOR", Some(LogGovernance)),
        ("LOG_RATE_GOVERNOR_FUTURE", Some(LogGovernance)),
        ("POOL_LOG_RATE_GOVERNOR", Some(LogGovernance)),
        ("INSTANCE_LOG_RATE_GOVERNOR", Some(LogGovernance)),
        ("HADR_THROTTLE_LOG_RATE_GOVERNOR", Some(LogGovernance)),
        ("POOL_LOG_RATE_GOVERNOR_FUTURE", Some(LogGovernance)),
        ("HADR_SYNC_COMMIT", Some(Log)),
        ("HADR_SYNC_COMMIT_FUTURE", Some(Log)),
        ("THREADPOOL", Some(Workers)),
        ("SOS_SCHEDULER_YIELD", Some(Cpu)),
        ("RESOURCE_GOVERNOR", Some(Cpu)),
        // The idle consumer takes scheduler quanta to enforce the resource pool's CPU cap.
        ("RESOURCE_GOVERNOR_IDLE", Some(Cpu)),
        ("CXPACKET", Some(Parallelism)),
        ("CXPACKET_FUTURE", Some(Parallelism)),
        ("CXCONSUMER", Some(Parallelism)),
        ("CXCONSUMER_FUTURE", Some(Parallelism)),
        ("CXSYNC_PORT", Some(Parallelism)),
        ("CXSYNC_CONSUMER", Some(Parallelism)),
        ("EXCHANGE", Some(Parallelism)),
        ("EXCHANGE_FUTURE", Some(Parallelism)),
        ("HTBUILD", Some(Parallelism)),
        ("HTBUILD_AGG", Some(Parallelism)),
        ("HTBUILD_JOIN", Some(Parallelism)),
        ("HTDELETE", Some(Parallelism)),
        ("HTDELETE_AGG", Some(Parallelism)),
        ("HTDELETE_JOIN", Some(Parallelism)),
        ("HTMEMO", Some(Parallelism)),
        ("HTREINIT", Some(Parallelism)),
        ("HTREPARTITION", Some(Parallelism)),
        ("BMPBUILD", Some(Parallelism)),
        ("BPSORT", Some(Parallelism)),
        ("HTTP_ENDPOINT_COLLCREATE", None),
        ("HTTP_ENUMERATION", None),
        ("HTTP_START", None),
        ("HTTP_STORAGE_CONNECTION", None),
        ("RESOURCE_SEMAPHORE", Some(Memory)),
        ("RESOURCE_SEMAPHORE_SMALL_QUERY", Some(Memory)),
        ("RESOURCE_SEMAPHORE_MUTEX", None),
        ("RESOURCE_SEMAPHORE_QUERY_COMPILE", Some(Compilation)),
        ("RESOURCE_SEMAPHORE_QUERY_COMPILE_FUTURE", Some(Memory)),
        ("WAIT_ON_SYNC_STATISTICS_REFRESH", Some(Compilation)),
        ("CMEMTHREAD", Some(Memory)),
        ("CMEMTHREAD_FUTURE", None),
        // Preserve priority where a family name also contains the log-rate token.
        ("LCK_M_LOG_RATE_GOVERNOR", Some(Lock)),
        ("RESOURCE_SEMAPHORE_LOG_RATE_GOVERNOR", Some(LogGovernance)),
        ("SOS_SCHEDULER_YIELD_IDLE", None),
        ("UNKNOWN_WAIT", None),
    ] {
        assert_eq!(native.wait_rules.class(name), expected, "{name}");
    }
}

#[test]
fn native_buffer_and_redo_synchronization_waits_keep_their_instrument_class() {
    use culprit_model::waits::WaitClass;
    let mysql = crate::own_policies(&culprit_portable_roster::engine_ids::MYSQL);
    for (name, expected, category) in [
        ("wait/synch/mutex/innodb/redo_log_mutex", Some(WaitClass::Latch), "Latch"),
        ("wait/synch/rwlock/innodb/buf_block_lock", Some(WaitClass::Latch), "Latch"),
        ("wait/io/file/innodb/innodb_log_file", Some(WaitClass::Log), "Log"),
        ("wait/io/file/innodb/innodb_data_file", Some(WaitClass::Io), "IO"),
        ("other/redo", None, "Other"),
    ] {
        assert_eq!(mysql.wait_rules.class(name), expected);
        assert_eq!(mysql_wait_category(name), category);
    }
    assert_eq!(
        crate::own_policies(&culprit_portable_roster::engine_ids::POSTGRES).wait_rules.class("BufferPin: BufferPin"),
        Some(WaitClass::Latch)
    );
    assert_eq!(
        crate::own_policies(&culprit_portable_roster::engine_ids::POSTGRES)
            .wait_rules
            .commit_stage("BufferPin: BufferPin"),
        None
    );
}

#[test]
fn every_builtin_editor_catalog_uses_tagged_reads_and_quotes_supplemental_table_names() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let catalog = crate::own_policies(&engine).editor_catalog.expect("a built-in editor catalog");
        for sql in [catalog.columns, catalog.databases] {
            assert!(sql.starts_with("/* culprit */ SELECT"), "{engine:?}");
            assert!(culprit_model::sql::reads_only_for_grammar(sql, fixture_owner), "{engine:?}: {sql}");
        }
        if let Some(extra) = catalog.supplemental {
            assert!(extra.list_tables.starts_with("/* culprit */ SELECT"));
            assert!(culprit_model::sql::reads_only_for_grammar(extra.list_tables, fixture_owner), "{engine:?}");
            let sql = (extra.columns_for)("table'with quote");
            assert!(sql.starts_with("/* culprit */ SELECT"));
            assert!(sql.contains("'table''with quote'"));
            assert!(culprit_model::sql::reads_only_for_grammar(&sql, fixture_owner), "{engine:?}: {sql}");
        }
    }
}
