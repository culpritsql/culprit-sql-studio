use crate as culprit_portable_roster;
use crate::BuiltinPlanExt;
use culprit_model::Capability;
use culprit_model::waits::WaitClass;

// The labels core gives people, word for word in English: what a scan can read, what a finding asks of them, the
// dashboard's tiles and a plan's warnings.

#[test]
fn capabilities_are_said_in_each_engines_words() {
    let label_for: fn(Capability, culprit_model::ResolvedEngine) -> String = Capability::label_for_in;
    let all = [
        (Capability::IntervalHistory, "Query Store"),
        (Capability::PlanCache, "Plan cache statistics"),
        (Capability::StatementStats, "pg_stat_statements"),
        (Capability::PerformanceSchema, "performance_schema statement digests"),
        (Capability::QueryPlans, "Query plans"),
        (Capability::GenericPlans, "Generic plans (PostgreSQL 12+)"),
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
    ];
    let roster = culprit_portable_roster::builtin_roster();
    for (engine, estimated) in [
        (culprit_portable_roster::engine_ids::MSSQL, "Estimated plans (SHOWPLAN)"),
        (culprit_portable_roster::engine_ids::POSTGRES, "Estimated plans (EXPLAIN)"),
        (culprit_portable_roster::engine_ids::YUGABYTE, "Estimated plans (EXPLAIN)"),
        (culprit_portable_roster::engine_ids::MYSQL, "Estimated plans (EXPLAIN)"),
        (culprit_portable_roster::engine_ids::SQLITE, "Estimated plans (EXPLAIN QUERY PLAN)"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "Estimated plans (EXPLAIN)"),
    ] {
        let owner = roster.require(&engine).unwrap();
        for (capability, ordinary) in all {
            let expected = match capability {
                Capability::EstimatedPlans => estimated,
                Capability::IntervalHistory if engine != culprit_portable_roster::engine_ids::MSSQL => "query-store",
                Capability::StatementStats
                    if engine != culprit_portable_roster::engine_ids::POSTGRES
                        && engine != culprit_portable_roster::engine_ids::YUGABYTE =>
                {
                    "statement-stats"
                }
                Capability::PerformanceSchema if engine != culprit_portable_roster::engine_ids::MYSQL => {
                    "performance-schema"
                }
                _ => ordinary,
            };
            assert_eq!(label_for(capability, owner), expected, "{engine:?}");
        }
    }
}

#[test]
fn terminal_database_history_and_application_logs_have_distinct_capabilities() {
    use culprit_model::WorkloadKind;
    let owner =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::CLICKHOUSE).unwrap();
    let terminal = Capability::TerminalQueryLog;
    let application = Capability::QueryLog;
    assert_eq!(terminal.id(), "terminal-query-log");
    assert_eq!(application.id(), "query-log");
    assert!(terminal.is_workload_source() && application.is_workload_source());
    assert_eq!(terminal.label_for_in(owner), "ClickHouse query log");
    assert_eq!(application.label_for_in(owner), "Application query log");
    assert_eq!(serde_json::to_value(WorkloadKind::TerminalQueryLog).unwrap(), "terminal-query-log");
    assert_eq!(serde_json::to_value(WorkloadKind::QueryLog).unwrap(), "query-log");
    assert!(serde_json::from_str::<Capability>(r#""click-house-query-log""#).is_err());
    assert!(serde_json::from_str::<Capability>(r#""pg-stat-statements""#).is_err());
    assert!(serde_json::from_str::<Capability>(r#""showplan""#).is_err());
    assert!(serde_json::from_str::<WorkloadKind>(r#""click-house-query-log""#).is_err());
}

// Each category's label and meaning on every engine, word for word: they come from locales/en.json.
#[test]
fn categories_say_what_they_hold_in_english() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut out = Vec::new();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        for class in [
            WaitClass::Rpc,
            WaitClass::Storage,
            WaitClass::Cpu,
            WaitClass::Workers,
            WaitClass::Io,
            WaitClass::Rows,
            WaitClass::Lock,
            WaitClass::Latch,
            WaitClass::Log,
            WaitClass::Network,
            WaitClass::Parallelism,
            WaitClass::Memory,
            WaitClass::Compilation,
            WaitClass::Other,
        ] {
            let (label, meaning) = culprit_model::wait_categories::category_info_in(class, fixture_owner.spec());
            let key = class.key();
            out.push(format!("{engine:?} {key}: {label} | {meaning}"));
            // Its gist is the meaning's first sentence, word for word as a tile has always said it.
            let first = meaning.find(". ").map_or(meaning.as_str(), |end| &meaning[..=end]);
            assert_eq!(
                culprit_model::wait_categories::category_gist_in(class, fixture_owner.spec()),
                first,
                "{engine:?} {key}"
            );
        }
    }
    let got = out.join("\n");
    assert_eq!(
        got,
        r#"EngineId("mssql") rpc: Distributed RPCs | Waiting for remote DocDB operations or catalog requests. Native session events identify these waits; statement RPC timings can overlap and are not exclusive wait shares.
EngineId("mssql") storage: Storage I/O | Waiting for native storage reads or writes, including RocksDB operations. These are session observations, not PostgreSQL heap-page or buffer measurements.
EngineId("mssql") cpu: CPU | Running on a processor, or queued for one. When CPU dominates, queries usually do more work than they need to: scans, conversions, functions evaluated on every row.
EngineId("mssql") workers: Execution workers | Requests queued for an execution worker. Blocking chains, concurrent requests or parallel work can keep workers occupied; these waits do not measure CPU consumption.
EngineId("mssql") io: Disk reads | Waiting for data to come from disk because it wasn't in memory. Usually scans of large tables, or memory too small for the data the workload keeps touching.
EngineId("mssql") rows: Row access | Time inside InnoDB fetching and changing rows. MySQL's table I/O instrument counts rows served from memory too, so this is storage-engine work, not only disk.
EngineId("mssql") lock: Locks | Waiting for another transaction to release a row or table lock. Long transactions, and missing indexes on the columns updates filter by, make it worse.
EngineId("mssql") latch: In-memory contention | Short waits on the server's own memory structures (page latches, mutexes). Hot spots such as an ever-increasing key or busy temporary space cause most of it.
EngineId("mssql") log: Log writes | Commits waiting for the transaction log to reach disk (WRITELOG), or a tier's log-rate limit. Many tiny transactions, or slow log storage.
EngineId("mssql") network: Sending results | SQL Server has results ready but the application reads them slowly. Usually large result sets, or an application that processes each row before asking for the next.
EngineId("mssql") parallelism: Parallel queries | Threads of a parallel query waiting for each other. Often a big scan that an index would avoid, or work split unevenly across threads.
EngineId("mssql") memory: Memory | Waiting for memory: a grant to sort or hash before a query can start (RESOURCE_SEMAPHORE), or an allocation inside the server (CMEMTHREAD, MEMORY_ALLOCATION_EXT). Grant waits usually mean a few queries reserve far more than they use; allocation waits mean many sessions contend for one of the server's memory objects.
EngineId("mssql") compilation: Compiling plans | Building query plans. A lot of it means the application sends one-off statements instead of parameterized ones.
EngineId("mssql") other: Everything else | Everything SQL Server doesn't break down further.
EngineId("postgres") rpc: Distributed RPCs | Waiting for remote DocDB operations or catalog requests. Native session events identify these waits; statement RPC timings can overlap and are not exclusive wait shares.
EngineId("postgres") storage: Storage I/O | Waiting for native storage reads or writes, including RocksDB operations. These are session observations, not PostgreSQL heap-page or buffer measurements.
EngineId("postgres") cpu: CPU | Running on a processor, or queued for one. When CPU dominates, queries usually do more work than they need to: scans, conversions, functions evaluated on every row.
EngineId("postgres") workers: Execution workers | Requests queued for an execution worker. Blocking chains, concurrent requests or parallel work can keep workers occupied; these waits do not measure CPU consumption.
EngineId("postgres") io: Disk reads | Waiting for data to come from disk because it wasn't in memory. Usually scans of large tables, or memory too small for the data the workload keeps touching.
EngineId("postgres") rows: Row access | Time inside InnoDB fetching and changing rows. MySQL's table I/O instrument counts rows served from memory too, so this is storage-engine work, not only disk.
EngineId("postgres") lock: Locks | Waiting for another transaction to release a row or table lock. Long transactions, and missing indexes on the columns updates filter by, make it worse.
EngineId("postgres") latch: In-memory contention | Short waits on the server's own memory structures (page latches, mutexes). Hot spots such as an ever-increasing key or busy temporary space cause most of it.
EngineId("postgres") log: Log writes | Commits waiting for the write-ahead log (WAL) to reach disk. Many tiny transactions, or slow log storage.
EngineId("postgres") network: Sending results | PostgreSQL has results ready but the application reads them slowly. Usually large result sets, or an application that processes each row before asking for the next.
EngineId("postgres") parallelism: Parallel queries | Threads of a parallel query waiting for each other. Often a big scan that an index would avoid, or work split unevenly across threads.
EngineId("postgres") memory: Memory | Waiting for memory: a grant to sort or hash before a query can start (RESOURCE_SEMAPHORE), or an allocation inside the server (CMEMTHREAD, MEMORY_ALLOCATION_EXT). Grant waits usually mean a few queries reserve far more than they use; allocation waits mean many sessions contend for one of the server's memory objects.
EngineId("postgres") compilation: Compiling plans | Building query plans. A lot of it means the application sends one-off statements instead of parameterized ones.
EngineId("postgres") other: Everything else | Everything PostgreSQL doesn't break down further.
EngineId("yugabyte") rpc: Distributed RPCs | Waiting for remote DocDB operations or catalog requests. Native session events identify these waits; statement RPC timings can overlap and are not exclusive wait shares.
EngineId("yugabyte") storage: Storage I/O | Waiting for native storage reads or writes, including RocksDB operations. These are session observations, not PostgreSQL heap-page or buffer measurements.
EngineId("yugabyte") cpu: CPU | Running on a processor, or queued for one. When CPU dominates, queries usually do more work than they need to: scans, conversions, functions evaluated on every row.
EngineId("yugabyte") workers: Execution workers | Requests queued for an execution worker. Blocking chains, concurrent requests or parallel work can keep workers occupied; these waits do not measure CPU consumption.
EngineId("yugabyte") io: Disk reads | Waiting for data to come from disk because it wasn't in memory. Usually scans of large tables, or memory too small for the data the workload keeps touching.
EngineId("yugabyte") rows: Row access | Time inside InnoDB fetching and changing rows. MySQL's table I/O instrument counts rows served from memory too, so this is storage-engine work, not only disk.
EngineId("yugabyte") lock: Locks | Waiting for another transaction to release a row or table lock. Long transactions, and missing indexes on the columns updates filter by, make it worse.
EngineId("yugabyte") latch: In-memory contention | Short waits on the server's own memory structures (page latches, mutexes). Hot spots such as an ever-increasing key or busy temporary space cause most of it.
EngineId("yugabyte") log: Log writes | Commits waiting on DocDB replication and Raft log durability. Correlate transaction latency with the affected tablets and replicas.
EngineId("yugabyte") network: Sending results | YugabyteDB has results ready but the application reads them slowly. Usually large result sets, or an application that processes each row before asking for the next.
EngineId("yugabyte") parallelism: Parallel queries | Threads of a parallel query waiting for each other. Often a big scan that an index would avoid, or work split unevenly across threads.
EngineId("yugabyte") memory: Memory | Waiting for memory: a grant to sort or hash before a query can start (RESOURCE_SEMAPHORE), or an allocation inside the server (CMEMTHREAD, MEMORY_ALLOCATION_EXT). Grant waits usually mean a few queries reserve far more than they use; allocation waits mean many sessions contend for one of the server's memory objects.
EngineId("yugabyte") compilation: Compiling plans | Building query plans. A lot of it means the application sends one-off statements instead of parameterized ones.
EngineId("yugabyte") other: Everything else | Everything YugabyteDB doesn't break down further.
EngineId("mysql") rpc: Distributed RPCs | Waiting for remote DocDB operations or catalog requests. Native session events identify these waits; statement RPC timings can overlap and are not exclusive wait shares.
EngineId("mysql") storage: Storage I/O | Waiting for native storage reads or writes, including RocksDB operations. These are session observations, not PostgreSQL heap-page or buffer measurements.
EngineId("mysql") cpu: CPU | Running on a processor, or queued for one. When CPU dominates, queries usually do more work than they need to: scans, conversions, functions evaluated on every row.
EngineId("mysql") workers: Execution workers | Requests queued for an execution worker. Blocking chains, concurrent requests or parallel work can keep workers occupied; these waits do not measure CPU consumption.
EngineId("mysql") io: Disk reads | Waiting for data to come from disk because it wasn't in memory. Usually scans of large tables, or memory too small for the data the workload keeps touching.
EngineId("mysql") rows: Row access | Time inside InnoDB fetching and changing rows. MySQL's table I/O instrument counts rows served from memory too, so this is storage-engine work, not only disk.
EngineId("mysql") lock: Locks | Waiting for another transaction to release a row or table lock. Long transactions, and missing indexes on the columns updates filter by, make it worse.
EngineId("mysql") latch: In-memory contention | Short waits on the server's own memory structures (page latches, mutexes). Hot spots such as an ever-increasing key or busy temporary space cause most of it.
EngineId("mysql") log: Log writes | Commits waiting for InnoDB's redo log to reach disk. Many tiny transactions, or slow log storage.
EngineId("mysql") network: Sending results | MySQL has results ready but the application reads them slowly. Usually large result sets, or an application that processes each row before asking for the next.
EngineId("mysql") parallelism: Parallel queries | Threads of a parallel query waiting for each other. Often a big scan that an index would avoid, or work split unevenly across threads.
EngineId("mysql") memory: Memory | Waiting for memory: a grant to sort or hash before a query can start (RESOURCE_SEMAPHORE), or an allocation inside the server (CMEMTHREAD, MEMORY_ALLOCATION_EXT). Grant waits usually mean a few queries reserve far more than they use; allocation waits mean many sessions contend for one of the server's memory objects.
EngineId("mysql") compilation: Compiling plans | Building query plans. A lot of it means the application sends one-off statements instead of parameterized ones.
EngineId("mysql") other: Everything else | Everything MySQL doesn't break down further.
EngineId("sqlite") rpc: Distributed RPCs | Waiting for remote DocDB operations or catalog requests. Native session events identify these waits; statement RPC timings can overlap and are not exclusive wait shares.
EngineId("sqlite") storage: Storage I/O | Waiting for native storage reads or writes, including RocksDB operations. These are session observations, not PostgreSQL heap-page or buffer measurements.
EngineId("sqlite") cpu: CPU | Running on a processor, or queued for one. When CPU dominates, queries usually do more work than they need to: scans, conversions, functions evaluated on every row.
EngineId("sqlite") workers: Execution workers | Requests queued for an execution worker. Blocking chains, concurrent requests or parallel work can keep workers occupied; these waits do not measure CPU consumption.
EngineId("sqlite") io: Disk reads | Waiting for data to come from disk because it wasn't in memory. Usually scans of large tables, or memory too small for the data the workload keeps touching.
EngineId("sqlite") rows: Row access | Time inside InnoDB fetching and changing rows. MySQL's table I/O instrument counts rows served from memory too, so this is storage-engine work, not only disk.
EngineId("sqlite") lock: Locks | Waiting for another transaction to release a row or table lock. Long transactions, and missing indexes on the columns updates filter by, make it worse.
EngineId("sqlite") latch: In-memory contention | Short waits on the server's own memory structures (page latches, mutexes). Hot spots such as an ever-increasing key or busy temporary space cause most of it.
EngineId("sqlite") log: Log writes | Commits waiting for the journal or write-ahead log file to reach disk. Many tiny transactions, or slow storage.
EngineId("sqlite") network: Sending results | SQLite has results ready but the application reads them slowly. Usually large result sets, or an application that processes each row before asking for the next.
EngineId("sqlite") parallelism: Parallel queries | Threads of a parallel query waiting for each other. Often a big scan that an index would avoid, or work split unevenly across threads.
EngineId("sqlite") memory: Memory | Waiting for memory: a grant to sort or hash before a query can start (RESOURCE_SEMAPHORE), or an allocation inside the server (CMEMTHREAD, MEMORY_ALLOCATION_EXT). Grant waits usually mean a few queries reserve far more than they use; allocation waits mean many sessions contend for one of the server's memory objects.
EngineId("sqlite") compilation: Compiling plans | Building query plans. A lot of it means the application sends one-off statements instead of parameterized ones.
EngineId("sqlite") other: Everything else | Everything SQLite doesn't break down further.
EngineId("clickhouse") rpc: Distributed RPCs | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") storage: Storage I/O | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") cpu: CPU | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") workers: Execution workers | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") io: Disk reads | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") rows: Row access | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") lock: Locks | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") latch: In-memory contention | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") log: Log writes | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") network: Sending results | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") parallelism: Parallel queries | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") memory: Memory | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") compilation: Compiling plans | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.
EngineId("clickhouse") other: Everything else | ClickHouse reports query duration and work counters without an exclusive wait-time breakdown."#
    );
}

#[test]
fn engine_categories_share_keys() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    assert_eq!(WaitClass::classify("Network"), WaitClass::Network);
    assert_eq!(WaitClass::classify("Tran Log IO"), WaitClass::Log);
    assert_eq!(WaitClass::classify("Log Rate Governor"), WaitClass::LogGovernance);
    assert_eq!(WaitClass::classify("Log Governance"), WaitClass::LogGovernance);
    assert_eq!(WaitClass::classify("LWLock"), WaitClass::Latch);
    assert_eq!(WaitClass::classify("Table IO"), WaitClass::Rows);
    assert_eq!(WaitClass::classify("Idle"), WaitClass::Other);
    assert_eq!(
        culprit_model::wait_categories::category_info_in(
            WaitClass::Network,
            super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec()
        )
        .0,
        "Sending results"
    );
}

#[test]
fn saved_runtime_validation_rejects_repaired_totals_noncanonical_counts_and_duplicate_issues() {
    let original = {
        let mut read = culprit_mssql_portable::plan::page_server_io::PlanPageServerIoBuilder::default();
        read.observe(culprit_mssql_portable::plan::page_server_io::PlanPageServerThread {
            thread: Some("0"),
            reads: Some("9007199254740993"),
            read_aheads: Some("0"),
            lob_reads: Some("18446744073709551615"),
            lob_read_aheads: Some("3"),
        });
        read.finish().unwrap()
    };
    let plan = culprit_portable_roster::BuiltinPlan::from_parts(
        super::plan_fixture(culprit_portable_roster::engine_ids::MSSQL),
        Some(culprit_portable_roster::AnyNativePlan::Mssql(Box::new(culprit_mssql_portable::plan::MssqlPlanFacts {
            page_server_io: [(1, original.clone())].into(),
            ..Default::default()
        }))),
    )
    .unwrap();
    let json = serde_json::to_value(&plan).unwrap();
    let decoded: culprit_portable_roster::BuiltinPlan = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(decoded.mssql_facts().unwrap().page_server_io[&1], original);
    for invalid in ["private-saved-counter", "1.1", "18446744073709551616", "01"] {
        let mut changed = json.clone();
        changed["native"]["facts"]["page_server_io"]["1"]["reads"] = invalid.into();
        assert!(serde_json::from_value::<culprit_portable_roster::BuiltinPlan>(changed).is_err());
    }
    let mut changed = original;
    changed.issues.push(culprit_mssql_portable::plan::page_server_io::PlanPageServerIoIssue::DuplicateThread);
    assert!(!changed.is_valid(), "an ambiguous population cannot keep numerical totals");
    changed.reads = None;
    changed.read_aheads = None;
    changed.lob_reads = None;
    changed.lob_read_aheads = None;
    assert!(changed.is_valid());
    changed.issues.push(culprit_mssql_portable::plan::page_server_io::PlanPageServerIoIssue::DuplicateThread);
    assert!(!changed.is_valid());
}
