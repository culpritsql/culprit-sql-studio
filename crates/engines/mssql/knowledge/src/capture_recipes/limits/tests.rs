use super::*;
use crate::capture_recipes::{CaptureLimit, CaptureRead, DECLARED};

/// What a read may spend at most, in the order of [`spends`], with a read that may spend it. A read with limits of its own
/// needs a line. One that shares its limits doesn't.
const LIMITS: &[(&str, [u32; 10])] = &[
    ("mssql.tuning", [20, 128, 32, 128, 65_536, 262_144, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.query-compilation", [16, 256, 64, 10_000, 524_288, 4_194_304, 4_194_304, 4_194_304, 1000, 5000]),
    ("mssql.missing-indexes", [12, 10_000, 250, 64, 4_194_304, 33_554_432, 4_194_304, 4_194_304, 1000, 10_000]),
    ("mssql.index-operations", [231, 10_000, 250, 10_000, 4_194_304, 33_554_432, 4_194_304, 4_194_304, 1000, 15_000]),
    (
        "mssql.statement-grants",
        [100_000, 100_000, 10_000, 10_000, 8_388_608, 1_073_741_824, 4_194_304, 4_194_304, 60_000, 900_000],
    ),
    ("mssql.memory-failures", [10, 128, 128, 10_000, 8_388_608, 67_108_864, 4_194_304, 4_194_304, 3000, 10_000]),
    ("mssql.tables", [231, 100_000, 250, 10_000, 4_194_304, 134_217_728, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.table-memory", [11, 1, 1, 1, 65_536, 65_536, 4_194_304, 4_194_304, 1000, 5000]),
    ("mssql.columnstore-rowgroups", [11, 128, 32, 128, 65_536, 524_288, 4_194_304, 4_194_304, 1000, 5000]),
    ("mssql.full-text-populations", [11, 64, 16, 64, 65_536, 262_144, 4_194_304, 4_194_304, 1000, 5000]),
    ("mssql.backup-history", [13, 64, 16, 64, 262_144, 524_288, 4_194_304, 4_194_304, 1000, 5000]),
    ("mssql.worker-starvation", [8, 256, 1, 1, 1_048_576, 4_194_304, 4096, 2_097_152, 1000, 5000]),
    ("mssql.current-execution-profile", [16, 1024, 1, 1, 1_048_576, 4_194_304, 4096, 65_536, 1000, 5000]),
    ("mssql.task-space", [14, 200, 200, 10_000, 8_388_608, 1_073_741_824, 16_384, 4_194_304, 1000, 5000]),
    ("mssql.cache-entry-memory", [9, 8, 8, 10_000, 8_388_608, 1_073_741_824, 16_384, 4_194_304, 1000, 5000]),
    ("mssql.blocking-statements", [7, 12, 12, 32, 262_144, 524_288, 8192, 2_097_152, 1000, 5000]),
    ("mssql.focused-compiler-admission", [12, 64, 64, 4, 262_144, 1_048_576, 16_384, 2_097_152, 1000, 5000]),
    ("mssql.current-request-memory", [11, 200, 200, 10_000, 4_194_304, 67_108_864, 16_384, 4_194_304, 3000, 10_000]),
    ("mssql.page-wait-targets", [18, 65, 64, 10_000, 8_388_608, 1_073_741_824, 16_384, 4_194_304, 1000, 5000]),
    ("mssql.focused-page-wait-writers", [28, 1, 1, 10_000, 8_388_608, 1_073_741_824, 16_384, 65_536, 1000, 5000]),
    ("mssql.focused-page-task-holders", [28, 1, 1, 10_000, 8_388_608, 1_073_741_824, 16_384, 4_194_304, 1000, 5000]),
    ("mssql.wait-counters", [9, 500, 500, 10_000, 262_144, 1_048_576, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.process-cpu", [10, 69, 69, 10_000, 65_536, 262_144, 4_194_304, 4_194_304, 1000, 5000]),
    ("mssql.numa-nodes", [11, 500, 500, 10_000, 262_144, 4_194_304, 4_194_304, 4_194_304, 1000, 5000]),
    ("mssql.database-performance-counters", [12, 1, 1, 1, 65_536, 65_536, 4_194_304, 4_194_304, 1000, 5000]),
    ("mssql.cdc", [12, 98, 32, 98, 65_536, 262_144, 4_194_304, 4_194_304, 1000, 5000]),
    ("mssql.hyperscale-log-components", [10, 1024, 64, 32, 262_144, 2_097_152, 262_144, 2_097_152, 1000, 15_000]),
    ("mssql.blocking", [17, 500, 500, 10_000, 8_388_608, 1_073_741_824, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.activity", [9, 1000, 1000, 10_000, 8_388_608, 1_073_741_824, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.current-request-work", [12, 1, 1, 10_000, 8_388_608, 1_073_741_824, 16_384, 65_536, 1000, 5000]),
    ("mssql.readable-secondary-recovery", [14, 65, 65, 10_000, 65_536, 262_144, 4_194_304, 4_194_304, 1000, 5000]),
    ("mssql.focused-page-wait", [20, 1, 1, 10_000, 8_388_608, 1_073_741_824, 16_384, 4_194_304, 1000, 5000]),
    ("mssql.resource-history", [32, 100_000, 250, 8, 1_048_576, 8_388_608, 4_194_304, 4_194_304, 1000, 10_000]),
    (
        "mssql.managed-instance-resource-history",
        [12, 512, 64, 64, 131_072, 2_097_152, 4_194_304, 4_194_304, 1000, 5000],
    ),
    ("mssql.deadlock-history", [12, 256, 50, 256, 8_388_608, 16_777_216, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.system-health-deadlocks", [25, 50, 50, 50, 8_388_608, 16_777_216, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.query-history", [128, 100_000, 500, 32, 8_388_608, 67_108_864, 262_144, 2_097_152, 1500, 15_000]),
    ("mssql.settings", [18, 512, 64, 512, 65_536, 262_144, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.cleanup", [12, 3, 3, 3, 32_768, 32_768, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.operational", [36, 512, 128, 64, 262_144, 4_194_304, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.shared-operational", [36, 512, 128, 64, 524_288, 4_194_304, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.pool-operational", [22, 10_000, 10_000, 10_000, 524_288, 8_388_608, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.agent-jobs", [14, 1024, 64, 32, 262_144, 2_097_152, 262_144, 2_097_152, 1000, 5000]),
    ("mssql.replication", [13, 1024, 10_000, 10_000, 8_388_608, 1_073_741_824, 4_194_304, 4_194_304, 1000, 5000]),
    ("mssql.resource-pool-settings", [10, 6, 6, 6, 16_384, 32_768, 4_194_304, 4_194_304, 1000, 15_000]),
    ("mssql.native-failures", [36, 128, 128, 16, 3_145_728, 8_388_608, 262_144, 2_097_152, 1000, 5000]),
    ("mssql.statement-definitions", [12, 5, 5, 10_000, 8_388_608, 1_073_741_824, 4_194_304, 4_194_304, 1000, 7000]),
    ("mssql.retained-plans", [13, 64, 64, 10_000, 4_194_304, 67_108_864, 8192, 2_097_152, 1000, 5000]),
];

fn spends(read: &CaptureRead) -> [u32; 10] {
    let (CaptureLimit::Source(bound) | CaptureLimit::Inclusive(bound) | CaptureLimit::List(bound)) = read.limit;
    let most = bound(&CollectionBudget::upper_limits());
    [
        most.max_queries,
        most.max_snapshot_rows,
        most.page_rows,
        most.max_pages,
        most.page_bytes,
        most.total_bytes,
        most.max_sql_bytes,
        most.max_plan_bytes,
        most.statement_timeout_ms,
        most.total_timeout_ms,
    ]
}

#[test]
fn every_limit_of_a_read_is_written_down() {
    let is_known = |read: &CaptureRead| LIMITS.iter().any(|(_, limits)| *limits == spends(read));
    let unknown = DECLARED.iter().filter(|read| !is_known(read)).map(|read| format!("{:?}", (read.id, spends(read))));
    assert_eq!(unknown.collect::<Vec<_>>(), [""; 0], "write these limits down, or keep the old ones");
    let changed =
        LIMITS.iter().filter(|(id, limits)| !DECLARED.iter().any(|read| read.id == *id && spends(read) == *limits));
    assert_eq!(changed.map(|(id, _)| *id).collect::<Vec<_>>(), [""; 0], "these reads have other limits");
}
