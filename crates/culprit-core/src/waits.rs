//! Where database time goes, explained: waits by category with the queries behind each, a "right now" sample, and the
//! pressure signals every engine reports in its own way. SQL Server, PostgreSQL and MySQL fill the same shapes; what an
//! engine can't measure is left out and said so, never guessed.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::model::WaitStat;
use crate::t;
pub use culprit_model::resources::{
    CleanupHolder, OpenTransaction, Signal, SignalStatus, SignalUnit, TransactionActivity, signal_id,
};
pub use culprit_model::waits::{
    ActivityCategory, ActivityEvent, ActivityHistory, ActivityPeriod, ActivityQuery, ActivityReport, QueryWaitCoverage,
    SignalScope, WaitCategory, WaitClass, WaitMechanism, WaitMechanismSummary, WaitQuery, WaitScope, WaitsReport,
};

/// A live sample retains the source's native category names, like live and captured wait rows.
#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[ts(export)]
pub struct WaitSample {
    pub engine: crate::EngineId,
    pub taken_at: String,
    pub seconds: f64,
    pub method: String,
    pub total_ms: f64,
    pub categories: Vec<WaitStat>,
    pub signals: Vec<Signal>,
    pub active_sessions: Option<f64>,
    pub notes: Vec<String>,
}

/// A live category's label and measured share. An untimed row retains its native wait name.
pub struct WaitSampleCategory<'a> {
    pub label: String,
    pub duration_ms: Option<f64>,
    pub share: Option<f64>,
    pub top_wait: Option<&'a str>,
}

impl<W> From<culprit_model::waits::WaitSample<W>> for WaitSample
where
    WaitStat: From<W>,
{
    fn from(sample: culprit_model::waits::WaitSample<W>) -> Self {
        Self {
            engine: sample.engine,
            taken_at: sample.taken_at,
            seconds: sample.seconds,
            method: sample.method,
            total_ms: sample.total_ms,
            categories: sample.categories.into_iter().map(WaitStat::from).collect(),
            signals: sample.signals,
            active_sessions: sample.active_sessions,
            notes: sample.notes,
        }
    }
}

impl WaitSample {
    pub fn categories_in<'a>(&'a self, profile: &'a crate::Profile) -> impl Iterator<Item = WaitSampleCategory<'a>> {
        self.categories.iter().map(move |category| {
            let duration_ms = category.measured_wait_ms();
            WaitSampleCategory {
                label: category_info_in(category_key(&category.category), profile).0,
                duration_ms,
                share: duration_ms.map(|duration| if self.total_ms > 0.0 { duration / self.total_ms } else { 0.0 }),
                top_wait: category.wait_type.as_deref(),
            }
        })
    }
}

/// Pressure signals from cheap counters, collected with every scan.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Default)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct Pressure {
    #[serde(flatten)]
    #[ts(flatten)]
    pub base: culprit_model::resources::Pressure,
    #[serde(flatten)]
    #[ts(flatten)]
    pub native: PressureNative,
}

/// Original measurements that cannot be reconstructed from normalized pressure values.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
pub struct PressureNative {
    /// Shared native point retained independently of optional-read admission or selected-database grading.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub instance_resources: Option<Box<crate::telemetry::InstanceResourceRead>>,
    /// Original wait rows from the existing read, separate from lossy category summaries and short samples.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub wait_counters: Option<Box<crate::telemetry::WaitCounterSnapshot>>,
    /// Original native connection/session counters, separate populations and source coverage. Client acquisition
    /// clocks or a configured database route never qualify a physical member or a counter's lifetime.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub connection_outcomes: Option<Box<crate::ConnectionOutcomeSnapshot>>,
    /// Acquisition-time native configuration, independent of historical utilization and current throttling.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub configured_log_rates: Option<Box<crate::telemetry::ConfiguredLogRateRead>>,
    pub grants: Vec<crate::telemetry::StatementGrantSnapshot>,
    /// Bounded native cleanup retainers and source visibility. Data and catalog horizons remain independent.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub retention: Option<crate::telemetry::RetentionSnapshot>,
    /// Explicitly requested current execution-memory participants. Missing is never a measured empty source.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub request_memory: Option<crate::telemetry::RequestMemorySnapshot>,
    /// Original replication points and native-source visibility; the legacy summary does not replace them.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub replication: Option<Box<crate::telemetry::ReplicationSnapshot>>,
    /// Native shared-resource measurements. Missing means unavailable or not measured; size or fullness alone
    /// does not establish pressure, a query owner or a cause. Source coverage retains partial reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub resource_counters: Option<Vec<crate::telemetry::NativeCounterSet>>,
}
impl std::ops::Deref for Pressure {
    type Target = culprit_model::resources::Pressure;

    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl std::ops::DerefMut for Pressure {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.base
    }
}

pub fn category_info_in(key: &str, profile: &crate::Profile) -> (String, String) {
    let name = profile.label();
    let (label, meaning) = match key {
        "rpc" => (t!("core.waits.category.rpc.label"), t!("core.waits.category.rpc.meaning")),
        "storage" => (t!("core.waits.category.storage.label"), t!("core.waits.category.storage.meaning")),
        "cpu" => (t!("core.waits.category.cpu.label"), t!("core.waits.category.cpu.meaning")),
        "workers" => (t!("core.waits.category.workers.label"), t!("core.waits.category.workers.meaning")),
        "io" => (t!("core.waits.category.io.label"), t!("core.waits.category.io.meaning")),
        "rows" => (t!("core.waits.category.rows.label"), t!("core.waits.category.rows.meaning")),
        "lock" => (t!("core.waits.category.lock.label"), t!("core.waits.category.lock.meaning")),
        "latch" => (t!("core.waits.category.latch.label"), t!("core.waits.category.latch.meaning")),
        "log" => (t!("core.waits.category.log.label"), profile.wait_log_category_meaning()),
        "log-governance" => {
            (t!("core.waits.category.log_governance.label"), t!("core.waits.category.log_governance.meaning"))
        }
        "network" => {
            (t!("core.waits.category.network.label"), t!("core.waits.category.network.meaning", engine = name))
        }
        "parallelism" => (t!("core.waits.category.parallelism.label"), t!("core.waits.category.parallelism.meaning")),
        "memory" => (t!("core.waits.category.memory.label"), t!("core.waits.category.memory.meaning")),
        "compilation" => (t!("core.waits.category.compilation.label"), t!("core.waits.category.compilation.meaning")),
        _ => (t!("core.waits.category.other.label"), t!("core.waits.category.other.meaning", engine = name)),
    };
    let meaning = profile.unavailable_wait_categories().map(|reason| crate::i18n::t(reason, &[])).unwrap_or(meaning);
    (label, meaning)
}

pub fn category_gist_in(key: &str, profile: &crate::Profile) -> String {
    if let Some(reason) = profile.unavailable_wait_categories() {
        return crate::i18n::t(reason, &[]);
    }
    match key {
        "rpc" => t!("core.waits.category.rpc.gist"),
        "storage" => t!("core.waits.category.storage.gist"),
        "cpu" => t!("core.waits.category.cpu.gist"),
        "workers" => t!("core.waits.category.workers.gist"),
        "io" => t!("core.waits.category.io.gist"),
        "rows" => t!("core.waits.category.rows.gist"),
        "lock" => t!("core.waits.category.lock.gist"),
        "latch" => t!("core.waits.category.latch.gist"),
        "log" => profile.wait_log_category_gist(),
        "log-governance" => t!("core.waits.category.log_governance.gist"),
        "network" => t!("core.waits.category.network.gist", engine = profile.label()),
        "parallelism" => t!("core.waits.category.parallelism.gist"),
        "memory" => t!("core.waits.category.memory.gist"),
        "compilation" => t!("core.waits.category.compilation.gist"),
        // Its meaning is one sentence already.
        _ => category_info_in(key, profile).1,
    }
}

/// Fold an engine category name into the shared keys.
pub fn category_key(category: &str) -> &'static str {
    known_category_key(category).unwrap_or("other")
}

/// Known analytical names, without treating an unrecognized native label as a proven Other measurement.
pub fn known_category_key(category: &str) -> Option<&'static str> {
    let class = match category.to_ascii_lowercase().as_str() {
        "cpu" | "running" => WaitClass::Cpu,
        "workers" | "worker thread" => WaitClass::Workers,
        "rpc" => WaitClass::Rpc,
        "storage" => WaitClass::Storage,
        "io" | "buffer io" | "other disk io" | "disk" => WaitClass::Io,
        "rows" | "table io" => WaitClass::Rows,
        "lock" => WaitClass::Lock,
        "latch" | "buffer latch" | "lwlock" | "bufferpin" => WaitClass::Latch,
        "log" | "tran log io" | "wal" => WaitClass::Log,
        "log-governance" | "log governance" | "log rate governor" => WaitClass::LogGovernance,
        "network" | "network io" | "client" => WaitClass::Network,
        "parallelism" => WaitClass::Parallelism,
        "memory" => WaitClass::Memory,
        "compilation" => WaitClass::Compilation,
        "other" => WaitClass::Other,
        _ => return None,
    };
    Some(class.key())
}

#[cfg(test)]
mod tests {
    use super::{QueryWaitCoverage, Signal, SignalScope, SignalStatus, SignalUnit, WaitClass, WaitStat, category_key};

    fn query_with_waits() -> crate::QueryStat {
        serde_json::from_value(serde_json::json!({
            "id": "orders",
            "text": "SELECT id FROM orders",
            "executions": 1.0,
            "total_time_ms": 50.0,
            "mean_time_ms": 50.0,
            "plans": [],
            "waits": [{ "category": "io", "wait_ms": 40.0 }]
        }))
        .unwrap()
    }

    #[test]
    fn positive_waits_do_not_prove_an_unmeasured_lock_class_was_zero() {
        let mut query = query_with_waits();
        assert_eq!(query.observed_wait_ms(WaitClass::Io), Some(40.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true });
        assert_eq!(query.measured_wait_ms(WaitClass::Io), Some(40.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        query.waits_coverage.as_mut().unwrap().classes.push(WaitClass::Lock);
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), Some(0.0));
    }

    #[test]
    fn partial_waits_remain_observed_subtotals_without_absence_or_exact_total_claims() {
        let mut query = query_with_waits();
        query.waits_coverage =
            Some(QueryWaitCoverage { classes: vec![WaitClass::Io, WaitClass::Lock], complete: false });
        assert_eq!(query.observed_wait_ms(WaitClass::Io), Some(40.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        query.waits.push(WaitStat {
            mechanism: None,
            category: WaitClass::Lock.category().into(),
            wait_type: None,
            wait_ms: Some(15.0),
            tasks: None,
        });
        assert_eq!(query.observed_wait_ms(WaitClass::Lock), Some(15.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
    }

    #[test]
    fn a_native_timer_is_observed_without_assuming_it_covers_every_lock_kind() {
        let mut query = query_with_waits();
        query.spread = Some(crate::Spread { lock_ms: Some(0.0), ..Default::default() });
        assert_eq!(query.observed_wait_ms(WaitClass::Lock), Some(0.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
        query.spread.as_mut().unwrap().lock_ms = Some(15.0);
        assert_eq!(query.observed_wait_ms(WaitClass::Lock), Some(15.0));
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: true });
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), Some(15.0));
        for invalid in [-1.0, f64::NAN, f64::INFINITY] {
            query.spread.as_mut().unwrap().lock_ms = Some(invalid);
            assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        }
        query.invalidate_wait_class(WaitClass::Lock);
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
    }

    #[test]
    fn a_qualified_but_untimed_row_is_unknown_until_a_duration_is_measured() {
        let mut query = query_with_waits();
        query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true });
        query.waits[0].tasks = Some(3.0);
        query.waits[0].wait_ms = None;
        assert_eq!(query.observed_wait_ms(WaitClass::Io), None);
        assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
        query.waits[0].wait_ms = Some(0.0);
        assert_eq!(query.measured_wait_ms(WaitClass::Io), Some(0.0));
    }

    #[test]
    fn invalid_wait_values_and_duplicate_qualification_never_become_healthy_zeroes() {
        let mut query = query_with_waits();
        query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Io], complete: true });
        for invalid in [-1.0, f64::NAN, f64::INFINITY] {
            query.waits[0].wait_ms = Some(invalid);
            assert_eq!(query.observed_wait_ms(WaitClass::Io), None);
            assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
        }
        query.waits[0].wait_ms = Some(f64::MAX);
        query.waits.push(query.waits[0].clone());
        assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
        query.waits.clear();
        query.waits_coverage.as_mut().unwrap().classes.push(WaitClass::Io);
        assert_eq!(query.measured_wait_ms(WaitClass::Io), None);
    }

    #[test]
    fn native_unknown_labels_are_not_other_measurements_and_workers_are_not_cpu() {
        let mut query = query_with_waits();
        query.waits[0].category = "unclassified".into();
        assert_eq!(query.observed_wait_ms(WaitClass::Other), None);
        query.waits[0].category = WaitClass::Workers.category().into();
        assert_eq!(query.observed_wait_ms(WaitClass::Workers), Some(40.0));
        assert_eq!(query.observed_wait_ms(WaitClass::Cpu), None);
    }

    #[test]
    fn withdrawing_invalid_lock_measurements_also_withdraws_their_zero_qualification() {
        let mut query = query_with_waits();
        query.waits.push(WaitStat {
            mechanism: None,
            category: WaitClass::Lock.category().into(),
            wait_type: None,
            wait_ms: Some(15.0),
            tasks: None,
        });
        query.waits_coverage =
            Some(QueryWaitCoverage { classes: vec![WaitClass::Io, WaitClass::Lock], complete: true });
        query.spread = Some(crate::Spread { lock_ms: Some(15.0), ..Default::default() });
        query.invalidate_wait_class(WaitClass::Lock);
        assert_eq!(query.observed_wait_ms(WaitClass::Lock), None);
        assert_eq!(query.measured_wait_ms(WaitClass::Lock), None);
        assert_eq!(query.spread.as_ref().unwrap().lock_ms, None);
        assert_eq!(query.measured_wait_ms(WaitClass::Io), Some(40.0));
    }

    #[test]
    fn signals_grade_both_directions() {
        let high = Signal::new("compiles-per-batch", "Compiles", 31.0, SignalUnit::Percent, SignalScope::SinceStartup)
            .graded("under 10% is healthy", 10.0, 25.0, true);
        assert_eq!(high.status, SignalStatus::Bad);
        let hit = Signal::new("cache-hit", "Cache hits", 99.5, SignalUnit::Percent, SignalScope::SinceStartup).graded(
            "above 99% is healthy",
            99.0,
            95.0,
            false,
        );
        assert_eq!(hit.status, SignalStatus::Good);
        let low = Signal { value: 97.0, ..hit.clone() }.graded("above 99% is healthy", 99.0, 95.0, false);
        assert_eq!(low.status, SignalStatus::Watch);
    }

    // Each category's label and meaning on every engine, word for word: they come from locales/en.json.
    #[test]
    fn categories_say_what_they_hold_in_english() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut out = Vec::new();
        for fixture_owner in roster.engines() {
            let engine = fixture_owner.id();
            for key in [
                "rpc",
                "storage",
                "cpu",
                "workers",
                "io",
                "rows",
                "lock",
                "latch",
                "log",
                "network",
                "parallelism",
                "memory",
                "compilation",
                "other",
            ] {
                let (label, meaning) = crate::waits::category_info_in(key, fixture_owner.spec());
                out.push(format!("{engine:?} {key}: {label} | {meaning}"));
                // Its gist is the meaning's first sentence, word for word as a tile has always said it.
                let first = meaning.find(". ").map_or(meaning.as_str(), |end| &meaning[..=end]);
                assert_eq!(crate::waits::category_gist_in(key, fixture_owner.spec()), first, "{engine:?} {key}");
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
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        assert_eq!(category_key("Network"), "network");
        assert_eq!(category_key("Tran Log IO"), "log");
        assert_eq!(category_key("Log Rate Governor"), "log-governance");
        assert_eq!(category_key("Log Governance"), "log-governance");
        assert_eq!(category_key("LWLock"), "latch");
        assert_eq!(category_key("Table IO"), "rows");
        assert_eq!(category_key("Idle"), "other");
        assert_eq!(
            crate::waits::category_info_in(
                "network",
                crate::test_support::engine(&roster, &crate::engine_ids::POSTGRES).spec()
            )
            .0,
            "Sending results"
        );
    }
}

pub fn bind_wait_sample(read: culprit_model::waits::WaitSample) -> crate::WaitSample {
    let categories = read
        .categories
        .into_iter()
        .map(|row| crate::WaitStat {
            mechanism: row.mechanism,
            category: row.category.map(|class| class.category()).unwrap_or("Other").into(),
            wait_type: row.wait_type,
            wait_ms: row.wait_ms,
            tasks: row.tasks,
        })
        .collect();
    crate::WaitSample {
        engine: read.engine,
        taken_at: read.taken_at,
        seconds: read.seconds,
        method: read.method,
        total_ms: read.total_ms,
        categories,
        signals: read.signals,
        active_sessions: read.active_sessions,
        notes: read.notes,
    }
}
