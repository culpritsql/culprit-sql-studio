//! Native statement instrumentation shared by grouped scans and node-local counter captures.
use culprit_model::Counter;
use culprit_protocol::NativeRow;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Copy, Default)]
pub struct Instruments {
    pub storage: bool,
    pub rpc: bool,
}

#[derive(Clone, Copy)]
enum Instrument {
    Statement,
    Rpc,
    Storage,
}

#[derive(Clone, Copy)]
pub struct Metric {
    pub column: &'static str,
    pub milliseconds: bool,
    pub exact_count: bool,
    instrument: Instrument,
}

impl Metric {
    const fn count(column: &'static str, instrument: Instrument) -> Self {
        Self { column, milliseconds: false, exact_count: false, instrument }
    }

    const fn retry(column: &'static str) -> Self {
        Self { column, milliseconds: false, exact_count: true, instrument: Instrument::Statement }
    }

    const fn time(column: &'static str, instrument: Instrument) -> Self {
        Self { column, milliseconds: true, exact_count: false, instrument }
    }

    pub fn enabled(self, instruments: Instruments) -> bool {
        match self.instrument {
            Instrument::Statement => true,
            Instrument::Rpc => instruments.rpc,
            Instrument::Storage => instruments.storage,
        }
    }

    fn exact_count(self, row: &impl NativeRow, instruments: Instruments) -> Option<Counter> {
        if !self.enabled(instruments) {
            return None;
        }
        Counter::parse(row.value(self.column).flatten()?).ok()
    }

    fn value(self, row: &impl NativeRow, instruments: Instruments) -> Option<f64> {
        if !self.enabled(instruments) {
            return None;
        }
        row.value(self.column).flatten()?.trim().parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0)
    }
}

use Instrument::{Rpc, Statement, Storage};

const READ_RPCS: Metric = Metric::count("docdb_read_rpcs", Rpc);
const WRITE_RPCS: Metric = Metric::count("docdb_write_rpcs", Rpc);
const READ_OPS: Metric = Metric::count("docdb_read_operations", Rpc);
const WRITE_OPS: Metric = Metric::count("docdb_write_operations", Rpc);
const WAIT: Metric = Metric::time("docdb_wait_time", Rpc);
const CATALOG_WAIT: Metric = Metric::time("catalog_wait_time", Rpc);
const SCANNED: Metric = Metric::count("docdb_rows_scanned", Statement);
const RETURNED: Metric = Metric::count("docdb_rows_returned", Statement);
const OBSOLETE: Metric = Metric::count("docdb_obsolete_rows_scanned", Storage);
const SEEKS: Metric = Metric::count("docdb_seeks", Storage);
const NEXTS: Metric = Metric::count("docdb_nexts", Storage);
const PREVS: Metric = Metric::count("docdb_prevs", Storage);
const READ_TIME: Metric = Metric::time("docdb_read_time", Storage);
const WRITE_TIME: Metric = Metric::time("docdb_write_time", Storage);
const RETRIES: Metric = Metric::retry("total_retries");
const CONFLICTS: Metric = Metric::retry("conflict_retries");
const RESTARTS: Metric = Metric::retry("read_restart_retries");

pub const METRICS: &[Metric] = &[
    READ_RPCS,
    WRITE_RPCS,
    READ_OPS,
    WRITE_OPS,
    WAIT,
    CATALOG_WAIT,
    SCANNED,
    RETURNED,
    OBSOLETE,
    SEEKS,
    NEXTS,
    PREVS,
    READ_TIME,
    WRITE_TIME,
    RETRIES,
    CONFLICTS,
    RESTARTS,
];

impl Instruments {
    pub fn measurements(self, row: &impl NativeRow) -> DocdbStatementMetrics {
        DocdbStatementMetrics {
            read_requests: READ_RPCS.value(row, self),
            write_requests: WRITE_RPCS.value(row, self),
            read_operations: READ_OPS.value(row, self),
            write_operations: WRITE_OPS.value(row, self),
            wait_ms: WAIT.value(row, self),
            catalog_ms: CATALOG_WAIT.value(row, self),
            rows_scanned: SCANNED.value(row, self),
            rows_returned: RETURNED.value(row, self),
            obsolete_rows_scanned: OBSOLETE.value(row, self),
            seeks: SEEKS.value(row, self),
            nexts: NEXTS.value(row, self),
            prevs: PREVS.value(row, self),
            read_ms: READ_TIME.value(row, self),
            write_ms: WRITE_TIME.value(row, self),
            retries: RETRIES.exact_count(row, self),
            conflict_retries: CONFLICTS.exact_count(row, self),
            read_restarts: RESTARTS.exact_count(row, self),
        }
    }
}

/// Native DocDB work; requests, operations and storage rows are different from PostgreSQL pages or SQL result rows.
/// Timings can overlap and must not be turned into exclusive shares of execution time.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[engine_owners(fixed = culprit_yugabyte_portable::ID)]
pub struct DocdbStatementMetrics {
    pub read_requests: Option<f64>,
    pub write_requests: Option<f64>,
    pub read_operations: Option<f64>,
    pub write_operations: Option<f64>,
    pub rows_scanned: Option<f64>,
    pub rows_returned: Option<f64>,
    pub read_ms: Option<f64>,
    pub write_ms: Option<f64>,
    pub wait_ms: Option<f64>,
    pub catalog_ms: Option<f64>,
    pub retries: Option<culprit_model::Counter>,
    pub conflict_retries: Option<culprit_model::Counter>,
    pub read_restarts: Option<culprit_model::Counter>,
    pub obsolete_rows_scanned: Option<f64>,
    pub seeks: Option<f64>,
    pub nexts: Option<f64>,
    pub prevs: Option<f64>,
}
