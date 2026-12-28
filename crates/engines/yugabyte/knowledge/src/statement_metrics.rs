//! Native statement instrumentation shared by grouped scans and node-local counter captures.
use crate::{retries::StatementRetryCounts, row::Columns, statements};
use culprit_model::{
    GrammarProfile, MeasurementScope, NativeQueryIdentity, Result, SharedResourceIdentity,
    own_facts::ShareOwn,
    redact::public,
    runtime_measurement::{RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
};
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

    pub(crate) fn point_key(self) -> RuntimeMetricKey {
        RuntimeMetricKey::Native(format!("ysql.{}", self.column))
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

pub(crate) fn retry_counts(row: &Columns<'_>) -> Result<StatementRetryCounts> {
    StatementRetryCounts::from_native(
        row.value(RETRIES.column)?,
        row.value(CONFLICTS.column)?,
        row.value(RESTARTS.column)?,
    )
}

/// Interpret only an original node-local point using the same metric declarations as the capture.
pub(crate) fn statement_retries(point: &culprit_protocol::StatementPoint<'_>) -> Option<StatementRetryCounts> {
    let sample = point.sample();
    if point.source().as_str() != statements::SOURCE
        || sample.scope != MeasurementScope::Node
        || sample.member.as_ref()? != &statements::counter_member(&sample.identity)?
    {
        return None;
    }
    let count = |metric: Metric| {
        let key = metric.point_key();
        let point =
            sample.totals.iter().find(|counter| counter.key == key && counter.unit == RuntimeMetricUnit::Count)?;
        point.total.integer().map(culprit_model::Counter::new)
    };
    StatementRetryCounts { total: count(RETRIES), conflicts: count(CONFLICTS), read_restarts: count(RESTARTS) }
        .recorded()
}

impl Instruments {
    pub fn measurements(self, row: &impl NativeRow) -> Result<DocdbStatementMetrics> {
        let retries = retry_counts(&Columns(row))?;
        Ok(DocdbStatementMetrics {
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
            retries: retries.total,
            conflict_retries: retries.conflicts,
            read_restarts: retries.read_restarts,
        })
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

/// Counts and times.
impl ShareOwn for DocdbStatementMetrics {
    fn share(&mut self, _: &GrammarProfile) {
        let Self {
            read_requests,
            write_requests,
            read_operations,
            write_operations,
            rows_scanned,
            rows_returned,
            read_ms,
            write_ms,
            wait_ms,
            catalog_ms,
            retries,
            conflict_retries,
            read_restarts,
            obsolete_rows_scanned,
            seeks,
            nexts,
            prevs,
        } = self;
        public((read_requests, write_requests, read_operations, write_operations, rows_scanned, rows_returned));
        public((read_ms, write_ms, wait_ms, catalog_ms, retries, conflict_retries, read_restarts));
        public((obsolete_rows_scanned, seeks, nexts, prevs));
    }
}

impl culprit_model::own_facts::OwnQuery for DocdbStatementMetrics {
    fn compilation_memory(&self) -> Option<culprit_model::resources::CompilationMemory> {
        None
    }
}

impl DocdbStatementMetrics {
    /// `None` if the node counted none of it for this statement.
    pub(crate) fn from_totals(totals: &[StatementCounter]) -> Option<Self> {
        let total = |metric: Metric| {
            let key = metric.point_key();
            totals.iter().find(|counter| counter.key == key).map(|counter| &counter.total)
        };
        let number = |metric: Metric| total(metric)?.exact_real();
        let count = |metric: Metric| total(metric)?.integer().map(culprit_model::Counter::new);
        let metrics = Self {
            read_requests: number(READ_RPCS),
            write_requests: number(WRITE_RPCS),
            read_operations: number(READ_OPS),
            write_operations: number(WRITE_OPS),
            rows_scanned: number(SCANNED),
            rows_returned: number(RETURNED),
            read_ms: number(READ_TIME),
            write_ms: number(WRITE_TIME),
            wait_ms: number(WAIT),
            catalog_ms: number(CATALOG_WAIT),
            retries: count(RETRIES),
            conflict_retries: count(CONFLICTS),
            read_restarts: count(RESTARTS),
            obsolete_rows_scanned: number(OBSOLETE),
            seeks: number(SEEKS),
            nexts: number(NEXTS),
            prevs: number(PREVS),
        };
        (metrics != Self::default()).then_some(metrics)
    }

    /// A subset such as conflict retries cannot establish the total for this query.
    pub(crate) fn counts_retries(&self, query_id: &str, identity: &NativeQueryIdentity) -> bool {
        self.query_retries(query_id, identity).is_some_and(|(_, counts)| counts.total.is_some())
    }

    pub fn query_retries(
        &self,
        query_id: &str,
        identity: &NativeQueryIdentity,
    ) -> Option<(SharedResourceIdentity, StatementRetryCounts)> {
        if query_id != identity.query_id {
            return None;
        }
        let member = statements::counter_member(identity)?;
        let counts = StatementRetryCounts {
            total: self.retries,
            conflicts: self.conflict_retries,
            read_restarts: self.read_restarts,
        };
        Some((member, counts.recorded()?))
    }
}
