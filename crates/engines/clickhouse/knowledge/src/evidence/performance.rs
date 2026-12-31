use super::*;
use culprit_model::{GrammarProfile, own_facts::ShareOwn};

/// Distributions and examples belong to the terminal requests in one exact family window.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseQueryResources {
    pub bytes_read: u64,
    pub max_memory_bytes: u64,
    pub total_cpu_us: u64,
    pub cpu_samples: u64,
    pub latency_samples: u64,
    pub p95_ms: Option<f64>,
    /// Population deviation over the same terminal requests as elapsed time and execution count.
    pub stddev_ms: f64,
    /// Sum over all threads, available only when every request recorded its profile.
    pub network_send_us: Option<u64>,
    /// Without compression. `None` in a report from before the read counted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub bytes_written: Option<u64>,
    pub examples: Vec<ClickHouseExecution>,
}

impl ClickHouseQueryResources {
    /// A run that wrote to this table and to no other. The log lists the tables that a query read beside the one it wrote to,
    /// so one table leaves no doubt.
    pub fn run_that_wrote_to(&self, table: &str) -> Option<&ClickHouseExecution> {
        self.examples.iter().find(|run| {
            let mut tables = run.tables.iter().filter(|table| !table.starts_with("_table_function."));
            // An unusual name is quoted there, and nowhere else.
            let is_this_one = tables.next().is_some_and(|only| only.replace('`', "") == table);
            run.written_rows > 0 && is_this_one && tables.next().is_none()
        })
    }

    pub fn cpu_ms(&self, executions: u64) -> Option<f64> {
        (executions > 0 && self.cpu_samples == executions).then_some(self.total_cpu_us as f64 / 1000.0)
    }
    pub(super) fn fits(&self, family: &ClickHouseQueryFamily) -> bool {
        let (Ok(start), Ok(end)) =
            (culprit_model::parse_utc_instant(&family.from), culprit_model::parse_utc_instant(&family.until))
        else {
            return false;
        };
        self.bytes_read == family.bytes_read
            && self.cpu_samples <= family.executions
            && self.latency_samples == family.executions.saturating_sub(family.failures)
            && self.p95_ms.is_some() == (self.latency_samples > 0)
            && self.p95_ms.is_none_or(|v| v.is_finite() && v >= 0.0)
            && self.stddev_ms.is_finite()
            && self.stddev_ms >= 0.0
            && self.examples.len() <= 2
            && self.examples.iter().all(|e| {
                e.is_valid()
                    && e.exception_code == 0
                    && e.family == family.family
                    && e.focus.node == family.node
                    && e.focus.database == family.database
                    && (start.timestamp_micros()..end.timestamp_micros()).contains(&e.focus.ended_us)
                    && e.query_duration_ms <= family.max_ms
                    && e.memory_usage <= self.max_memory_bytes
            })
    }
    pub(super) fn redact_examples(&mut self) {
        for example in &mut self.examples {
            example.redact_for_sharing();
        }
    }
}

impl ShareOwn for ClickHouseQueryResources {
    fn share(&mut self, _: &GrammarProfile) {
        self.redact_examples();
    }
}

impl culprit_model::own_facts::OwnQuery for ClickHouseQueryResources {
    fn compilation_memory(&self) -> Option<culprit_model::resources::CompilationMemory> {
        None
    }
}

pub fn valid_clickhouse_endpoint(label: &str) -> bool {
    (1..=64).contains(&label.len())
        && label.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}
impl ClickHouseExecution {
    pub fn is_valid(&self) -> bool {
        self.tables.len() <= 32
            && self.tables.iter().all(|name| valid_key(name))
            && self.endpoint.as_deref().is_none_or(valid_clickhouse_endpoint)
            && self.focus.is_valid()
            && self.family.parse::<u64>().is_ok()
            && self.client.as_ref().is_none_or(culprit_model::plan::ActivityClient::is_valid)
            && match self.outcome.as_str() {
                "QueryFinish" => self.exception_code == 0,
                "ExceptionBeforeStart" | "ExceptionWhileProcessing" => self.exception_code > 0,
                _ => false,
            }
            && super::validation::valid_profile(&self.profile)
    }

    /// Whether the processor worked on it for at least half of the time that it took. All its threads together count.
    pub(crate) fn used_the_processor(&self) -> bool {
        let spent_us = |event| self.profile.get(event).copied().unwrap_or_default();
        let cpu_us = spent_us("UserTimeMicroseconds").saturating_add(spent_us("SystemTimeMicroseconds"));
        cpu_us > 0 && cpu_us / 1_000 >= self.query_duration_ms / 2
    }
}
