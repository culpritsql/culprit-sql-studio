use super::*;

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
    pub examples: Vec<ClickHouseExecution>,
}

impl ClickHouseQueryResources {
    pub fn cpu_ms(&self, executions: u64) -> Option<f64> {
        (executions > 0 && self.cpu_samples == executions).then_some(self.total_cpu_us as f64 / 1000.0)
    }
    pub(super) fn fits(&self, family: &ClickHouseQueryFamily) -> bool {
        let (Ok(start), Ok(end)) =
            (DateTime::parse_from_rfc3339(&family.from), DateTime::parse_from_rfc3339(&family.until))
        else {
            return false;
        };
        self.bytes_read == family.bytes_read
            && self.cpu_samples <= family.executions
            && self.latency_samples == family.executions.saturating_sub(family.failures)
            && self.p95_ms.is_some() == (self.latency_samples > 0)
            && self.p95_ms.is_none_or(|v| v.is_finite() && v >= 0.0)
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
    pub fn redact_examples(&mut self, lookup: &culprit_model::StampLookup<'_>) {
        for example in &mut self.examples {
            example.endpoint = None;
            example.focus.node = lookup.mask(culprit_model::SensitiveKind::Node, &example.focus.node);
            example.focus.query_id = lookup.mask(culprit_model::SensitiveKind::QueryId, &example.focus.query_id);
        }
    }

    pub fn visit_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str)) {
        for example in &self.examples {
            visit(culprit_model::SensitiveKind::Node, &example.focus.node);
            visit(culprit_model::SensitiveKind::QueryId, &example.focus.query_id);
        }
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
            && match self.outcome.as_str() {
                "QueryFinish" => self.exception_code == 0,
                "ExceptionBeforeStart" | "ExceptionWhileProcessing" => self.exception_code > 0,
                _ => false,
            }
            && super::validation::valid_profile(&self.profile)
    }
}
