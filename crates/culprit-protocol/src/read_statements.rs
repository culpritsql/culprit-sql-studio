//! Bounded client statement observations recorded during a read.
use crate::CollectionStop;
use culprit_model::{plan::DefinitionPayload, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_READ_TEMPLATES: usize = 32;
pub const MAX_READ_TEMPLATE_TEXT_BYTES: usize = 8 * 1024;
pub const MAX_READ_TEMPLATE_PREVIEW_BYTES: usize = 64 * 1024;
/// Original requests to stop owned native work. These counts never establish native shutdown.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ReadStopCount {
    pub reason: CollectionStop,
    pub tasks: u32,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ReadQueryMetrics {
    pub template_id: String,
    pub statement: DefinitionPayload,
    pub completed_tasks: u32,
    pub failures: u32,
    pub timeouts: u32,
    pub cancellations: u32,
    pub unconfirmed_cancellations: u32,
    /// At most one original owner request per failed task; native errors without a known request stay absent.
    pub stop_causes: Vec<ReadStopCount>,
    pub rows_decoded: String,
    /// Decoded values charged by the reader, not bytes read from disk or the network.
    pub charged_value_bytes: String,
    /// Includes transport and decoding after connection acquisition; it does not measure database CPU.
    pub client_elapsed_ms: f64,
}
impl ReadQueryMetrics {
    fn valid_stop_causes(&self) -> bool {
        let mut total = 0u64;
        self.stop_causes.iter().enumerate().all(|(index, cause)| {
            total += u64::from(cause.tasks);
            cause.reason.is_stop_request()
                && cause.tasks > 0
                && !self.stop_causes[..index].iter().any(|before| before.reason == cause.reason)
                && total <= u64::from(self.failures)
                && match cause.reason {
                    CollectionStop::TimedOut => cause.tasks <= self.timeouts,
                    CollectionStop::Cancelled => cause.tasks <= self.cancellations,
                    _ => true,
                }
        })
    }
}

pub fn valid_read_templates(templates: &[ReadQueryMetrics]) -> bool {
    let mut ids = std::collections::BTreeSet::new();
    let mut preview_bytes = 0usize;
    let count = |value: &str| {
        !value.is_empty()
            && value.len() <= 20
            && value.bytes().all(|byte| byte.is_ascii_digit())
            && value.parse::<u64>().is_ok()
    };
    templates.len() <= MAX_READ_TEMPLATES
        && templates.iter().all(|metric| {
            let text_bounded = match &metric.statement {
                DefinitionPayload::Available { text, .. } => text.len() <= MAX_READ_TEMPLATE_TEXT_BYTES,
                DefinitionPayload::Unavailable { .. } => true,
            };
            if !text_bounded {
                return false;
            }
            let Ok(size) = culprit_model::serialization::json_size(
                &metric.statement,
                MAX_READ_TEMPLATE_PREVIEW_BYTES - preview_bytes,
            ) else {
                return false;
            };
            preview_bytes += size;
            valid_digest(&metric.template_id)
                && ids.insert(&metric.template_id)
                && metric.statement.is_valid()
                && metric.client_elapsed_ms.is_finite()
                && metric.client_elapsed_ms >= 0.0
                && metric.failures <= metric.completed_tasks
                && metric.timeouts <= metric.failures
                && metric.cancellations <= metric.failures
                && metric.unconfirmed_cancellations <= metric.failures
                && metric.valid_stop_causes()
                && count(&metric.rows_decoded)
                && count(&metric.charged_value_bytes)
        })
}
