//! A derived diagnosis always carries its complete retained DTO within the native record budget.
use super::{Diagnosis, ReadCell};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error, plan::digest};
use culprit_protocol::derived_diagnosis::MAX_DERIVED_RECORD_BYTES;
use serde_json::Value;

impl Diagnosis {
    pub const RETAINED: &'static str = "retained";
    /// Digest the same canonical JSON value the warehouse receives, including all
    /// retained fields. The smaller inline native-detail limit does not apply here.
    pub fn detail_digest(details: &Value) -> Result<Value> {
        let bytes = serde_json::to_vec(details).map_err(|_| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_preparation.derived_detail_serialize")
        })?;
        if bytes.len() > MAX_DERIVED_RECORD_BYTES {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(Value::String(digest(&bytes)))
    }
}

impl<'row> Diagnosis<ReadCell<'row>> {
    pub fn retained_details(&self) -> Result<&'row Value> {
        if self.detail_state.text()? != Diagnosis::RETAINED {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        self.details.value()
    }
}

#[cfg(test)]
mod tests {
    use super::{Diagnosis, MAX_DERIVED_RECORD_BYTES};
    use serde_json::json;
    #[test]
    fn full_detail_limit_counts_serialized_bytes_including_the_container() {
        let overhead = serde_json::to_vec(&json!({"summary": ""})).unwrap().len();
        let summary = "x".repeat(MAX_DERIVED_RECORD_BYTES - overhead);
        assert!(Diagnosis::detail_digest(&json!({"summary": summary})).is_ok());
        assert!(Diagnosis::detail_digest(&json!({"summary": format!("{summary}x")})).is_err());
    }
}
