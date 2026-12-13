//! Bound reports over authenticated captures before any prefix can be published as a complete result.
use culprit_model::{
    Result,
    error_detail::DeliveryProblem,
    locate_error,
    plan::{JsonSizeError, json_size},
};
use serde::Serialize;

pub const MAX_RETAINED_ANALYSIS_BYTES: usize = 256 * 1024 * 1024;

/// The header already contains the empty array. All rows and exactly one comma
/// between adjacent rows consume the remainder of this same serialized budget.
pub struct AnalysisBudget {
    remaining: usize,
}

impl AnalysisBudget {
    pub fn for_capture(envelope: &impl Serialize, limit: usize) -> Result<Self> {
        let header = output_bytes(envelope, limit)?;
        Ok(Self { remaining: limit - header })
    }

    pub fn for_populations() -> Self {
        Self { remaining: MAX_RETAINED_ANALYSIS_BYTES - b"[]".len() }
    }

    pub fn collect<Row: Serialize>(mut self, rows: impl IntoIterator<Item = Result<Row>>) -> Result<Vec<Row>> {
        let mut results = Vec::new();
        for row in rows {
            let row = row?;
            let available = self
                .remaining
                .checked_sub(usize::from(!results.is_empty()))
                .ok_or_else(|| output_size_error(JsonSizeError::LimitExceeded))?;
            self.remaining = available - output_bytes(&row, available)?;
            results.push(row);
        }
        Ok(results)
    }
}

pub fn output_bytes(value: &impl Serialize, limit: usize) -> Result<usize> {
    json_size(value, limit).map_err(output_size_error)
}

fn output_size_error(error: JsonSizeError) -> culprit_model::error::Error {
    match error {
        JsonSizeError::LimitExceeded => DeliveryProblem::Capacity
            .error()
            .with_hint(culprit_model::t!("engine.collected_analysis.output_limit_hint")),
        JsonSizeError::Serialization => locate_error!(DeliveryProblem::Integrity.error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oversized_reports_stop_before_preparing_another_population() {
        let header: [u8; 0] = [];
        let budget = AnalysisBudget::for_capture(&header, 3).unwrap();
        let rows = [Ok(0u8), Ok(1)]
            .into_iter()
            .chain(std::iter::once_with(|| panic!("the second population already exceeded the capture budget")));
        let error = budget.collect(rows).unwrap_err();
        assert_eq!(error.code, DeliveryProblem::Capacity.error().code);
        assert!(error.hint.is_some());
    }
}
