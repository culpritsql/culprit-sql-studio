//! Supply the bounds of the retained reply to the shared output accounting.
use super::{
    DerivedDiagnosis, DerivedDiagnosisDescription, MAX_DERIVED_OUTPUT_BYTES, MAX_DERIVED_RECORD_BYTES,
    MAX_DERIVED_ROWS, Result,
};
use serde::Serialize;

pub(super) struct OutputBudget(crate::retained_synthesis::output_budget::OutputBudget);

impl OutputBudget {
    pub fn new(empty: &DerivedDiagnosis) -> Result<Self> {
        // Each of the three recorded counts can gain nine decimal bytes. Coverage can only shorten.
        let count_growth = 3 * (u32::MAX.to_string().len() - 1);
        crate::retained_synthesis::output_budget::OutputBudget::new(
            empty,
            MAX_DERIVED_OUTPUT_BYTES,
            MAX_DERIVED_ROWS,
            MAX_DERIVED_RECORD_BYTES,
            count_growth,
        )
        .map(Self)
    }

    pub fn admit_header_growth(
        &mut self,
        previous: &DerivedDiagnosisDescription,
        current: &DerivedDiagnosisDescription,
    ) -> Result<()> {
        self.0.admit_header_growth(previous, current)
    }

    pub fn admit(&mut self, row: &impl Serialize) -> Result<()> {
        self.0.admit(row)
    }
}
