//! Native response limits and retained report limits are independent: shared payloads can recur in many reports.
use crate::{scan::serialized_size, scan_workload::Workload};
use culprit_model::Result;

const MAX_RETAINED_WORKLOAD_BYTES: usize = 64 * 1024 * 1024;

pub(super) struct WorkloadBudget {
    remaining: usize,
    exhausted: bool,
}
impl Default for WorkloadBudget {
    fn default() -> Self {
        Self { remaining: MAX_RETAINED_WORKLOAD_BYTES, exhausted: false }
    }
}
impl WorkloadBudget {
    pub(super) fn exhausted(&self) -> bool {
        self.exhausted
    }
    pub(super) fn retain(
        &mut self,
        workload: &Workload,
        statements: &std::collections::HashMap<String, crate::query_store::reads::statement::CompilationStatement>,
    ) -> Result<()> {
        match serialized_size(&(workload, statements), self.remaining) {
            Ok(bytes) => {
                self.remaining -= bytes;
                Ok(())
            }
            Err(error) => {
                self.exhausted = true;
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests;
