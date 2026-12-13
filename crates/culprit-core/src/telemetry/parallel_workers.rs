impl From<culprit_model::workload::ParallelWorkerCounts> for crate::QueryCosts {
    fn from(workers: culprit_model::workload::ParallelWorkerCounts) -> Self {
        Self { base: workers.into(), ..Default::default() }
    }
}
