// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_postgres_knowledge::parallel_workers::{
    PG_WORKERS_LAUNCHED, PG_WORKERS_REQUESTED, ParallelWorkerCounts,
};

impl From<culprit_model::workload::ParallelWorkerCounts> for crate::QueryCosts {
    fn from(workers: culprit_model::workload::ParallelWorkerCounts) -> Self {
        Self { parallel_workers: Some(workers.into()), ..Default::default() }
    }
}
