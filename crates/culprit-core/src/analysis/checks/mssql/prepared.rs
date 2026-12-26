//! Two index-counter checks and two compiler checks each
//! share one projection of the native evidence, only when that family runs.
use std::cell::OnceCell;

use super::super::context::CheckContext;
use super::{compilation_policy, index_workload};
use culprit_model::Result;
use culprit_mssql::{
    catalog::index_operations::contention::{history::IndexPopulation, workload::IndexWorkload},
    pressure_checks::{compilation_policy::CompilationPolicyDiagnosis, compilation_queue::CompilationQueueDiagnosis},
};

#[derive(Default)]
pub(in crate::analysis::checks) struct Inputs<'s> {
    workload: OnceCell<Result<IndexWorkload<'s>>>,
    counters: OnceCell<IndexPopulation<'s>>,
    compilation: OnceCell<(CompilationQueueDiagnosis<'s>, CompilationPolicyDiagnosis<'s>)>,
}

impl<'s> CheckContext<'s> {
    pub(super) fn index_workload(&self) -> Result<&IndexWorkload<'s>> {
        self.mssql
            .workload
            .get_or_init(|| index_workload(self.source.wire(), self.base(), self.source.plans()))
            .as_ref()
            .map_err(Clone::clone)
    }

    pub(super) fn counters(&self) -> &IndexPopulation<'s> {
        self.mssql.counters.get_or_init(|| self.source.wire().index_counters())
    }

    pub(super) fn compilation(&self) -> &(CompilationQueueDiagnosis<'s>, CompilationPolicyDiagnosis<'s>) {
        self.mssql.compilation.get_or_init(|| compilation_policy::bind(self.source, self.scan()))
    }
}
