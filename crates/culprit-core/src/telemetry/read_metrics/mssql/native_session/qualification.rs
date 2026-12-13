//! Paid qualification phases. Ordinary source evidence carries no such auxiliary work.
#[cfg(test)]
export_bindings!(ReadPhaseAccounting, MssqlQualificationReadWork,);

use super::MssqlSessionReadWork;
use crate::telemetry::ReadWorkMetrics;
#[cfg(test)]
use culprit_mssql::resources::session_read::NativeReadSettlement;
use culprit_mssql::resources::session_read::qualification::{
    AccountingView, PhaseView, covers_source_window, valid_phase_accounting, valid_qualification_accounting,
};
use culprit_protocol::CollectionBudget;
use culprit_protocol::read_metrics::NativeWork;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub struct ReadPhaseAccounting {
    pub queries: u32,
    /// Original template hashes and counters; preview availability grants no native authority.
    pub metrics: Box<ReadWorkMetrics>,
    /// Actual connection SET batches, distinct from reader queries and unavailable native setup CPU/I/O.
    pub session_setup: Box<ReadWorkMetrics>,
}
impl ReadPhaseAccounting {
    pub fn is_valid(&self) -> bool {
        valid_phase_accounting(
            self.queries,
            unnested(&self.metrics),
            self.session_setup.native_session_work.is_none(),
            self.metrics.is_valid(),
            self.session_setup.is_valid(),
            tasks(&self.metrics),
        )
    }
    fn view(&self) -> PhaseView<'_> {
        PhaseView {
            queries: self.queries,
            valid: self.is_valid(),
            metrics: accounting_view(&self.metrics),
            setup: accounting_view(&self.session_setup),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub struct MssqlQualificationReadWork {
    /// One parent allowance and absolute lifetime covered preparation, both connections and source work.
    pub aggregate_budget: CollectionBudget,
    pub preparation: ReadPhaseAccounting,
    pub observer: ReadPhaseAccounting,
}
impl MssqlQualificationReadWork {
    pub fn is_valid(&self) -> bool {
        valid_qualification_accounting(&self.aggregate_budget, self.preparation.is_valid(), self.observer.is_valid())
    }
    /// Numerical-window admission only. This supplies neither grant nor active-cancellation certification.
    pub fn covers_source(&self, source: &ReadWorkMetrics, queries: u32) -> bool {
        covers_source_window(
            &self.aggregate_budget,
            self.is_valid(),
            &self.preparation.view(),
            &self.observer.view(),
            &accounting_view(source),
            queries,
        )
    }

    /// True when both qualification phases are structurally valid, settled without issues, and the observer settled quiescent.
    pub(super) fn phases_settled(&self) -> bool {
        self.is_valid()
            && settled(&self.preparation.metrics)
            && settled(&self.preparation.session_setup)
            && native(&self.preparation.metrics).is_none_or(|work| work.issue.is_none())
            && settled(&self.observer.metrics)
            && settled(&self.observer.session_setup)
            && native(&self.observer.metrics).is_some_and(|work| {
                work.settlement == culprit_mssql::resources::session_read::NativeReadSettlement::Quiescent
                    && work.issue.is_none()
            })
    }
}
fn accounting_view(metrics: &ReadWorkMetrics) -> AccountingView<'_> {
    let work = native(metrics);
    AccountingView {
        valid: metrics.is_valid(),
        settled: settled(metrics),
        tasks: tasks(metrics),
        bytes: bytes(metrics),
        settlement: work.map(|work| work.settlement),
        issue: work.and_then(|work| work.issue),
        interval: work.and_then(|work| work.interval.as_deref()),
    }
}
fn native(metrics: &ReadWorkMetrics) -> Option<&MssqlSessionReadWork> {
    metrics.native_session_work.as_deref()?.as_mssql()
}
fn unnested(metrics: &ReadWorkMetrics) -> bool {
    native(metrics).is_none_or(|work| work.qualification_work.is_none())
}
fn tasks(metrics: &ReadWorkMetrics) -> u64 {
    culprit_protocol::read_metrics::client_task_count(metrics.active_tasks, metrics.untracked_tasks, &metrics.templates)
}
fn bytes(metrics: &ReadWorkMetrics) -> Option<u64> {
    culprit_protocol::read_metrics::client_charged_bytes(&metrics.templates)
}
fn settled(metrics: &ReadWorkMetrics) -> bool {
    culprit_protocol::read_metrics::client_is_settled(
        metrics.connection_work.as_deref(),
        metrics.active_tasks,
        metrics.untracked_tasks,
        &metrics.templates,
    ) && !metrics.native_session_work.as_ref().is_some_and(|work| work.has_unconfirmed_work())
        && native(metrics).is_none_or(|work| work.issue.is_none())
}

#[cfg(test)]
mod tests;
