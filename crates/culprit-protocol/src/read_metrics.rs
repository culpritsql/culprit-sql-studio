//! Client-observed work for live and saved reads. Native cost evidence is independent.
use crate::{ReadConnectionWork, ReadQueryMetrics, valid_read_templates};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
/// Client observations from the reader. A host can attach independent native session measurements.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct ClientReadMetrics {
    pub connection_work: Option<Box<ReadConnectionWork>>,
    pub active_tasks: u32,
    pub untracked_tasks: u32,
    pub templates: Vec<ReadQueryMetrics>,
}
impl ClientReadMetrics {
    pub fn has_unconfirmed_work(&self) -> bool {
        has_unconfirmed_client_work(self.connection_work.as_deref(), self.active_tasks, &self.templates)
    }
    pub fn is_valid(&self) -> bool {
        valid_client_work(self.connection_work.as_deref(), &self.templates)
    }
    pub fn task_count(&self) -> u64 {
        client_task_count(self.active_tasks, self.untracked_tasks, &self.templates)
    }
    pub fn charged_bytes(&self) -> Option<u64> {
        client_charged_bytes(&self.templates)
    }
    pub fn is_settled(&self) -> bool {
        client_is_settled(self.connection_work.as_deref(), self.active_tasks, self.untracked_tasks, &self.templates)
    }
    pub fn restricted(&self) -> culprit_model::Result<Self> {
        if !self.is_valid() {
            return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
        }
        Ok(Self {
            connection_work: self.connection_work.clone(),
            active_tasks: self.active_tasks,
            untracked_tasks: self.untracked_tasks,
            templates: restrict_read_templates(&self.templates),
        })
    }
}

pub fn valid_client_work(connection: Option<&ReadConnectionWork>, templates: &[ReadQueryMetrics]) -> bool {
    connection.is_none_or(ReadConnectionWork::is_valid) && valid_read_templates(templates)
}

pub fn client_task_count(active_tasks: u32, untracked_tasks: u32, templates: &[ReadQueryMetrics]) -> u64 {
    u64::from(active_tasks)
        + u64::from(untracked_tasks)
        + templates.iter().map(|template| u64::from(template.completed_tasks)).sum::<u64>()
}

pub fn client_charged_bytes(templates: &[ReadQueryMetrics]) -> Option<u64> {
    templates.iter().try_fold(0u64, |sum, template| sum.checked_add(template.charged_value_bytes.parse().ok()?))
}

pub fn client_is_settled(
    connection: Option<&ReadConnectionWork>,
    active_tasks: u32,
    untracked_tasks: u32,
    templates: &[ReadQueryMetrics],
) -> bool {
    active_tasks == 0
        && untracked_tasks == 0
        && !has_unconfirmed_client_work(connection, active_tasks, templates)
        && templates.iter().all(|template| template.failures == 0)
}

/// A cost receipt must describe real, finished work. Native settlement is checked by its owner.
pub fn client_cost_fits(
    connection: Option<&ReadConnectionWork>,
    active_tasks: u32,
    untracked_tasks: u32,
    templates: &[ReadQueryMetrics],
    budget: &crate::CollectionBudget,
) -> bool {
    budget.validate().is_ok()
        && valid_client_work(connection, templates)
        && client_is_settled(connection, active_tasks, untracked_tasks, templates)
        && !templates.is_empty()
        && templates.iter().all(|metric| metric.completed_tasks > 0)
        && client_task_count(active_tasks, untracked_tasks, templates) <= u64::from(budget.max_queries)
        && client_charged_bytes(templates).is_some_and(|bytes| bytes <= u64::from(budget.total_bytes))
}

pub fn restrict_read_templates(templates: &[ReadQueryMetrics]) -> Vec<ReadQueryMetrics> {
    templates
        .iter()
        .map(|metric| {
            let mut metric = metric.clone();
            if metric.statement.is_available() {
                metric.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
            }
            metric
        })
        .collect()
}

pub fn has_unconfirmed_client_work(
    connection: Option<&ReadConnectionWork>,
    active_tasks: u32,
    templates: &[ReadQueryMetrics],
) -> bool {
    connection.is_some_and(ReadConnectionWork::has_unconfirmed_work)
        || active_tasks > 0
        || templates.iter().any(|metric| metric.unconfirmed_cancellations > 0)
}

#[cfg(test)]
mod tests;
