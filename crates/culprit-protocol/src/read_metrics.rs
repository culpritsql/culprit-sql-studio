//! Client-observed work for live and saved reads. Native cost evidence is independent.
use crate::{ReadConnectionWork, ReadQueryMetrics, SourceWorkState, valid_read_templates};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{MeasuredLoad, Result, error::PressureReading, error_detail::DeliveryProblem};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod session_work;

/// Settlement state of a source-session cost measurement, independent of interval availability.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum NativeReadSettlement {
    Pending,
    Quiescent,
    Unconfirmed,
}

/// A settled operation's observed work, charged once to its physical resource group.
/// Missing counters cannot establish a zero-cost read or grant a native approval.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct ReadCost {
    pub statements: u32,
    pub bytes: Option<u64>,
    pub cpu_ms: Option<u64>,
    pub logical_reads: Option<u64>,
}

/// A live admission check can find a shortage even if this read uses none of that resource.
/// These observations never grant admission. Each new read must still check its own load.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ReadLoads {
    pub passed: Vec<MeasuredLoad>,
    pub high: Vec<PressureReading>,
}

impl ReadLoads {
    pub fn passed(passed: Vec<MeasuredLoad>) -> Self {
        Self { passed, high: Vec::new() }
    }

    /// Keep a single result per scope and resource across pages. A high sample on any page
    /// prevents this read from claiming that resource had room throughout.
    pub fn record(&mut self, measured: Self) {
        for high in measured.high {
            let Some(load) = high.load() else { continue };
            self.passed.retain(|low| *low != load);
            if let Some(previous) = self.high.iter_mut().find(|earlier| earlier.load() == Some(load)) {
                *previous = high;
            } else {
                self.high.push(high);
            }
        }
        for low in measured.passed {
            if !self.passed.contains(&low) && !self.high.iter().any(|high| high.load() == Some(low)) {
                self.passed.push(low);
            }
        }
    }

    pub fn is_valid(&self) -> bool {
        let distinct = self.passed.iter().enumerate().all(|(at, load)| !self.passed[..at].contains(load));
        distinct
            && self.high.iter().enumerate().all(|(at, high)| {
                let Some(load) = high.load() else { return false };
                high.is_known()
                    && high.sample_age_seconds.is_some()
                    && high.value.is_some_and(|value| {
                        value.is_finite() && high.limit.map_or(value > 0.0, |limit| value >= limit)
                    })
                    && !self.passed.contains(&load)
                    && self.high[..at].iter().all(|earlier| earlier.load() != Some(load))
            })
    }
}

/// Client observations from the reader. A host can attach independent native session measurements.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct ClientReadMetrics {
    pub connection_work: Option<Box<ReadConnectionWork>>,
    pub active_tasks: u32,
    pub untracked_tasks: u32,
    pub measured_loads: ReadLoads,
    pub templates: Vec<ReadQueryMetrics>,
}
impl ClientReadMetrics {
    pub fn has_unconfirmed_work(&self) -> bool {
        has_unconfirmed_client_work(self.connection_work.as_deref(), self.active_tasks, &self.templates)
    }
    pub fn is_valid(&self) -> bool {
        self.measured_loads.is_valid() && valid_client_work(self.connection_work.as_deref(), &self.templates)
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
            measured_loads: self.measured_loads.clone(),
            templates: restrict_read_templates(&self.templates),
        })
    }
}

fn valid_client_work(connection: Option<&ReadConnectionWork>, templates: &[ReadQueryMetrics]) -> bool {
    connection.is_none_or(ReadConnectionWork::is_valid) && valid_read_templates(templates)
}

fn client_task_count(active_tasks: u32, untracked_tasks: u32, templates: &[ReadQueryMetrics]) -> u64 {
    u64::from(active_tasks)
        + u64::from(untracked_tasks)
        + templates.iter().map(|template| u64::from(template.completed_tasks)).sum::<u64>()
}

fn client_charged_bytes(templates: &[ReadQueryMetrics]) -> Option<u64> {
    templates.iter().try_fold(0u64, |sum, template| sum.checked_add(template.charged_value_bytes.get()))
}

fn client_is_settled(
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
fn client_cost_fits(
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

pub(crate) fn has_unconfirmed_client_work(
    connection: Option<&ReadConnectionWork>,
    active_tasks: u32,
    templates: &[ReadQueryMetrics],
) -> bool {
    connection.is_some_and(ReadConnectionWork::has_unconfirmed_work)
        || active_tasks > 0
        || templates.iter().any(|metric| metric.unconfirmed_cancellations > 0)
}

/// The host binds a native receipt to the authenticated collection and its restricted projection.
pub trait NativeWork {
    type Source;
    type Summary: NativeSummary;

    fn is_valid(&self) -> bool;
    fn has_unconfirmed_work(&self) -> bool;
    fn is_settled(&self) -> bool;
    fn is_unobserved_after_failed_acquisition(&self) -> bool;
    fn summary(&self, source: Option<&Self::Source>) -> Result<Self::Summary>;
}

/// An admitted summary carries no authority to measure, replay or resume a native read.
pub trait NativeSummary {
    fn is_valid(&self) -> bool;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ReadWorkMetrics<Native> {
    /// Capture-route self-observation only; no current database identity or full connectivity population.
    #[serde(deserialize_with = "crate::required_nullable")]
    pub connection_work: Option<Box<ReadConnectionWork>>,
    pub active_tasks: u32,
    pub untracked_tasks: u32,
    pub measured_loads: ReadLoads,
    pub templates: Vec<ReadQueryMetrics>,
    /// Original source-issued native proof stays private in immutable capture/recovery metadata.
    pub native_session_work: Option<Box<Native>>,
}

/// Public allowlist shared by analytical publication and source-overhead reports. Native authority and SQL
/// previews never cross this boundary; exact client counters and an opaque native-proof reference do.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[serde(bound(deserialize = "Summary: Deserialize<'de>"))]
pub struct ReadWorkSummary<Summary> {
    #[serde(deserialize_with = "crate::required_nullable")]
    pub connection_work: Option<Box<ReadConnectionWork>>,
    pub active_tasks: u32,
    pub untracked_tasks: u32,
    pub templates: Vec<ReadQueryMetrics>,
    #[serde(deserialize_with = "crate::required_nullable")]
    pub native_session_work: Option<Box<Summary>>,
}

impl<Native> From<ClientReadMetrics> for ReadWorkMetrics<Native> {
    fn from(metrics: ClientReadMetrics) -> Self {
        Self {
            connection_work: metrics.connection_work,
            active_tasks: metrics.active_tasks,
            untracked_tasks: metrics.untracked_tasks,
            measured_loads: metrics.measured_loads,
            templates: metrics.templates,
            native_session_work: None,
        }
    }
}

impl<Native> ReadWorkMetrics<Native> {
    pub fn task_count(&self) -> u64 {
        client_task_count(self.active_tasks, self.untracked_tasks, &self.templates)
    }
    pub fn charged_bytes(&self) -> Option<u64> {
        client_charged_bytes(&self.templates)
    }
    pub fn client_is_settled(&self) -> bool {
        client_is_settled(self.connection_work.as_deref(), self.active_tasks, self.untracked_tasks, &self.templates)
    }
}

impl<Native: NativeWork> crate::recipes::RecipeAccounting for ReadWorkMetrics<Native> {
    fn settled_within(&self, budget: &crate::CollectionBudget) -> bool {
        self.native_session_work.as_deref().is_none_or(NativeWork::is_settled)
            && client_cost_fits(
                self.connection_work.as_deref(),
                self.active_tasks,
                self.untracked_tasks,
                &self.templates,
                budget,
            )
    }
}

impl<Native: NativeWork> ReadWorkMetrics<Native> {
    /// A complete original roster proves that every fresh acquisition failed before an authenticated
    /// reader was available. The actual source owner must independently confirm quiescence. This proof
    /// neither changes charged source queries nor authorizes deleting any retained native evidence.
    pub fn proves_pre_dispatch_connection_failure(&self, settlement: SourceWorkState) -> bool {
        settlement == SourceWorkState::Quiescent
            && self.is_valid()
            && self.active_tasks == 0
            && self.untracked_tasks == 0
            && self.templates.is_empty()
            && self.connection_work.as_ref().is_some_and(|work| work.proves_failed_acquisitions())
            && self.native_session_work.as_ref().is_none_or(|work| work.is_unobserved_after_failed_acquisition())
    }

    pub fn has_unconfirmed_work(&self) -> bool {
        has_unconfirmed_client_work(self.connection_work.as_deref(), self.active_tasks, &self.templates)
            || self.native_session_work.as_ref().is_some_and(|work| work.has_unconfirmed_work())
    }
    pub fn summary(&self, source: Option<&Native::Source>) -> Result<ReadWorkSummary<Native::Summary>> {
        if !self.is_valid() {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(ReadWorkSummary {
            connection_work: self.connection_work.clone(),
            active_tasks: self.active_tasks,
            untracked_tasks: self.untracked_tasks,
            templates: restrict_read_templates(&self.templates),
            native_session_work: self
                .native_session_work
                .as_ref()
                .map(|work| work.summary(source).map(Box::new))
                .transpose()?,
        })
    }
    pub fn is_valid(&self) -> bool {
        self.measured_loads.is_valid()
            && valid_client_work(self.connection_work.as_deref(), &self.templates)
            && self.native_session_work.as_ref().is_none_or(|work| work.is_valid())
    }
}

impl<Summary: NativeSummary> ReadWorkSummary<Summary> {
    /// Display-only curated data. This cannot be converted back into native cost/owner proof.
    pub fn is_valid(&self) -> bool {
        valid_client_work(self.connection_work.as_deref(), &self.templates)
            && self.native_session_work.as_ref().is_none_or(|work| work.is_valid())
            && self.templates.iter().all(|metric| matches!(metric.statement, DefinitionPayload::Unavailable { .. }))
    }
}
#[cfg(test)]
mod tests;
