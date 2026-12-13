//! Client-observed collection work. Native CPU and I/O costs remain separate database measurements.
#[cfg(test)]
export_bindings!(ReadWorkMetrics, ReadWorkSummary,);

use super::{CollectionDescription, Deserialize, Result, Serialize, TS};
use culprit_model::{error_detail::DeliveryProblem, plan::DefinitionPayload};
use culprit_protocol::ReadConnectionWork;
use culprit_protocol::ReadQueryMetrics;
mod mssql;
mod pre_dispatch;
use culprit_mssql::resources::session_read::NativeSessionReadSummary;
pub use mssql::{MssqlQualificationReadWork, MssqlSessionReadWork, NativeSessionReadWork, ReadPhaseAccounting};
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub struct ReadWorkMetrics {
    /// Capture-route self-observation only; no current database identity or full connectivity population.
    #[serde(deserialize_with = "required_connection_work")]
    pub connection_work: Option<Box<ReadConnectionWork>>,
    pub active_tasks: u32,
    pub untracked_tasks: u32,
    pub templates: Vec<ReadQueryMetrics>,
    /// Original source-issued native proof stays private in immutable capture/recovery metadata.
    pub native_session_work: Option<Box<NativeSessionReadWork>>,
}

/// Public allowlist shared by analytical publication and source-overhead reports. Native authority and SQL
/// previews never cross this boundary; exact client counters and an opaque native-proof reference do.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct ReadWorkSummary {
    #[serde(deserialize_with = "required_summary_field")]
    pub connection_work: Option<Box<ReadConnectionWork>>,
    pub active_tasks: u32,
    pub untracked_tasks: u32,
    pub templates: Vec<ReadQueryMetrics>,
    #[serde(deserialize_with = "required_summary_field")]
    pub native_session_work: Option<Box<NativeSessionReadSummary>>,
}
fn required_connection_work<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> std::result::Result<Option<Box<ReadConnectionWork>>, D::Error> {
    Option::<Box<ReadConnectionWork>>::deserialize(reader)
}
impl From<culprit_protocol::read_metrics::ClientReadMetrics> for ReadWorkMetrics {
    fn from(metrics: culprit_protocol::read_metrics::ClientReadMetrics) -> Self {
        Self {
            connection_work: metrics.connection_work,
            active_tasks: metrics.active_tasks,
            untracked_tasks: metrics.untracked_tasks,
            templates: metrics.templates,
            native_session_work: None,
        }
    }
}

impl culprit_protocol::recipes::RecipeAccounting for ReadWorkMetrics {
    fn settled_within(&self, budget: &culprit_protocol::CollectionBudget) -> bool {
        self.native_session_work.as_deref().is_none_or(NativeSessionReadWork::is_settled)
            && culprit_protocol::read_metrics::client_cost_fits(
                self.connection_work.as_deref(),
                self.active_tasks,
                self.untracked_tasks,
                &self.templates,
                budget,
            )
    }
}

impl ReadWorkMetrics {
    pub fn from_mssql_session(
        client: culprit_protocol::read_metrics::ClientReadMetrics,
        session: Option<culprit_mssql::resources::session_read::SourceSessionWork>,
    ) -> Self {
        Self {
            native_session_work: session.map(|work| Box::new(NativeSessionReadWork::mssql(work.into_unqualified()))),
            ..client.into()
        }
    }

    pub fn has_unconfirmed_work(&self) -> bool {
        culprit_protocol::read_metrics::has_unconfirmed_client_work(
            self.connection_work.as_deref(),
            self.active_tasks,
            &self.templates,
        ) || self.native_session_work.as_ref().is_some_and(|work| work.has_unconfirmed_work())
    }
    pub fn summary(&self, source: Option<&CollectionDescription>) -> Result<ReadWorkSummary> {
        if !self.is_valid() {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(ReadWorkSummary {
            connection_work: self.connection_work.clone(),
            active_tasks: self.active_tasks,
            untracked_tasks: self.untracked_tasks,
            templates: culprit_protocol::read_metrics::restrict_read_templates(&self.templates),
            native_session_work: self
                .native_session_work
                .as_ref()
                .map(|work| work.summary(source).map(Box::new))
                .transpose()?,
        })
    }
    pub fn is_valid(&self) -> bool {
        culprit_protocol::read_metrics::valid_client_work(self.connection_work.as_deref(), &self.templates)
            && self.native_session_work.as_ref().is_none_or(|work| work.is_valid())
    }
}

impl ReadWorkSummary {
    /// Display-only curated data. This cannot be converted back into native cost/owner proof.
    pub fn is_valid(&self) -> bool {
        culprit_protocol::read_metrics::valid_client_work(self.connection_work.as_deref(), &self.templates)
            && self.native_session_work.as_ref().is_none_or(|work| work.is_valid())
            && self.templates.iter().all(|metric| matches!(metric.statement, DefinitionPayload::Unavailable { .. }))
    }
}
fn required_summary_field<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    reader: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::<T>::deserialize(reader)
}

#[cfg(test)]
mod tests;
