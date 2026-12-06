//! Client-observed collection work. Native CPU and I/O costs remain separate database measurements.
use super::{
    CollectionDescription, DefinitionPayload, DeliveryProblem, Deserialize, PayloadUnavailable, ReadConnectionWork,
    Result, Serialize, TS,
};
use culprit_protocol::{ReadQueryMetrics, valid_read_templates};
mod mssql;
mod pre_dispatch;
pub use mssql::{
    MssqlQualificationReadWork, MssqlSessionReadInterval, MssqlSessionReadPoint, MssqlSessionReadWork,
    NativeReadOwnerBinding, NativeReadSettlement, NativeReadWorkIssue, NativeReadWorkState,
    NativeSessionIntervalSummary, NativeSessionReadSummary, NativeSessionReadWork, ReadPhaseAccounting,
};
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
#[ts(export)]
#[derive(crate::EngineOwners)]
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
impl From<culprit_read::ClientReadMetrics> for ReadWorkMetrics {
    fn from(metrics: culprit_read::ClientReadMetrics) -> Self {
        Self {
            connection_work: metrics.connection_work,
            active_tasks: metrics.active_tasks,
            untracked_tasks: metrics.untracked_tasks,
            templates: metrics.templates,
            native_session_work: None,
        }
    }
}

impl ReadWorkMetrics {
    pub fn from_mssql_session(
        client: culprit_read::ClientReadMetrics,
        session: Option<culprit_mssql::resources::session_read::SourceSessionWork>,
    ) -> Self {
        Self {
            native_session_work: session.map(|work| Box::new(NativeSessionReadWork::mssql(work.into_unqualified()))),
            ..client.into()
        }
    }

    pub fn has_unconfirmed_work(&self) -> bool {
        self.connection_work.as_ref().is_some_and(|work| work.has_unconfirmed_work())
            || self.active_tasks > 0
            || self.templates.iter().any(|metric| metric.unconfirmed_cancellations > 0)
            || self.native_session_work.as_ref().is_some_and(|work| work.has_unconfirmed_work())
    }
    pub fn summary(&self, source: Option<&CollectionDescription>) -> Result<ReadWorkSummary> {
        if !self.is_valid() {
            return Err(DeliveryProblem::Integrity.error());
        }
        let templates = self
            .templates
            .iter()
            .map(|metric| {
                let mut metric = metric.clone();
                if metric.statement.is_available() {
                    metric.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
                }
                metric
            })
            .collect();
        Ok(ReadWorkSummary {
            connection_work: self.connection_work.clone(),
            active_tasks: self.active_tasks,
            untracked_tasks: self.untracked_tasks,
            templates,
            native_session_work: self
                .native_session_work
                .as_ref()
                .map(|work| work.summary(source).map(Box::new))
                .transpose()?,
        })
    }
    pub fn is_valid(&self) -> bool {
        self.connection_work.as_ref().is_none_or(|work| work.is_valid())
            && self.native_session_work.as_ref().is_none_or(|work| work.is_valid())
            && valid_read_templates(&self.templates)
    }
}

impl ReadWorkSummary {
    /// Display-only curated data. This cannot be converted back into native cost/owner proof.
    pub fn is_valid(&self) -> bool {
        self.connection_work.as_ref().is_none_or(|work| work.is_valid())
            && self.native_session_work.as_ref().is_none_or(|work| work.is_valid())
            && valid_read_templates(&self.templates)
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
