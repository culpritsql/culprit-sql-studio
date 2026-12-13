//! Typed access to PostgreSQL interval evidence for callers inspecting its native counters.
use super::PostgresErrorFrame;
use crate::telemetry::{
    CounterIncidentFrame, DiagnosticOriginalCondition, DiagnosticOriginalEvidence, DiagnosticSignal, ProviderIncident,
};
use culprit_model::error::Result;
use culprit_postgres_knowledge::diagnostic_incident::PostgresDiagnosticIncident;
use culprit_postgres_knowledge::replication_errors::PostgresErrorInterval;

impl DiagnosticOriginalEvidence {
    pub fn with_postgres_error_history(mut self, before: Option<&PostgresErrorFrame>) -> Result<Self> {
        if let Some((current, before)) = self.postgres_error_frame().zip(before) {
            self.add_counter_incidents(current.changes_since(before)?.into_iter().map(ProviderIncident::from))?;
        }
        Ok(self)
    }
    pub fn postgres_error_frame(&self) -> Option<&PostgresErrorFrame> {
        match self.counter_frame()? {
            CounterIncidentFrame::Postgres(frame) => Some(frame),
            _ => None,
        }
    }
}

impl DiagnosticSignal {
    pub fn postgres_error_interval(&self) -> Option<&PostgresErrorInterval> {
        match self {
            Self::OriginalObservation { condition, .. } => condition.postgres_error_interval(),
            _ => None,
        }
    }
}

impl DiagnosticOriginalCondition {
    pub fn postgres_error_interval(&self) -> Option<&PostgresErrorInterval> {
        match self {
            Self::Provider {
                incident: ProviderIncident::Postgres(PostgresDiagnosticIncident::PostgresReplicationErrors { interval }),
            } => Some(interval),
            _ => None,
        }
    }
}
