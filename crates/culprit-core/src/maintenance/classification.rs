//! A current, source-qualified statement carries a typed maintenance classification derived once at ingress.
//! Generic command labels and redacted SQL text never establish maintenance syntax.
use super::{MaintenanceClassification, MaintenanceClassificationIssue};
use crate::telemetry::ActivityObservation;
pub use culprit_model::MAX_MAINTENANCE_STATEMENT_BYTES;
use culprit_model::StatementMaintenance;

pub fn classify_maintenance_for_grammar(
    _grammar: &crate::dialect::GrammarProfile,
    observation: &ActivityObservation,
) -> MaintenanceClassification {
    use MaintenanceClassification::{Maintenance, OtherStatement, Unresolved};
    use MaintenanceClassificationIssue::*;
    if !observation.is_valid() {
        return Unresolved { reason: InvalidObservation };
    }
    if observation.idle || observation.key.request.is_none() {
        return Unresolved { reason: NoCurrentRequest };
    }
    if observation.statement_identity.is_none() {
        return Unresolved { reason: StatementIdentityUnavailable };
    }
    if !observation.statement.is_available() {
        return Unresolved { reason: StatementUnavailable };
    }
    match observation.statement_maintenance {
        Some(StatementMaintenance::Maintenance { kind }) => Maintenance { kind },
        Some(StatementMaintenance::OtherStatement) => OtherStatement,
        Some(StatementMaintenance::InvalidStatement) => Unresolved { reason: InvalidStatement },
        Some(StatementMaintenance::StatementTooLarge) => Unresolved { reason: StatementTooLarge },
        None => Unresolved { reason: StatementUnavailable },
    }
}

#[cfg(test)]
mod tests;
