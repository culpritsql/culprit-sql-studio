//! Compare a scan with the independently captured collection target.
use crate::telemetry::DatabaseIdentityExt;
use culprit_protocol::CollectionTarget;

impl crate::SnapshotDraft {
    /// Compare one declared database namespace with its enclosing scan. Unknown identity establishes neither
    /// attribution nor source continuity; independent archive analysis does not require an enclosing scan.
    pub fn compare_target_namespace(&self, target: &CollectionTarget) -> culprit_model::time::Comparison {
        use culprit_model::time::{Comparison, ComparisonReason};
        if target.engine() != self.server.engine {
            return Comparison::Incompatible(ComparisonReason::DifferentEngine);
        }
        let Some(database) = target.database() else {
            return Comparison::Incompatible(ComparisonReason::UnknownIdentity);
        };
        if database.database != self.server.database {
            return Comparison::Incompatible(ComparisonReason::DifferentDatabase);
        }
        self.identity
            .as_ref()
            .map(|identity| identity.comparison(database))
            .unwrap_or(Comparison::Incompatible(ComparisonReason::UnknownIdentity))
    }

    /// Match a captured database to a scan using its known native incarnation. Endpoint aliases and
    /// renamed labels may identify the same native database; unknown identity never establishes a match.
    /// Original body and provenance validation remain the captured input owner's responsibility.
    pub fn matches_captured_database(&self, target: &CollectionTarget) -> bool {
        let (Some(original), Some(current)) = (target.database(), self.identity.as_ref()) else {
            return false;
        };
        if !self.identity_names_this_database()
            || original.engine != current.engine
            || current.database.trim().is_empty()
            || !original.incarnation.as_deref().is_some_and(|value| !value.trim().is_empty())
            || !current.incarnation.as_deref().is_some_and(|value| !value.trim().is_empty())
        {
            return false;
        }
        match (original.telemetry_id(), current.telemetry_id()) {
            (Ok(original), Ok(current)) => original == current,
            _ => false,
        }
    }
}
