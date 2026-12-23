//! Follow-ups that a source refused because its login lacks a right.
//!
//! The same login gets the same answer, and every attempt takes a turn from another question of the pool. So the
//! follow-up rests on that connection for a day. Only the process remembers it, and only for that saved connection.

use crate::collector::fleet::admission_state::MAX_FOCUSED_FAMILIES;
use culprit_model::{ErrorCode, error_detail::CollectionStop};
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;
use std::{collections::BTreeMap, time::Duration};

/// A right that someone grants later is noticed after this time.
pub(super) const REST: Duration = Duration::from_secs(24 * 60 * 60);

pub(super) const LACKS_PERMISSION: DiagnosticAnalysisIssue = DiagnosticAnalysisIssue::SourceUnavailable {
    code: Some(ErrorCode::PermissionDenied),
    stopped: Some(CollectionStop::SourceUnavailable),
};

struct Refusal {
    route_revision: String,
    at: Duration,
}

/// One entry for each follow-up and connection, which is what the scheduler calls a family.
#[derive(Default)]
pub(super) struct Refusals(BTreeMap<String, Refusal>);

impl Refusals {
    pub fn remember(&mut self, family: &str, route_revision: &str, now: Duration) {
        if self.0.len() >= MAX_FOCUSED_FAMILIES && !self.0.contains_key(family) {
            // The oldest would be asked again first anyway.
            let oldest = self.0.iter().min_by_key(|(_, refusal)| refusal.at).map(|(family, _)| family.clone());
            if let Some(oldest) = oldest {
                self.0.remove(&oldest);
            }
        }
        self.0.insert(family.into(), Refusal { route_revision: route_revision.into(), at: now });
    }

    pub fn forget_old(&mut self, now: Duration) {
        self.0.retain(|_, refusal| now.saturating_sub(refusal.at) < REST);
    }

    /// Another login or server comes with another revision of the saved connection.
    pub fn covers(&self, family: &str, route_revision: &str) -> bool {
        self.0.get(family).is_some_and(|refusal| refusal.route_revision == route_revision)
    }
}

#[cfg(test)]
mod tests;
