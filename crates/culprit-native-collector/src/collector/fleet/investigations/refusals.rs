//! Follow-ups that a source refused because its login lacks a right, or because it doesn't support them.
//!
//! The same login gets the same answer, and every attempt takes a turn from another question of the pool. So the
//! follow-up rests on that connection for a day. Only the process remembers it, and only for that saved connection.

use crate::collector::fleet::{
    admission_state::MAX_FOCUSED_FAMILIES,
    scheduler::{FocusRetry, Outcome},
    work::WorkResult,
};
use culprit_core::telemetry::CollectionDescription;
use culprit_model::ErrorCode;
use culprit_protocol::{SourceWorkState, collector_fleet::DiagnosticAnalysisIssue};
use std::{collections::BTreeMap, time::Duration};

/// A right that someone grants later is noticed after this time.
pub(super) const REST: Duration = Duration::from_secs(24 * 60 * 60);

/// What the next incidents are told without asking again, if this one was refused for a reason that lasts. A failed
/// login and a busy server give no such reason. Only the server itself can say that a login lacks a right, so a refusal
/// before the read was sent doesn't count for that.
pub(super) fn lasting(result: &WorkResult) -> Option<DiagnosticAnalysisIssue> {
    let Outcome::FocusedRetry { reason, source_work, .. } = &result.outcome else { return None };
    let lasts = match result.event.error_code? {
        ErrorCode::PermissionDenied => *source_work == SourceWorkState::Quiescent,
        ErrorCode::Unsupported => {
            matches!(source_work, SourceWorkState::NotStarted | SourceWorkState::Quiescent)
                && !matches!(reason, FocusRetry::Withheld)
        }
        _ => false,
    };
    lasts.then(|| super::execution::event_issue(&result.event)).flatten()
}

/// The start and the role of the server that answered. Another version comes with another start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ServerRun(Option<String>, Option<bool>);

impl ServerRun {
    pub fn of(source: &CollectionDescription) -> Self {
        let context = source.source_read_context().ok();
        let started = context.as_ref().and_then(|context| context.partition.native_epoch()).map(str::to_owned);
        Self(started, context.and_then(|context| context.database_writable))
    }
}

struct Refusal {
    route_revision: String,
    /// What a server doesn't support, another one may. A login lacks its right on both.
    server: Option<ServerRun>,
    issue: DiagnosticAnalysisIssue,
    at: Duration,
}

/// One entry for each follow-up and connection, which is what the scheduler calls a family.
#[derive(Default)]
pub(super) struct Refusals(BTreeMap<String, Refusal>);

impl Refusals {
    pub fn remember(
        &mut self,
        family: &str,
        route_revision: &str,
        server: ServerRun,
        issue: DiagnosticAnalysisIssue,
        now: Duration,
    ) {
        if self.0.len() >= MAX_FOCUSED_FAMILIES && !self.0.contains_key(family) {
            // The oldest would be asked again first anyway.
            let oldest = self.0.iter().min_by_key(|(_, refusal)| refusal.at).map(|(family, _)| family.clone());
            if let Some(oldest) = oldest {
                self.0.remove(&oldest);
            }
        }
        let server = (!issue.lacks_permission()).then_some(server);
        self.0.insert(family.into(), Refusal { route_revision: route_revision.into(), server, issue, at: now });
    }

    pub fn forget_old(&mut self, now: Duration) {
        self.0.retain(|_, refusal| now.saturating_sub(refusal.at) < REST);
    }

    /// Another login or server comes with another revision of the saved connection.
    pub fn answer(&self, family: &str, route_revision: &str, server: &ServerRun) -> Option<&DiagnosticAnalysisIssue> {
        let refusal = self.0.get(family).filter(|refusal| refusal.route_revision == route_revision)?;
        refusal.server.as_ref().is_none_or(|refused| refused == server).then_some(&refusal.issue)
    }
}

#[cfg(test)]
mod tests;
