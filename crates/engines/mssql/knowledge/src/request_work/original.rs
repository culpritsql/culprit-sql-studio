//! Native request identities, exact live work, and independently acquired Showplan evidence.

use crate::{plan_cache::runtime::CachedStatementContext, request_work::participant::RequestObservation};
use culprit_model::redact::public;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Counter, NativeIdentity, Result,
    plan::DefinitionPayload,
    time::{ObservationBounds, canonical_time},
    workload::StatementOrigin,
};
use culprit_protocol::activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession};
use culprit_protocol::request_work::NativeRequestOrigin;
use culprit_protocol::{
    NativeReadContext,
    request_work::{
        RequestWorkEvidence, RequestWorkPoint, redact_request_statement, request_work_key, valid_request_work_fields,
    },
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub(crate) fn redact_showplan_payload(text: &str) -> DefinitionPayload {
    redact_showplan_payload_in(text, culprit_mssql_portable::PROFILE.grammar())
}
pub fn redact_showplan_payload_in(text: &str, grammar: &culprit_model::GrammarProfile) -> DefinitionPayload {
    culprit_mssql_portable::plan::showplan::REDACTION.definition(text, grammar)
}

pub type NativeCurrentWorkRead = culprit_protocol::request_work::FocusedRequestRead<MssqlCurrentRequestWorkObservation>;

pub const MAX_CURRENT_REQUEST_WORK_PLAN_BYTES: usize = 64 * 1024;

use super::{MssqlCurrentPlanUnavailable, decode_statement_identity, matches_identity};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlCurrentRequestPlan {
    /// The selected cache identity agrees at these endpoints. It is not an original execution attestation.
    Observed {
        observed_from: String,
        observed_until: String,
        context: Box<CachedStatementContext>,
        plan: DefinitionPayload,
    },
    /// The request itself names this plan. SQL Server counts a run only when it ends, and it has counted none yet.
    NoFinishedRun {
        observed_from: String,
        observed_until: String,
        origin: StatementOrigin,
        plan: DefinitionPayload,
    },
    Unavailable {
        reason: MssqlCurrentPlanUnavailable,
    },
}
impl MssqlCurrentRequestPlan {
    pub fn is_valid(&self) -> bool {
        self.shown().is_none_or(|shown| {
            ObservationBounds::new(shown.observed_from, shown.observed_until).is_some()
                && shown.plan.is_valid()
                && match shown.plan {
                    DefinitionPayload::Available { text, .. } => text.len() <= MAX_CURRENT_REQUEST_WORK_PLAN_BYTES,
                    DefinitionPayload::Unavailable { .. } => true,
                }
        }) && self.context().is_none_or(|context| {
            context.is_valid() && context.identity.has_plan_handle() && context.identity.has_sql_handle()
        })
    }
    /// The plan of the running statement, with or without a finished run to compare it with.
    pub fn shown(&self) -> Option<ShownPlan<'_>> {
        match self {
            Self::Observed { observed_from, observed_until, plan, .. }
            | Self::NoFinishedRun { observed_from, observed_until, plan, .. } => {
                Some(ShownPlan { observed_from, observed_until, plan })
            }
            Self::Unavailable { .. } => None,
        }
    }
    pub fn context(&self) -> Option<&CachedStatementContext> {
        if let Self::Observed { context, .. } = self { Some(context) } else { None }
    }
    pub(super) fn redact(&mut self) {
        if let Self::Observed { plan, .. } | Self::NoFinishedRun { plan, .. } = self
            && let DefinitionPayload::Available { text, .. } = plan
        {
            *plan = redact_showplan_payload(text);
        }
    }
    pub fn matches_statement(&self, statement: &NativeIdentity) -> bool {
        if decode_statement_identity(statement).is_none() {
            return false;
        }
        match self {
            // The cache was asked for the plan of exactly this statement.
            Self::NoFinishedRun { .. } | Self::Unavailable { .. } => true,
            Self::Observed { context, .. } => {
                let identity = &context.identity;
                identity.sql_handle.strip_prefix("0x").is_some_and(|handle| handle.eq_ignore_ascii_case(&statement.id))
                    && statement.qualifiers.get("statement_start_offset")
                        == Some(&identity.statement_start_bytes.to_string())
                    && statement.qualifiers.get("statement_end_offset")
                        == Some(&identity.statement_end_bytes.to_string())
                    && statement.qualifiers.get("database_id") == Some(&context.database_id.to_string())
            }
        }
    }
}

pub struct ShownPlan<'a> {
    pub observed_from: &'a str,
    pub observed_until: &'a str,
    pub plan: &'a DefinitionPayload,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCurrentRequestWork {
    pub native_database_id: u32,
    pub checked_until: String,
    /// Native signed int milliseconds. A negative value is retained but is not a duration estimate.
    pub elapsed_ms: Option<i32>,
    pub cpu_ms: Option<i32>,
    /// Exact native request counters, not cached-plan totals or a server population.
    pub reads: Option<Counter>,
    pub writes: Option<Counter>,
    pub logical_reads: Option<Counter>,
    pub rows_returned: Option<Counter>,
    /// Same current native plan token at request endpoints, independently of cache metadata availability.
    pub request_plan: Option<NativeIdentity>,
    pub current_plan: MssqlCurrentRequestPlan,
}
impl MssqlCurrentRequestWork {
    pub fn is_valid(&self) -> bool {
        (1..=i16::MAX as u32).contains(&self.native_database_id)
            && canonical_time(&self.checked_until).is_ok()
            && [self.reads, self.writes, self.logical_reads, self.rows_returned]
                .into_iter()
                .all(crate::row::fits_bigint)
            && self.request_plan.as_ref().is_none_or(|plan| {
                plan.is_valid()
                    && plan.qualifiers.get("native_object").map(String::as_str)
                        == Some("sys.dm_exec_requests.plan_handle")
                    && !plan.id.is_empty()
                    && plan.id.len() <= 128
                    && plan.id.len().is_multiple_of(2)
                    && plan.id.bytes().all(|v| v.is_ascii_hexdigit())
                    && !plan.id.bytes().all(|v| v == b'0')
            })
            && self.current_plan.is_valid()
            && match &self.current_plan {
                MssqlCurrentRequestPlan::Observed { context, .. } => self.request_plan.as_ref().is_some_and(|plan| {
                    context
                        .identity
                        .plan_handle
                        .strip_prefix("0x")
                        .is_some_and(|handle| handle.eq_ignore_ascii_case(&plan.id))
                }),
                MssqlCurrentRequestPlan::NoFinishedRun { .. } => self.request_plan.is_some(),
                MssqlCurrentRequestPlan::Unavailable { .. } => true,
            }
    }
    pub fn fits_context(&self, context: &NativeReadContext) -> bool {
        let Some(bounds) = ObservationBounds::new(&context.observed_from, &context.observed_until) else {
            return false;
        };
        bounds.contains(&self.checked_until)
            && self.current_plan.shown().is_none_or(|shown| {
                bounds.contains(shown.observed_from)
                    && bounds.contains(shown.observed_until)
                    && ObservationBounds::new(shown.observed_until, &self.checked_until).is_some()
            })
    }
    pub fn redact(&mut self) {
        self.current_plan.redact();
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCurrentRequestWorkObservation {
    pub observed_at: String,
    pub actor: ActivityKey,
    pub database: String,
    /// Request schema and session default schema are different source facts.
    pub scope: ActivityScopeBasis,
    pub statement_identity: NativeIdentity,
    pub statement: DefinitionPayload,
    pub work: Box<MssqlCurrentRequestWork>,
}

impl RequestWorkEvidence for MssqlCurrentRequestWorkObservation {
    const ENGINE: culprit_model::EngineId = crate::ID;

    fn point_in(&self, context: &NativeReadContext) -> Option<RequestWorkPoint<'_>> {
        (self.is_valid() && self.work.fits_context(context)).then_some(RequestWorkPoint {
            scope: self.scope,
            statement: &self.statement,
            database: &self.database,
            actor: &self.actor,
            statement_identity: &self.statement_identity,
            observed_at: &self.observed_at,
        })
    }
}

impl MssqlCurrentRequestWorkObservation {
    pub fn is_valid(&self) -> bool {
        valid_request_work_fields(&self.observed_at, &self.actor, &self.database, self.scope, &self.statement)
            && self.work.is_valid()
            && matches_identity(&self.actor, self.scope, &self.statement_identity)
            && ObservationBounds::new(&self.observed_at, &self.work.checked_until).is_some()
            && self.statement_identity.qualifiers.get("database_id") == Some(&self.work.native_database_id.to_string())
            && self.work.current_plan.matches_statement(&self.statement_identity)
            && self
                .work
                .current_plan
                .shown()
                .is_none_or(|shown| ObservationBounds::new(&self.observed_at, shown.observed_from).is_some())
    }

    pub fn key(&self) -> Result<String> {
        request_work_key(self.is_valid(), &self.actor, &self.statement_identity, &self.database, self.scope)
    }

    pub fn redact(&mut self) {
        let Self { observed_at, actor, database, scope, statement_identity, statement, work } = self;
        public((observed_at, actor, database, scope, statement_identity));
        work.redact();
        redact_request_statement(statement, culprit_mssql_portable::PROFILE.grammar());
    }
}

/// Only an original SQL Server request with an established session can authorize a live lookup.
pub fn current_work_origin<N: RequestSession, L: ActivityLock>(
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
) -> Result<NativeRequestOrigin> {
    let request = &focus.original;
    let accepts_profile = focus.target.engine() == crate::ID
        && focus.is_valid()
        && focus
            .statement_identity
            .as_ref()
            .is_some_and(|statement| super::matches_identity(&request.key, request.scope, statement));
    validate_current_work_focus(
        accepts_profile,
        request.has_established_session(),
        &request.key.session.generation,
        &focus.source,
        focus.database_writable,
        &focus.partition,
        &focus.epoch,
    )?;
    Ok(focus.request_origin().into_owned())
}

/// Structural/session authority defects fail as `InvalidPage` before missing writability or epoch (`SourceUnavailable`).
fn validate_current_work_focus(
    accepts_profile: bool,
    has_session_generation_authority: bool,
    session_generation: &str,
    source: &str,
    database_writable: Option<bool>,
    partition: &culprit_protocol::SourcePartition,
    epoch: &str,
) -> Result<()> {
    if !accepts_profile
        || !has_session_generation_authority
        || !crate::activity::session_context::MssqlSessionContext::login_is_established(
            session_generation,
            culprit_model::identity::SessionLifecycle::Unknown,
        )
        || source != culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE
    {
        return Err(culprit_protocol::CollectionStop::InvalidPage.error());
    }
    if database_writable.is_none() || !partition.is_qualified() || partition.native_epoch() != Some(epoch) {
        return Err(culprit_protocol::CollectionStop::SourceUnavailable.error());
    }
    Ok(())
}

#[cfg(test)]
mod focus_validation_tests {
    use super::*;
    use culprit_model::{SharedResourceIdentity, SharedResourceKind};
    use culprit_protocol::{CollectionStop, SourcePartition, activity::ACTIVITY_SESSIONS_SOURCE};

    #[test]
    fn current_work_focus_checks_authority_before_writability_and_epoch() {
        let member = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("fixture.invalid:1433"),
            native: NativeIdentity::new("srv"),
        };
        let qualified = SourcePartition::InstanceLocal { member: Some(member), epoch: Some("ep1".into()) };
        let established = "2026-01-01T00:00:00.000";
        let prelogin = "1900-01-01T00:00:00.000";

        assert!(
            validate_current_work_focus(
                true,
                true,
                established,
                ACTIVITY_SESSIONS_SOURCE,
                Some(true),
                &qualified,
                "ep1"
            )
            .is_ok()
        );
        assert!(
            validate_current_work_focus(
                true,
                true,
                established,
                ACTIVITY_SESSIONS_SOURCE,
                Some(false),
                &qualified,
                "ep1",
            )
            .is_ok()
        );

        // Stage 1: InvalidPage takes precedence even if stage 2 would also fail.
        for err in [
            validate_current_work_focus(
                false,
                true,
                established,
                ACTIVITY_SESSIONS_SOURCE,
                None,
                &SourcePartition::Target,
                "wrong",
            ),
            validate_current_work_focus(
                true,
                false,
                established,
                ACTIVITY_SESSIONS_SOURCE,
                None,
                &SourcePartition::Target,
                "wrong",
            ),
            validate_current_work_focus(
                true,
                true,
                prelogin,
                ACTIVITY_SESSIONS_SOURCE,
                None,
                &SourcePartition::Target,
                "wrong",
            ),
            validate_current_work_focus(
                true,
                true,
                established,
                "other-source",
                None,
                &SourcePartition::Target,
                "wrong",
            ),
        ] {
            assert_eq!(CollectionStop::from_error(&err.unwrap_err()), CollectionStop::InvalidPage);
        }

        // Stage 2: SourceUnavailable when authority passes but writability, partition, or epoch fails.
        for err in [
            validate_current_work_focus(true, true, established, ACTIVITY_SESSIONS_SOURCE, None, &qualified, "ep1"),
            validate_current_work_focus(
                true,
                true,
                established,
                ACTIVITY_SESSIONS_SOURCE,
                Some(true),
                &SourcePartition::Target,
                "ep1",
            ),
            validate_current_work_focus(
                true,
                true,
                established,
                ACTIVITY_SESSIONS_SOURCE,
                Some(true),
                &qualified,
                "ep2",
            ),
        ] {
            assert_eq!(CollectionStop::from_error(&err.unwrap_err()), CollectionStop::SourceUnavailable);
        }
    }
}
