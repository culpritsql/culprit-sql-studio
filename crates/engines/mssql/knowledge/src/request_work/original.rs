//! Native request identities, exact live work, and independently acquired Showplan evidence.
use crate::plan_cache::runtime::CachedStatementContext;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Counter, NativeIdentity, Result,
    plan::{DefinitionPayload, PayloadUnavailable},
    time::{ObservationBounds, canonical_time},
};
use culprit_mssql_portable::plan::showplan::{is_showplan_xml_document, redact_showplan};
use culprit_protocol::{
    NativeReadContext,
    request_work::{redact_request_statement, request_work_key, valid_request_work_fields},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

fn exact_counter(value: &str) -> bool {
    Counter::parse(value).is_ok()
}

pub fn matches_identity(actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
    scope == ActivityScopeBasis::RequestDatabase
        && mssql_actor_is_valid(actor)
        && mssql_request_statement_identity_is_valid(statement)
}

pub(crate) fn redact_showplan_payload(text: &str) -> DefinitionPayload {
    let grammar = culprit_mssql_portable::PROFILE.grammar();
    let redacted = redact_showplan(text, grammar);
    if !is_showplan_xml_document(&redacted) {
        return DefinitionPayload::Unavailable { reason: PayloadUnavailable::RedactionFailed };
    }
    DefinitionPayload::from_redacted_text(redacted)
}

pub const MAX_CURRENT_REQUEST_WORK_PLAN_BYTES: usize = 64 * 1024;

use super::MssqlCurrentPlanUnavailable;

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
    Unavailable {
        reason: MssqlCurrentPlanUnavailable,
    },
}
impl MssqlCurrentRequestPlan {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Observed { observed_from, observed_until, context, plan } => {
                ObservationBounds::new(observed_from, observed_until).is_some()
                    && context.is_valid()
                    && context.identity.has_plan_handle()
                    && context.identity.has_sql_handle()
                    && plan.is_valid()
                    && match plan {
                        DefinitionPayload::Available { text, .. } => text.len() <= MAX_CURRENT_REQUEST_WORK_PLAN_BYTES,
                        DefinitionPayload::Unavailable { .. } => true,
                    }
            }
            Self::Unavailable { .. } => true,
        }
    }
    pub fn matches_statement(&self, statement: &NativeIdentity) -> bool {
        if !mssql_request_statement_identity_is_valid(statement) {
            return false;
        }
        match self {
            Self::Unavailable { .. } => true,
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
    pub reads: Option<String>,
    pub writes: Option<String>,
    pub logical_reads: Option<String>,
    pub rows_returned: Option<String>,
    /// Same current native plan token at request endpoints, independently of cache metadata availability.
    pub request_plan: Option<NativeIdentity>,
    pub current_plan: MssqlCurrentRequestPlan,
}
impl MssqlCurrentRequestWork {
    pub fn is_valid(&self) -> bool {
        (1..=i16::MAX as u32).contains(&self.native_database_id)
            && canonical_time(&self.checked_until).is_ok()
            && [&self.reads, &self.writes, &self.logical_reads, &self.rows_returned]
                .into_iter()
                .flatten()
                .all(|value| exact_counter(value) && value.parse::<i64>().is_ok())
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
                _ => true,
            }
    }
    pub fn fits_context(&self, context: &NativeReadContext) -> bool {
        let Some(bounds) = ObservationBounds::new(&context.observed_from, &context.observed_until) else {
            return false;
        };
        bounds.contains(&self.checked_until)
            && match &self.current_plan {
                MssqlCurrentRequestPlan::Observed { observed_from, observed_until, .. } => {
                    bounds.contains(observed_from)
                        && bounds.contains(observed_until)
                        && ObservationBounds::new(observed_until, &self.checked_until).is_some()
                }
                _ => true,
            }
    }
    pub fn redact(&mut self) {
        if let MssqlCurrentRequestPlan::Observed { plan, .. } = &mut self.current_plan
            && let DefinitionPayload::Available { text, .. } = plan
        {
            *plan = redact_showplan_payload(text);
        }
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

impl MssqlCurrentRequestWorkObservation {
    pub fn is_valid(&self) -> bool {
        valid_request_work_fields(&self.observed_at, &self.actor, &self.database, self.scope, &self.statement)
            && self.work.is_valid()
            && matches_identity(&self.actor, self.scope, &self.statement_identity)
            && ObservationBounds::new(&self.observed_at, &self.work.checked_until).is_some()
            && self.statement_identity.qualifiers.get("database_id") == Some(&self.work.native_database_id.to_string())
            && self.work.current_plan.matches_statement(&self.statement_identity)
            && match &self.work.current_plan {
                MssqlCurrentRequestPlan::Observed { observed_from, .. } => {
                    ObservationBounds::new(&self.observed_at, observed_from).is_some()
                }
                MssqlCurrentRequestPlan::Unavailable { .. } => true,
            }
    }

    pub fn key(&self) -> Result<String> {
        request_work_key(self.is_valid(), &self.actor, &self.statement_identity, &self.database, self.scope)
    }

    pub fn redact(&mut self) {
        self.work.redact();
        redact_request_statement(&mut self.statement, culprit_mssql_portable::PROFILE.grammar());
    }
}

pub fn mssql_request_statement_identity(handle: &str, start: u32, end: i32, database: u32) -> Option<NativeIdentity> {
    if handle.is_empty()
        || handle.len() > 128
        || !handle.len().is_multiple_of(2)
        || !handle.bytes().all(|v| v.is_ascii_hexdigit())
        || handle.bytes().all(|v| v == b'0')
        || !start.is_multiple_of(2)
        || start > i32::MAX as u32
        || !(end == -1 || end >= 0 && end % 2 == 0 && end as u32 >= start)
        || !(1..=i16::MAX as u32).contains(&database)
    {
        return None;
    }
    Some(
        NativeIdentity::new(handle.to_ascii_uppercase())
            .qualified("native_object", "sys.dm_exec_requests.sql_handle")
            .qualified("statement_start_offset", start.to_string())
            .qualified("statement_end_offset", end.to_string())
            .qualified("database_id", database.to_string()),
    )
}
pub fn mssql_request_statement_identity_is_valid(identity: &NativeIdentity) -> bool {
    if !identity.is_valid() || identity.qualifiers.len() != 4 {
        return false;
    }
    let number = |key: &str| identity.qualifiers.get(key)?.parse::<i64>().ok();
    let (Some(start), Some(end), Some(database)) =
        (number("statement_start_offset"), number("statement_end_offset"), number("database_id"))
    else {
        return false;
    };
    let (Ok(start), Ok(end), Ok(database)) = (u32::try_from(start), i32::try_from(end), u32::try_from(database)) else {
        return false;
    };
    mssql_request_statement_identity(&identity.id, start, end, database)
        .is_some_and(|canonical| canonical.qualifiers == identity.qualifiers)
}
fn mssql_actor_is_valid(actor: &ActivityKey) -> bool {
    let Some(request) = &actor.request else { return false };
    let native_id = |v: &str, session: bool| {
        v.parse::<u32>()
            .is_ok_and(|n| n.to_string() == v && n <= i32::MAX as u32 && (!session || n > 0 && n <= i16::MAX as u32))
    };
    let native_time = culprit_model::time::valid_local_time;
    native_id(&actor.session.id, true)
        && native_id(&request.id, false)
        && native_time(&actor.session.generation)
        && native_time(&request.generation)
        && actor.transaction.is_none()
}
