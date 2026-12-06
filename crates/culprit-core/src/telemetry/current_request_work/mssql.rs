//! Live request counters and a later, independently clocked cached statement are separate populations.
use super::*;

pub(super) const ENGINE: EngineId = crate::engine_ids::MSSQL;

pub const MAX_CURRENT_REQUEST_WORK_PLAN_BYTES: usize = 64 * 1024;

pub use culprit_mssql::request_work::{MssqlCurrentPlanUnavailable, mssql_request_statement_identity};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
        if culprit_mssql::request_work::decode_statement_identity(statement).is_none() {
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
#[ts(export)]
#[derive(crate::EngineOwners)]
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
    pub(crate) fn fits_context(&self, context: &NativeReadContext) -> bool {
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
    pub(super) fn redact(&mut self) {
        if let MssqlCurrentRequestPlan::Observed { plan, .. } = &mut self.current_plan
            && let DefinitionPayload::Available { text, .. } = plan
        {
            *plan = crate::telemetry::plan_for_profile(text, crate::engines::native_policy::mssql());
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
        valid_request_work_envelope(
            &self.observed_at,
            &self.actor,
            &self.database,
            self.scope,
            &self.statement_identity,
            &self.statement,
            CurrentRequestWorkProfile::MssqlRequest,
        ) && self.work.is_valid()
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

    pub fn fits_source_scope(&self, source: &CollectionDescription) -> bool {
        request_work_fits_source(CurrentRequestWorkProfile::MssqlRequest, source, |context, result| {
            self.matches_result(context, result)
        })
    }

    pub(crate) fn matches_result(&self, context: &NativeReadContext, result: &FocusedRequestResult) -> bool {
        request_work_matches_result(
            self.is_valid(),
            ENGINE,
            &self.database,
            &self.actor,
            &self.statement_identity,
            &self.observed_at,
            context,
            result,
        ) && self.work.fits_context(context)
    }

    pub fn redact(&mut self) {
        self.work.redact();
        redact_request_statement(&mut self.statement, crate::engines::native_policy::mssql().grammar());
    }

    pub fn into_observation(self, source: impl Into<crate::SourceId>) -> Result<crate::Observation> {
        let key = self.key()?;
        let obs = crate::Observation::engine_sample(
            source,
            key,
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CurrentRequestWork(Box::new(self))),
        );
        if !obs.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(obs)
    }
}
