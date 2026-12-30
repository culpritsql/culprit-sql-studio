//! One original request, selected native plan and its cache-generation endpoints use the held Activity reader.
//! Positive exact rows remain useful under documented visibility; an empty selection proves no actor outcome.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-requests-transact-sql
//! Row-mode parallel reads/writes/logical_reads/row_count are coordinator fields, not whole-query totals.
mod declared;
pub use declared::CurrentRequestWork;

use super::ActivityReader;
use super::participants;
use super::participants::{Check, RequestState, payloads};
use crate::local_source::Context;
use crate::plan_cache::definitions::MssqlModuleParameters;
use crate::plan_cache::runtime::CachedStatementContext;
use crate::query_store::reads::payload::Payload;
use crate::request_work::MssqlCurrentPlanUnavailable;
use crate::request_work::execution_profile::projection::OriginalCacheInputs;
use crate::request_work::original::{
    MssqlCurrentRequestPlan, MssqlCurrentRequestWork, MssqlCurrentRequestWorkObservation, NativeCurrentWorkRead,
    redact_showplan_payload_in, request_plan,
};
use crate::row::NativeRow;
use crate::row::{decode_row, integer, invalid_data, optional_code, optional_count, optional_number_id, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::coverage::{SourcePart, WhyPartial};
use culprit_model::dialect::GrammarProfile;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::time::canonical_time;
use culprit_model::workload::StatementOrigin;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Error, ErrorCode, NativeIdentity, ObservationBounds, Result, StateSourceCoverage,
};
use culprit_protocol::request_work::{FocusedRequestOutcome, RequestOrigin};
use culprit_protocol::{CollectionBudget, CollectionStop};

pub const SOURCE: &str = crate::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id;
pub struct Point {
    pub check: Check,
    pub work: Option<MssqlCurrentRequestWork>,
    /// The columns whose number the work lacks.
    pub unread: Vec<String>,
}
pub struct CachePoint {
    at: String,
    selected: Selected,
    bodies: payloads::Bodies,
    module: ModuleRead,
}
/// What the cache knows of the plan that the request itself names.
enum Selected {
    Finished(Box<CachedStatementContext>),
    /// The plan is there. Its row in sys.dm_exec_query_stats comes only with the end of its first run.
    NoFinishedRun(StatementOrigin),
    Unavailable(MssqlCurrentPlanUnavailable),
}
impl Selected {
    fn from_row(
        row: &NativeRow,
        recorded: &NativeIdentity,
        plan: &NativeIdentity,
        grammar: &GrammarProfile,
    ) -> Result<Self> {
        let Some(database) = crate::row::optional_integer(row, "database_id")? else {
            return Ok(Self::Unavailable(MssqlCurrentPlanUnavailable::NotObserved));
        };
        if recorded.qualifiers.get("database_id") != Some(&database.to_string()) {
            return Ok(Self::Unavailable(MssqlCurrentPlanUnavailable::Unsupported));
        }
        if crate::row::optional_integer(row, "plan_generation_num")?.is_none() {
            let prefix = crate::row::optional_text(row, "text_prefix")?;
            let complete = crate::row::optional_boolean(row, "text_complete")? == Some(true);
            let provenance = crate::statement_origin::read_prefix_in(row, prefix.as_deref(), complete, grammar);
            return Ok(Self::NoFinishedRun(provenance.origin));
        }
        let context = Box::new(crate::plan_cache::reads::cached_statements::context_in(row, grammar)?);
        let candidate = MssqlCurrentRequestPlan::Observed {
            observed_from: text(row, "observed_at")?,
            observed_until: text(row, "observed_at")?,
            context: context.clone(),
            plan: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        };
        if !candidate.matches_statement(recorded)
            || !request_plan(plan).is_some_and(|plan| context.identity.plan_handle.is_same(&plan))
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(Self::Finished(context))
    }
}
enum ModuleRead {
    NotRequested,
    Unavailable,
    Observed(Option<MssqlModuleParameters>),
}
impl ModuleRead {
    fn from_row(row: &NativeRow, context: &CachedStatementContext) -> Result<Self> {
        if crate::row::optional_boolean(row, "encrypted")? != Some(false) {
            return Ok(Self::Unavailable);
        }
        if let Some(parameters) = crate::plan_cache::reads::relational_inputs::parameters(row, context)? {
            return Ok(Self::Observed(Some(parameters)));
        }
        let native_module = ["module_database_id", "module_object_id", "module_number"]
            .into_iter()
            .map(|name| crate::row::optional_signed_integer(row, name))
            .collect::<Result<Vec<_>>>()?;
        // Native ad-hoc text has no module header. A hidden/truncated positive module never becomes that case.
        Ok(if native_module.iter().all(Option::is_none) { Self::Observed(None) } else { Self::Unavailable })
    }
}
impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn read_current_request_work(&mut self, origin: RequestOrigin<'_>) -> Result<NativeCurrentWorkRead> {
        if self.observed {
            return Err(invalid_data());
        }
        self.observed = true;
        let before = Box::new(Context::read(&mut self.io, &self.host, self.port).await?);
        admit(&before, origin)?;
        let recorded = origin.recorded_statement()?;
        let first = self.current_work_point(origin.actor, before.activity.writable).await?;
        let first_state = first.check.selector_state(origin.actor, recorded);
        let mut binding = focused_binding(first_state);
        let mut unavailable = first_state == RequestState::Unverified;
        let mut observations = Vec::new();
        if first_state == RequestState::SameStatement {
            let (_, plan) = first.check.identities(&first.check).ok_or_else(invalid_data)?;
            let mut work = first.work.ok_or_else(invalid_data)?;
            let mut statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
            let caches = if let Some(plan) = &plan {
                Some(self.current_work_cache_pair(origin, plan, before.activity.writable).await?)
            } else {
                None
            };
            let after = self.current_work_point(origin.actor, before.activity.writable).await?;
            let state = after.check.selector_state(origin.actor, recorded);
            binding = focused_binding(state);
            unavailable = state == RequestState::Unverified;
            if state == RequestState::SameStatement {
                if ObservationBounds::new(&first.check.at, &after.check.at).is_none() {
                    return Err(CollectionStop::SourceChanged.error());
                }
                work.checked_until = after.check.at.clone();
                work.request_plan = first.check.identities(&after.check).and_then(|(_, plan)| plan);
                if let Some((left, right)) = caches {
                    work.current_plan =
                        qualify_cache(left, right, work.request_plan.as_ref(), &mut statement, self.io.engine())?;
                }
                self.unread.extend(first.unread);
                observations.push(MssqlCurrentRequestWorkObservation {
                    observed_at: first.check.at,
                    actor: origin.actor.clone(),
                    database: before.activity.database.database.clone(),
                    scope: ActivityScopeBasis::RequestDatabase,
                    statement_identity: recorded.clone(),
                    statement,
                    work: Box::new(work),
                });
            }
        }
        let after = Box::new(before.recheck(&mut self.io, &self.host, self.port).await?);
        let context = before.completed(&after)?;
        if !before.same_sessions(&after)
            || self.io.connection_generation() != before.connection_generation()
            || observations.iter().any(|row| {
                !ObservationBounds::new(&context.observed_from, &context.observed_until)
                    .is_some_and(|bounds| bounds.contains(&row.observed_at))
            })
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let membership = if unavailable {
            FocusedRequestMembership::Unavailable
        } else if observations.is_empty() {
            FocusedRequestMembership::NotObserved
        } else {
            FocusedRequestMembership::Observed
        };
        let coverage = if unavailable {
            StateSourceCoverage::unavailable(SOURCE.into(), ErrorCode::Unsupported, None)
        } else {
            let is_gone = observations.is_empty().then_some(SourcePart::Because(WhyPartial::RequestsGone));
            StateSourceCoverage::collected(SOURCE.into(), observations.len() as u32)
                .with_part(is_gone)
                .with_unread_counts(self.unread_of_record())
        };
        // Whoever approved this read has to know why the start is missing.
        let coverage = coverage.with_hidden_start(before.hidden_start(&after, &[])?);
        let outcome = FocusedRequestOutcome { binding, membership };
        Ok(NativeCurrentWorkRead { context, coverage, outcome, observations })
    }

    pub async fn current_work_point(&mut self, key: &ActivityKey, role: Option<bool>) -> Result<Point> {
        let rows = self
            .io
            .query(&point_sql(), vec![SqlParameter::Text(participants::selector_keys(&[(0, key)])?)], 2)
            .await
            .map_err(ReadError::into_error)?;
        let [row] = rows.as_slice() else {
            return Err(invalid_data());
        };
        crate::plan_cache::reads::cached_statements::acquisition_frame::require_role(row, role)?;
        let check = Check::decode(row)?;
        if check.ordinal != 0 {
            return Err(invalid_data());
        }
        let (work, unread) = decode_row(row, |row| {
            let Some(native_database_id) = optional_number_id(row, "work_database_id")? else { return Ok(None) };
            Ok(Some(MssqlCurrentRequestWork {
                native_database_id,
                checked_until: check.at.clone(),
                elapsed_ms: optional_code(row, "work_elapsed_ms")?,
                cpu_ms: optional_code(row, "work_cpu_ms")?,
                reads: optional_count(row, "work_reads")?,
                writes: optional_count(row, "work_writes")?,
                logical_reads: optional_count(row, "work_logical_reads")?,
                rows_returned: optional_count(row, "work_rows_returned")?,
                request_plan: None,
                current_plan: MssqlCurrentRequestPlan::Unavailable {
                    reason: MssqlCurrentPlanUnavailable::NotCollected,
                },
            }))
        })?;
        if let Some(work) = &work
            && check.selector().is_some_and(|(_, statement)| {
                statement.qualifiers.get("database_id") != Some(&work.native_database_id.to_string())
            })
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(Point { check, work, unread })
    }

    async fn current_work_cache_pair(
        &mut self,
        origin: RequestOrigin<'_>,
        plan: &NativeIdentity,
        role: Option<bool>,
    ) -> Result<(CacheReading, CacheReading)> {
        let left = self.current_work_cache(origin, plan, role).await?;
        // Failure, cancellation or unconfirmed work returns immediately; it never dispatches the second read.
        if let CacheReading::Unavailable(reason) = left {
            return Ok((CacheReading::Unavailable(reason), CacheReading::Unavailable(reason)));
        }
        let right = self.current_work_cache(origin, plan, role).await?;
        Ok((left, right))
    }
    pub async fn current_work_cache(
        &mut self,
        origin: RequestOrigin<'_>,
        plan: &NativeIdentity,
        role: Option<bool>,
    ) -> Result<CacheReading> {
        self.selected_cache(origin, plan, role, payloads::Kind::CurrentRequest).await
    }
    pub async fn current_execution_cache(
        &mut self,
        origin: RequestOrigin<'_>,
        plan: &NativeIdentity,
        role: Option<bool>,
    ) -> Result<CacheReading> {
        self.selected_cache(origin, plan, role, payloads::Kind::CurrentExecutionInputs).await
    }
    async fn selected_cache(
        &mut self,
        origin: RequestOrigin<'_>,
        plan: &NativeIdentity,
        role: Option<bool>,
        projection: payloads::Kind,
    ) -> Result<CacheReading> {
        let allowance = payload_allowance(&self.options.budget)?;
        let recorded = origin.recorded_statement()?;
        let connection = self.io.connection_generation();
        let read = self
            .io
            .query(
                &payloads::query(projection),
                vec![
                    payloads::parameter(origin.actor, recorded, plan)?,
                    SqlParameter::Integer(allowance.0 as i64),
                    SqlParameter::Integer(allowance.1 as i64),
                ],
                3,
            )
            .await
            .map_err(ReadError::into_error);
        let Some(rows) = self.unless_refused(connection, read)? else {
            return Ok(CacheReading::Unavailable(MssqlCurrentPlanUnavailable::PermissionDenied));
        };
        if rows.len() > 2 {
            return Err(CollectionStop::RowLimit.error());
        }
        for row in &rows {
            crate::plan_cache::reads::cached_statements::acquisition_frame::require_role(row, role)?;
            if integer(row, "ordinal")? != 0 {
                return Err(invalid_data());
            }
        }
        if rows.len() > 1 {
            return Ok(CacheReading::Unavailable(MssqlCurrentPlanUnavailable::Ambiguous));
        }
        let Some(row) = rows.first() else {
            return Ok(CacheReading::Unavailable(MssqlCurrentPlanUnavailable::NotObserved));
        };
        let selected = Selected::from_row(row, recorded, plan, self.io.engine().grammar())?;
        let module = match (projection, &selected) {
            (payloads::Kind::CurrentExecutionInputs, Selected::Finished(context)) => {
                ModuleRead::from_row(row, context)?
            }
            _ => ModuleRead::NotRequested,
        };
        Ok(CacheReading::Observed(Box::new(CachePoint {
            at: canonical_time(&text(row, "observed_at")?)?,
            selected,
            bodies: payloads::decode(row, allowance.0, allowance.1)?,
            module,
        })))
    }
}

pub enum CacheReading {
    Observed(Box<CachePoint>),
    Unavailable(MssqlCurrentPlanUnavailable),
}
pub fn qualify_cache(
    left: CacheReading,
    right: CacheReading,
    request_plan: Option<&NativeIdentity>,
    statement: &mut DefinitionPayload,
    engine: culprit_model::Engine,
) -> Result<MssqlCurrentRequestPlan> {
    qualify_cache_inputs(left, right, request_plan, statement, engine).map(|(plan, _)| plan)
}
pub fn qualify_cache_inputs(
    left: CacheReading,
    right: CacheReading,
    request_plan: Option<&NativeIdentity>,
    statement: &mut DefinitionPayload,
    engine: culprit_model::Engine,
) -> Result<(MssqlCurrentRequestPlan, Option<Box<OriginalCacheInputs>>)> {
    let (left, right) = match (left, right) {
        (CacheReading::Observed(left), CacheReading::Observed(right)) => (left, right),
        (CacheReading::Unavailable(reason), _) | (_, CacheReading::Unavailable(reason)) => {
            return Ok((MssqlCurrentRequestPlan::Unavailable { reason }, None));
        }
    };
    if ObservationBounds::new(&left.at, &right.at).is_none() {
        return Err(CollectionStop::SourceChanged.error());
    }
    let original_module = match (&left.module, &right.module) {
        (ModuleRead::Observed(first), ModuleRead::Observed(last)) if first == last => Some(first.clone()),
        (ModuleRead::Observed(_), ModuleRead::Observed(_)) => return Err(CollectionStop::SourceChanged.error()),
        _ => None,
    };
    let original_bodies = original_module.and_then(|module_parameters| {
        let statement = left.bodies.statement.text()?;
        let plan = left.bodies.plan.text()?;
        (Some(statement) == right.bodies.statement.text() && Some(plan) == right.bodies.plan.text())
            .then(|| (module_parameters, statement.to_owned(), plan.to_owned()))
    });
    *statement = if left.bodies.statement.text() == right.bodies.statement.text() {
        match left.bodies.statement {
            Payload::Text(raw) => DefinitionPayload::sql_with_grammar(&raw, engine.grammar()),
            Payload::Unavailable(reason) => DefinitionPayload::Unavailable { reason },
        }
    } else {
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::SourceUnavailable }
    };
    let same_plan = left.bodies.plan.text() == right.bodies.plan.text();
    let selected = match (left.selected, right.selected) {
        (Selected::Unavailable(reason), _) | (_, Selected::Unavailable(reason)) => Selected::Unavailable(reason),
        (Selected::Finished(first), Selected::Finished(last))
            if request_plan.is_some()
                && first.identity.same_statement(&last.identity)
                && first.database_id == last.database_id
                && first.query_hash == last.query_hash =>
        {
            Selected::Finished(first)
        }
        // Without a generation, only its handle and its text say that it's still the same plan.
        (Selected::NoFinishedRun(first), Selected::NoFinishedRun(last))
            if request_plan.is_some() && first == last && same_plan =>
        {
            Selected::NoFinishedRun(first)
        }
        _ => Selected::Unavailable(MssqlCurrentPlanUnavailable::ChangedDuringRead),
    };
    let plan = if same_plan {
        match left.bodies.plan {
            Payload::Text(raw) => redact_showplan_payload_in(&raw, engine.grammar()),
            Payload::Unavailable(reason) => DefinitionPayload::Unavailable { reason },
        }
    } else {
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::SourceUnavailable }
    };
    let (observed_from, observed_until) = (left.at, right.at);
    Ok(match selected {
        Selected::Finished(context) => {
            let inputs = original_bodies.map(|(module_parameters, statement, plan)| {
                Box::new(OriginalCacheInputs { context: (*context).clone(), module_parameters, statement, plan })
            });
            (MssqlCurrentRequestPlan::Observed { observed_from, observed_until, context, plan }, inputs)
        }
        Selected::NoFinishedRun(origin) => {
            (MssqlCurrentRequestPlan::NoFinishedRun { observed_from, observed_until, origin, plan }, None)
        }
        Selected::Unavailable(reason) => (MssqlCurrentRequestPlan::Unavailable { reason }, None),
    })
}
fn focused_binding(state: RequestState) -> FocusedRequestBinding {
    match state {
        RequestState::SameStatement | RequestState::Unverified => FocusedRequestBinding::Matched,
        // The poll saw it with the same rights, so it isn't there any more. A later run of the same work can then be asked
        // about.
        RequestState::Missing => FocusedRequestBinding::ParticipantMissing,
        RequestState::Changed => FocusedRequestBinding::ParticipantChanged,
    }
}
/// A managed instance has all of these views and columns, and wants `VIEW SERVER STATE` for them:
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-requests-transact-sql
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-query-stats-transact-sql
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-query-profiles-transact-sql
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-workers-transact-sql
pub fn admit(context: &Context, origin: RequestOrigin<'_>) -> Result<()> {
    if !context.activity.version()?.supports_catalog() {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    // What was asked about a known run of the server needs to know it again.
    match origin.partition.hidden_part() {
        Some(_) => context.require_sessions()?,
        None => context.require_run()?,
    }
    if context.connection_generation().is_none_or(|n| n == 0) {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let current = context.completed(context)?;
    if !origin.follows_scope(&current)
        || origin.recorded_statement()?.qualifiers.get("database_id") != Some(&context.database_id.to_string())
        || ObservationBounds::new(origin.observed_at, &current.observed_from).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}
pub(crate) fn point_sql() -> String {
    participants::participant_query_with_declarations(
        ",@culprit_request_updateability AS updateability,r.database_id AS work_database_id,r.total_elapsed_time AS work_elapsed_ms,r.cpu_time AS work_cpu_ms,r.reads AS work_reads,r.writes AS work_writes,r.logical_reads AS work_logical_reads,r.row_count AS work_rows_returned",
        "",
        "\nDECLARE @culprit_request_updateability nvarchar(60)=CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),N'Updateability'));",
    )
}
fn payload_allowance(budget: &CollectionBudget) -> Result<(usize, usize)> {
    // Two possible cache candidates plus JSON/UTF-8 expansion and native metadata fit the same caller envelope.
    const CANDIDATES: usize = 2;
    const ENCODING: usize = 3;
    const METADATA: usize = 8 * 1024;
    let available =
        (budget.page_bytes as usize).min(budget.total_bytes as usize).saturating_sub(METADATA) / CANDIDATES / ENCODING;
    let each = available / 2;
    if each == 0 {
        return Err(CollectionStop::ByteLimit.error());
    }
    Ok((each.min(budget.max_sql_bytes as usize), each.min(budget.max_plan_bytes as usize)))
}

#[cfg(test)]
mod tests;
