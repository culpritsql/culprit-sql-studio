//! One original request, selected native plan and its cache-generation endpoints use the held Activity reader.
//! Positive exact rows remain useful under documented visibility; an empty selection proves no actor outcome.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-requests-transact-sql
//! Row-mode parallel reads/writes/logical_reads/row_count are coordinator fields, not whole-query totals.
mod declared;
pub use declared::{CurrentRequestWork, FINISHED_RUNS};

use super::ActivityReader;
use super::census_scope::CensusScope;
use super::participants;
use super::participants::{Check, RequestState, payloads};
use crate::local_source::Context;
use crate::plan_cache::definitions::MssqlModuleParameters;
use crate::plan_cache::reads::cached_statements::{self, CachedText};
use crate::plan_cache::reads::runs_missing::why_missing;
use crate::plan_cache::runtime::CachedStatementContext;
use crate::query_store::reads::payload::Payload;
use crate::request_work::MssqlCurrentPlanUnavailable;
use crate::request_work::execution_profile::projection::OriginalCacheInputs;
use crate::request_work::original::{
    MssqlCurrentRequestPlan, MssqlCurrentRequestWork, MssqlCurrentRequestWorkObservation, NativeCurrentWorkRead,
    redact_showplan_payload_in, request_plan,
};
use crate::row::NativeRow;
use crate::row::{boolean, decode_row, integer, invalid_data, optional_code, optional_count, optional_number_id, text};
use crate::session::{ReadError, SqlServerSession, is_out_of_tempdb};
use crate::sql_parameter::SqlParameter;
use crate::statement_texts::{WantedText, text_without_names};
use culprit_model::coverage::{SourcePart, WhyPartial};
use culprit_model::dialect::GrammarProfile;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::time::canonical_time;
use culprit_model::{ActivityKey, Error, ErrorCode, NativeIdentity, ObservationBounds, Result, StateSourceCoverage};
use culprit_protocol::request_work::{FocusedRequestOutcome, RequestOrigin};
use culprit_protocol::{CollectionBudget, CollectionStop};
use std::time::Duration;

pub const SOURCE: &str = crate::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id;
pub struct Point {
    pub check: Check,
    pub work: Option<MssqlCurrentRequestWork>,
    /// The database that the request works in. One that the login can't see has only its number.
    pub database: Option<String>,
    /// The columns whose number the work lacks.
    pub unread: Vec<String>,
}
pub struct CachePoint {
    at: String,
    selected: Result<Box<CachedText>, MssqlCurrentPlanUnavailable>,
    bodies: payloads::Bodies,
    /// The whole row, if it shows the header of the module. What that declares is only known with the finished runs.
    module: Option<NativeRow>,
}
/// What the cache knows of the plan that the request itself names.
fn cached_text(
    row: &NativeRow,
    recorded: &NativeIdentity,
    grammar: &GrammarProfile,
) -> Result<Result<Box<CachedText>, MssqlCurrentPlanUnavailable>> {
    let Some(database) = crate::row::optional_integer(row, "database_id")? else {
        return Ok(Err(MssqlCurrentPlanUnavailable::NotObserved));
    };
    if recorded.qualifiers.get("database_id") != Some(&database.to_string()) {
        return Ok(Err(MssqlCurrentPlanUnavailable::Unsupported));
    }
    Ok(Ok(Box::new(cached_statements::text_in(row, grammar)?)))
}
/// The finished runs of exactly this plan and this statement.
fn finished_run(
    row: &NativeRow,
    text: CachedText,
    recorded: &NativeIdentity,
    plan: &NativeIdentity,
) -> Result<Box<CachedStatementContext>> {
    let context = text.with_runs(row)?;
    if !context.is_statement(recorded)
        || !request_plan(plan).is_some_and(|plan| context.identity.plan_handle.is_same(&plan))
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(Box::new(context))
}
enum ModuleRead {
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
        let scope = admit(&before, origin)?;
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
                if let Some(caches) = caches {
                    let cached = self.cached_work(caches, recorded, work.request_plan.as_ref()).await?;
                    (statement, work.current_plan) = (cached.statement, cached.plan);
                }
                self.unread.extend(first.unread);
                observations.push(MssqlCurrentRequestWorkObservation {
                    observed_at: first.check.at,
                    actor: origin.actor.clone(),
                    database: first.database.ok_or_else(invalid_data)?,
                    scope: scope.of_a_request(),
                    statement_identity: recorded.clone(),
                    statement,
                    work: Box::new(work),
                });
            }
        }
        let after = Box::new(before.recheck(&mut self.io, &self.host, self.port).await?);
        let context = scope.native_context(&before, &after)?;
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

    /// What both looks at the cache say together, and then whether a run of that plan has ended.
    pub async fn cached_work(
        &mut self,
        (left, right): (CacheReading, CacheReading),
        statement: &NativeIdentity,
        plan: Option<&NativeIdentity>,
    ) -> Result<CachedWork> {
        let seen = SeenTwice::of(left, right, plan, self.io.engine())?;
        let (plan, original) = match (seen.plan, plan) {
            (Ok(seen), Some(plan)) => self.with_finished_runs(seen, statement, plan).await?,
            (Ok(_), None) => return Err(invalid_data()),
            (Err(reason), _) => (MssqlCurrentRequestPlan::Unavailable { reason }, None),
        };
        Ok(CachedWork { statement: seen.statement, plan, original })
    }

    /// Whether a run of this plan has ended. Only what needs the answer is asked after it, because the view can take long,
    /// or belong to a role that the login lacks. The request, its text and its plan are known by then.
    async fn with_finished_runs(
        &mut self,
        seen: SeenPlan,
        statement: &NativeIdentity,
        plan: &NativeIdentity,
    ) -> Result<(MssqlCurrentRequestPlan, Option<Box<OriginalCacheInputs>>)> {
        let SeenPlan { observed_from, observed_until, payload, text, original } = seen;
        let origin = text.origin;
        let connection = self.connection_generation();
        let asked = payloads::finished_runs_of(statement, plan, &observed_from)?;
        let rows = match self.io.query(payloads::finished_runs(), asked, 2).await.map_err(ReadError::into_error) {
            Ok(rows) => rows,
            Err(error) => {
                let limit = Duration::from_millis(self.options.budget.statement_timeout_ms.into());
                let missing = why_missing(&self.io, connection, limit, error)?;
                let plan = payload;
                let plan =
                    MssqlCurrentRequestPlan::RunsUnknown { observed_from, observed_until, origin, plan, missing };
                return Ok((plan, None));
            }
        };
        let plan = match rows.as_slice() {
            [] => MssqlCurrentRequestPlan::NoFinishedRun { observed_from, observed_until, origin, plan: payload },
            [row] if boolean(row, "compiled_later")? => {
                MssqlCurrentRequestPlan::Unavailable { reason: MssqlCurrentPlanUnavailable::ChangedDuringRead }
            }
            [row] => {
                let context = finished_run(row, *text, statement, plan)?;
                let original = original.map(|original| original.with_runs(&context)).transpose()?.flatten();
                let plan = MssqlCurrentRequestPlan::Observed { observed_from, observed_until, context, plan: payload };
                return Ok((plan, original));
            }
            _ => MssqlCurrentRequestPlan::Unavailable { reason: MssqlCurrentPlanUnavailable::Ambiguous },
        };
        Ok((plan, None))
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
        cached_statements::acquisition_frame::require_role(row, role)?;
        let check = Check::decode(row)?;
        if check.ordinal != 0 {
            return Err(invalid_data());
        }
        let (found, unread) = decode_row(row, |row| {
            let Some(native_database_id) = optional_number_id::<u32>(row, "work_database_id")? else { return Ok(None) };
            let name = crate::row::optional_text(row, "work_database_name")?;
            let database = name.unwrap_or_else(|| native_database_id.to_string());
            let work = MssqlCurrentRequestWork {
                native_database_id,
                database_writable: crate::row::database_writable_field(row, "work_updateability")?,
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
            };
            Ok(Some((work, database)))
        })?;
        let (work, database) = found.unzip();
        if let Some(work) = &work
            && check.selector().is_some_and(|(_, statement)| {
                statement.qualifiers.get("database_id") != Some(&work.native_database_id.to_string())
            })
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(Point { check, work, database, unread })
    }

    async fn current_work_cache_pair(
        &mut self,
        origin: RequestOrigin<'_>,
        plan: &NativeIdentity,
        role: Option<bool>,
    ) -> Result<(CacheReading, CacheReading)> {
        let left = self.current_work_cache(origin, plan, role).await?;
        // Failure, cancellation or unconfirmed work returns immediately; it never dispatches the second read.
        let right = match left.reason() {
            Some(reason) => CacheReading::Unavailable(reason),
            None => self.current_work_cache(origin, plan, role).await?,
        };
        Ok((left, right))
    }
    pub async fn current_work_cache(
        &mut self,
        origin: RequestOrigin<'_>,
        plan: &NativeIdentity,
        role: Option<bool>,
    ) -> Result<CacheReading> {
        match self.selected_cache(origin, plan, role, payloads::Kind::CurrentRequest).await {
            Err(error) if is_out_of_tempdb(&error) => self.text_without_tempdb(origin.recorded_statement()?).await,
            read => read,
        }
    }

    /// Whoever looks for the request that fills tempdb needs its text most, and that needs no page there.
    async fn text_without_tempdb(&mut self, statement: &NativeIdentity) -> Result<CacheReading> {
        let largest = payload_allowance(&self.options.budget)?.0.try_into().unwrap_or(u32::MAX);
        let wanted = WantedText::statement(statement, largest).ok_or_else(invalid_data)?;
        let text = text_without_names(&mut self.io, wanted).await?;
        Ok(CacheReading::TextAlone(text.map_or_else(Payload::Unavailable, Payload::Text)))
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
            cached_statements::acquisition_frame::require_role(row, role)?;
            if integer(row, "ordinal")? != 0 {
                return Err(invalid_data());
            }
        }
        if rows.len() > 1 {
            return Ok(CacheReading::Unavailable(MssqlCurrentPlanUnavailable::Ambiguous));
        }
        let Some(row) = rows.into_iter().next() else {
            return Ok(CacheReading::Unavailable(MssqlCurrentPlanUnavailable::NotObserved));
        };
        Ok(CacheReading::Observed(Box::new(CachePoint {
            at: canonical_time(&text(&row, "observed_at")?)?,
            selected: cached_text(&row, recorded, self.io.engine().grammar())?,
            bodies: payloads::decode(&row, allowance.0, allowance.1)?,
            module: matches!(projection, payloads::Kind::CurrentExecutionInputs).then_some(row),
        })))
    }
}

pub enum CacheReading {
    Observed(Box<CachePoint>),
    /// Tempdb had no page for the question about the plan.
    TextAlone(Payload),
    Unavailable(MssqlCurrentPlanUnavailable),
}
impl CacheReading {
    /// Why it has no plan. Nobody looks a second time then.
    fn reason(&self) -> Option<MssqlCurrentPlanUnavailable> {
        match self {
            Self::Observed(_) => None,
            Self::TextAlone(_) => Some(MssqlCurrentPlanUnavailable::TempdbFull),
            Self::Unavailable(reason) => Some(*reason),
        }
    }
}
/// The text and the plan of a request, and what the cache knows of its earlier runs.
pub struct CachedWork {
    pub statement: DefinitionPayload,
    pub plan: MssqlCurrentRequestPlan,
    pub original: Option<Box<OriginalCacheInputs>>,
}
/// The text and the plan of a request after both looks at them.
struct SeenTwice {
    statement: DefinitionPayload,
    plan: Result<SeenPlan, MssqlCurrentPlanUnavailable>,
}
/// Both looks found the same plan.
struct SeenPlan {
    observed_from: String,
    observed_until: String,
    payload: DefinitionPayload,
    text: Box<CachedText>,
    original: Option<OriginalTexts>,
}
/// The module, the statement and the plan as the server has them. No record keeps them.
struct OriginalTexts {
    /// From both looks.
    module: [NativeRow; 2],
    statement: String,
    plan: String,
}
impl OriginalTexts {
    /// None if the server hides what the module declares.
    fn with_runs(self, context: &CachedStatementContext) -> Result<Option<Box<OriginalCacheInputs>>> {
        let [first, last] = self.module.each_ref().map(|row| ModuleRead::from_row(row, context));
        let module_parameters = match (first?, last?) {
            (ModuleRead::Observed(first), ModuleRead::Observed(last)) if first == last => first,
            (ModuleRead::Observed(_), ModuleRead::Observed(_)) => return Err(CollectionStop::SourceChanged.error()),
            _ => return Ok(None),
        };
        let Self { statement, plan, .. } = self;
        Ok(Some(Box::new(OriginalCacheInputs { context: context.clone(), module_parameters, statement, plan })))
    }
}
impl SeenTwice {
    fn of(
        left: CacheReading,
        right: CacheReading,
        request_plan: Option<&NativeIdentity>,
        engine: culprit_model::Engine,
    ) -> Result<Self> {
        let shown = |text| match text {
            Payload::Text(raw) => DefinitionPayload::sql_with_grammar(&raw, engine.grammar()),
            Payload::Unavailable(reason) => DefinitionPayload::Unavailable { reason },
        };
        let (left, right) = match (left, right) {
            (CacheReading::Observed(left), CacheReading::Observed(right)) => (*left, *right),
            (CacheReading::TextAlone(text), _) | (_, CacheReading::TextAlone(text)) => {
                return Ok(Self { statement: shown(text), plan: Err(MssqlCurrentPlanUnavailable::TempdbFull) });
            }
            (CacheReading::Unavailable(reason), _) | (_, CacheReading::Unavailable(reason)) => {
                let statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
                return Ok(Self { statement, plan: Err(reason) });
            }
        };
        if ObservationBounds::new(&left.at, &right.at).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let same_text = left.bodies.statement.text() == right.bodies.statement.text();
        let same_plan = left.bodies.plan.text() == right.bodies.plan.text();
        // Without the same plan twice nobody sees this either, because there is no plan to show then.
        let original = left.module.zip(right.module).filter(|_| same_text).and_then(|(first, last)| {
            let statement = left.bodies.statement.text()?.to_owned();
            Some(OriginalTexts { module: [first, last], statement, plan: left.bodies.plan.text()?.to_owned() })
        });
        let changed = || DefinitionPayload::Unavailable { reason: PayloadUnavailable::SourceUnavailable };
        let statement = if same_text { shown(left.bodies.statement) } else { changed() };
        let text = match (left.selected, right.selected) {
            (Err(reason), _) | (_, Err(reason)) => Err(reason),
            // Only its handle and its text say that it's still the same plan. Its generation comes later.
            (Ok(first), Ok(last)) if request_plan.is_some() && first == last && same_plan => Ok(first),
            _ => Err(MssqlCurrentPlanUnavailable::ChangedDuringRead),
        };
        let payload = match left.bodies.plan {
            _ if !same_plan => changed(),
            Payload::Text(raw) => redact_showplan_payload_in(&raw, engine.grammar()),
            Payload::Unavailable(reason) => DefinitionPayload::Unavailable { reason },
        };
        let (observed_from, observed_until) = (left.at, right.at);
        let plan = text.map(|text| SeenPlan { observed_from, observed_until, payload, text, original });
        Ok(Self { statement, plan })
    }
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
/// What the question looks at, if the read came to where the poll saw the request.
///
/// A managed instance has all of these views and columns, and wants `VIEW SERVER STATE` for them:
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-requests-transact-sql
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-query-stats-transact-sql
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-query-profiles-transact-sql
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-workers-transact-sql
pub fn admit(context: &Context, origin: RequestOrigin<'_>) -> Result<CensusScope> {
    if !context.activity.version()?.supports_catalog() {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    context.require_session_of(origin.partition)?;
    if context.connection_generation().is_none_or(|n| n == 0) {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let scope = CensusScope::of_request(&origin)?;
    let current = scope.native_context(context, context)?;
    let runs_in = origin.recorded_statement()?.qualifiers.get("database_id");
    if !origin.follows_scope(&current)
        || scope.only_database(context.database_id).is_some_and(|id| runs_in != Some(&id.to_string()))
        || ObservationBounds::new(origin.observed_at, &current.observed_from).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(scope)
}
pub(crate) fn point_sql() -> String {
    participants::participant_query_with_declarations(
        ",@culprit_request_updateability AS updateability,r.database_id AS work_database_id,DB_NAME(r.database_id) AS work_database_name,CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(r.database_id),N'Updateability')) AS work_updateability,r.total_elapsed_time AS work_elapsed_ms,r.cpu_time AS work_cpu_ms,r.reads AS work_reads,r.writes AS work_writes,r.logical_reads AS work_logical_reads,r.row_count AS work_rows_returned",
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
