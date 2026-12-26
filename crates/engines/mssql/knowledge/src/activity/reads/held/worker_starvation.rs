//! Finite worker-resource questions use the held Activity reader and its source/participant/SQL owners.
//! All native errors stop this source; a missing request never means ended/recovered under filtered visibility.
use super::participants::{Check, RequestState};
use super::{
    ActivityContext, ActivityFrame, ActivityReader, ActivityRecord, NativeStatement, rows, visibility::refused,
};
use crate::request_work::execution_profile::MssqlSelectedWorkerPoint;
use crate::request_work::task_space::{TaskRequestCheck, TaskRequestContext, TaskRequestState};
use crate::request_work::workers::{
    MAX_WORKER_TASKS, MAX_WORKER_WAITERS, MssqlWorkerBinding, MssqlWorkerTask, MssqlWorkerWait, NativeWorkerRequest,
    NativeWorkerStarvationPoint, WorkerReadScope,
};
use crate::row::NativeRow;
use crate::row::{boolean, decode_row, integer, invalid_data};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::{ActivityKey, Error, ErrorCode, ObservationBounds, Result, SharedResourceKind, t};
use culprit_protocol::activity::ActivityDetailStatus;
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};
use std::collections::{BTreeMap, BTreeSet};
pub mod decode;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod sql;

pub struct Capture {
    pub owner: crate::local_source::Context,
    pub point: NativeWorkerStarvationPoint,
}
struct Population {
    at: String,
    tasks: Vec<MssqlWorkerTask>,
    waits: Vec<MssqlWorkerWait>,
    frame: ActivityFrame,
    tasks_limited: bool,
    waits_limited: bool,
    partly_visible: bool,
}
impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn capture_worker_starvation(&mut self, expected: &WorkerReadScope) -> Result<Capture> {
        if self.observed || !expected.is_valid() {
            return Err(invalid_data());
        }
        self.observed = true;
        let owner = super::database_context::initial(self).await?;
        owner.require_server()?;
        if !owner.is_qualified() || owner.connection_generation().is_none_or(|generation| generation == 0) {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        if !owner.activity.version()?.supports_worker_starvation() {
            return Err(Error::new(ErrorCode::Unsupported, t!("collection.unsupported")));
        }
        let initial = execution_context(&owner, &owner, expected)?;
        if !expected.matches_context(&initial) {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.options.identity = super::IdentityDetail::for_native_edition(owner.activity.edition);
        let mut population = self.worker_population(&owner).await?;
        let indices = (0..population.frame.records.len()).collect::<Vec<_>>();
        let before = self.request_participants(&population.frame, &indices).await?;
        let selected = before
            .iter()
            .filter(|(index, check)| {
                check.request_state(&population.frame.records[**index]) == RequestState::SameStatement
            })
            .map(|(index, _)| population.frame.records[*index].facts.key.clone())
            .collect::<BTreeSet<_>>();
        let detail = self.enrich(&mut population.frame, &selected, false, self.options.budget.max_sql_bytes).await?;
        // The shared enrichment owner can preserve optional SQL failure for interactive callers. This source
        // must not dispatch checks after a native error or silently reacquire a replacement session/SET.
        if let ActivityDetailStatus::Unavailable { code } = detail {
            let mut error = CollectionStop::SourceUnavailable.error();
            error.code = code;
            return Err(error);
        }
        let after = self.request_participants(&population.frame, &indices).await?;
        let requests = checked_requests(population.frame, &before, &after);
        let final_owner = super::database_context::recheck(self, &owner).await?;
        let context = execution_context(&owner, &final_owner, expected)?;
        let worker_scope = match &context.target {
            CollectionTarget::Shared(shared) => shared.clone(),
            _ => owner.source_instance().ok_or_else(|| CollectionStop::SourceUnavailable.error())?,
        };
        let point = NativeWorkerStarvationPoint {
            context,
            worker_scope,
            observed_at: population.at,
            tasks: population.tasks,
            threadpool_waits: population.waits,
            requests,
            tasks_limited: population.tasks_limited,
            waits_limited: population.waits_limited,
            partly_visible: population.partly_visible,
        };
        if !point.is_valid() {
            return Err(invalid_data());
        }
        Ok(Capture { owner, point })
    }
    async fn worker_population(&mut self, owner: &crate::local_source::Context) -> Result<Population> {
        self.worker_population_for(owner, None).await
    }
    pub async fn selected_worker_point(
        &mut self,
        owner: &crate::local_source::Context,
        key: &ActivityKey,
    ) -> Result<MssqlSelectedWorkerPoint> {
        let population = self.worker_population_for(owner, Some(key)).await?;
        Ok(MssqlSelectedWorkerPoint {
            observed_at: population.at,
            tasks: population.tasks,
            limited: population.tasks_limited,
        })
    }
    async fn worker_population_for(
        &mut self,
        owner: &crate::local_source::Context,
        key: Option<&ActivityKey>,
    ) -> Result<Population> {
        let divisor = if key.is_some() { 4 } else { 2 };
        let cap =
            (self.options.budget.max_snapshot_rows as usize / divisor).min(MAX_WORKER_TASKS).min(MAX_WORKER_WAITERS);
        if cap == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        let maximum = 2 * (cap + 1) + 1;
        let mut parameters = vec![
            SqlParameter::Integer(maximum as i64),
            SqlParameter::Integer((cap + 1) as i64),
            SqlParameter::Integer((cap + 1) as i64),
        ];
        let sql = if let Some(key) = key {
            let request = key.request.as_ref().ok_or_else(invalid_data)?;
            parameters.push(SqlParameter::Integer(key.session.id.parse().map_err(|_| invalid_data())?));
            parameters.push(SqlParameter::Integer(request.id.parse().map_err(|_| invalid_data())?));
            sql::observation_for(
                self.options.identity,
                owner.activity.request_page_server_read_capability,
                sql::WorkerSelection::Request,
            )
        } else {
            sql::observation(self.options.identity, owner.activity.request_page_server_read_capability)
        };
        let native = self.io.query(&sql, parameters, maximum).await.map_err(ReadError::into_error).map_err(refused)?;
        let first = native.first().ok_or_else(invalid_data)?;
        let context = ActivityContext::decode(first, &self.host, self.port, self.options.identity)?;
        if !owner.matches_frame(&context) || ObservationBounds::new(&owner.activity.at, &context.at).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let documented = boolean(first, "worker_visibility")?;
        let mut tasks = Vec::new();
        let mut waits = Vec::new();
        let mut seen_wait_tasks = BTreeSet::new();
        let mut requests = BTreeMap::<ActivityKey, ActivityRecord>::new();
        let mut task_rows = 0;
        let mut wait_rows = 0;
        for row in &native {
            if context != ActivityContext::decode(row, &self.host, self.port, self.options.identity)?
                || boolean(row, "worker_visibility")? != documented
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            if matches!(rows::value(row, "worker_row_kind")?, crate::row::Val::Null) {
                continue;
            }
            let kind = integer(row, "worker_row_kind")?;
            let retain = match kind {
                1 => {
                    task_rows += 1;
                    task_rows <= cap
                }
                2 => {
                    wait_rows += 1;
                    wait_rows <= cap
                }
                _ => return Err(invalid_data()),
            };
            if !retain {
                continue;
            }
            let (row, unread) = decode_row(row, |row| decode::row(row, kind))?;
            self.unread.extend(unread);
            if let Some(request) = row.request {
                if let Some(previous) = requests.get(&request.facts.key) {
                    if previous.facts.work() != request.facts.work() {
                        return Err(CollectionStop::SourceChanged.error());
                    }
                } else {
                    requests.insert(request.facts.key.clone(), request);
                }
            }
            tasks.extend(row.task);
            if let Some(wait) = row.wait
                && seen_wait_tasks.insert(wait.task_address.clone())
            {
                waits.push(wait);
            }
        }
        // Without the documented right SQL Server may answer with a part. An empty part can't mean that nothing ran.
        if !documented && task_rows + wait_rows == 0 {
            return Err(refused(Error::new(ErrorCode::PermissionDenied, t!("provider.mssql.workers.visibility"))));
        }
        let frame = ActivityFrame { context: context.clone(), records: requests.into_values().collect() };
        frame.validate()?;
        Ok(Population {
            at: context.at,
            tasks,
            waits,
            frame,
            tasks_limited: task_rows > cap,
            waits_limited: wait_rows > cap,
            partly_visible: !documented,
        })
    }
    pub async fn verify_worker_starvation(
        &mut self,
        owner: &crate::local_source::Context,
        until: &str,
    ) -> Result<bool> {
        let after = super::database_context::recheck(self, owner).await?;
        Ok(owner.same_source(&after) && ObservationBounds::new(until, &after.activity.at).is_some())
    }
}
fn execution_context(
    before: &crate::local_source::Context,
    after: &crate::local_source::Context,
    expected: &WorkerReadScope,
) -> Result<NativeReadContext> {
    let mut context = before.completed(after)?;
    if let WorkerReadScope::Shared(scope) = expected
        && scope.target.kind == SharedResourceKind::Pool
    {
        context.partition = before.partition_of_pool(&scope.target)?;
        context.target = CollectionTarget::Shared(scope.target.clone());
        context.database_writable = None;
    } else if matches!(expected, WorkerReadScope::Shared(_)) {
        let owner = before.source_instance().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        let partition = if let Some(instance) = &before.instance {
            if after.instance.as_ref() != Some(instance) {
                return Err(CollectionStop::SourceChanged.error());
            }
            SourcePartition::InstanceLocal {
                member: Some(instance.identity.clone()),
                epoch: Some(instance.capture_epoch()?),
            }
        } else {
            before.source_partition()?
        };
        context.target = CollectionTarget::Shared(owner);
        context.partition = partition;
        context.database_writable = None;
    }
    if !expected.matches_context(&context) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(context)
}
fn checked_requests(
    frame: ActivityFrame,
    before: &BTreeMap<usize, Check>,
    after: &BTreeMap<usize, Check>,
) -> Vec<NativeWorkerRequest> {
    frame
        .records
        .into_iter()
        .enumerate()
        .map(|(index, mut record)| {
            let check = |values: &BTreeMap<usize, Check>| {
                values.get(&index).map(|check| TaskRequestCheck {
                    observed_at: check.at.clone(),
                    state: match check.request_state(&record) {
                        RequestState::SameStatement => TaskRequestState::SameStatement,
                        RequestState::Changed => TaskRequestState::Changed,
                        RequestState::Missing => TaskRequestState::Missing,
                        RequestState::Unverified => TaskRequestState::Unverified,
                    },
                })
            };
            let before_check = check(before);
            let after_check = check(after);
            if TaskRequestContext::from_checks(true, &before_check, &after_check) != TaskRequestContext::CheckedAtBounds
            {
                record.current_sql = NativeStatement::Unavailable(PayloadUnavailable::Missing);
            }
            NativeWorkerRequest { observation: record.into_redacted_point(), before_check, after_check }
        })
        .collect()
}

#[cfg(test)]
mod tests;
