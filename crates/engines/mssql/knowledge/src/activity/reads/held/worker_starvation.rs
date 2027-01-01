//! Finite worker-resource questions use the held Activity reader and its source/participant/SQL owners.
//! An error in one of its questions stops this source, except in the one for the texts, which only add to the answer.
//! A missing request never means ended/recovered under filtered visibility.
use super::participants::{Check, RequestState, checks_in_a_batch, withhold_conflicting_locators};
use super::{
    ActivityContext, ActivityFrame, ActivityReader, ActivityRecord, NativeStatement, rows, visibility::refused,
};
use crate::local_source::HiddenServer;
use crate::request_work::execution_profile::MssqlSelectedWorkerPoint;
use crate::request_work::task_space::{TaskRequestCheck, TaskRequestContext, TaskRequestState};
use crate::request_work::workers::{
    MAX_WORKER_TASKS, MAX_WORKER_WAITERS, MssqlWorkerBinding, MssqlWorkerTask, MssqlWorkerWait, NativeWorkerRequest,
    NativeWorkerStarvationPoint, WorkerReadScope,
};
use crate::row::NativeRow;
use crate::row::{boolean, decode_row, integer, invalid_data};
use crate::session::{self, ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::{ActivityKey, Error, ErrorCode, ObservationBounds, Result, SharedResourceKind, t};
use culprit_protocol::activity::fitting_parts;
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};
use std::collections::{BTreeMap, BTreeSet};
mod declared;
pub mod decode;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod sql;
pub use declared::WorkerStarvation;

struct Population {
    at: String,
    tasks: Vec<MssqlWorkerTask>,
    waits: Vec<MssqlWorkerWait>,
    frame: ActivityFrame,
    /// The requests that went on to another statement while their tasks were listed.
    went_on: BTreeSet<ActivityKey>,
    tasks_limited: bool,
    waits_limited: bool,
    partly_visible: bool,
}
/// The inventory and its participant checks, with the verified source at completion.
struct Answer {
    population: Population,
    before: BTreeMap<usize, Check>,
    after: BTreeMap<usize, Check>,
    /// The server and its database at the end of the batch.
    owner: crate::local_source::Context,
}
/// One row more of each kind than the read keeps tells it that there were more.
fn population_parameters(cap: usize) -> Vec<SqlParameter> {
    [population_rows(cap), cap + 1, cap + 1].map(|limit| SqlParameter::Integer(limit as i64)).to_vec()
}
fn population_rows(cap: usize) -> usize {
    2 * (cap + 1) + 1
}
impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn capture_worker_starvation(
        &mut self,
        expected: &WorkerReadScope,
    ) -> Result<(NativeWorkerStarvationPoint, HiddenServer)> {
        if self.observed || !expected.is_valid() {
            return Err(invalid_data());
        }
        self.observed = true;
        let owner = super::database_context::initial(self).await?;
        if let WorkerReadScope::Local(asked) = expected {
            owner.require_place(asked)?;
        }
        owner.require_sessions()?;
        if owner.connection_generation().is_none_or(|generation| generation == 0) {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        if !owner.activity.version()?.supports_worker_starvation() {
            return Err(Error::new(ErrorCode::Unsupported, t!("collection.unsupported")));
        }
        execution_context(&owner, &owner, expected)?;
        self.admit_investigation(&owner).await?;
        self.options.identity = super::IdentityDetail::for_native_edition(owner.activity.edition);
        let Answer { mut population, before, after, owner: final_owner } = self.worker_answer(&owner).await?;
        let context = execution_context(&owner, &final_owner, expected)?;
        let sessions = population.frame.records.iter().map(|record| &record.facts.key.session);
        let hidden = owner.hides(&final_owner, &sessions.collect::<Vec<_>>(), &context.partition)?;
        expected.check_answer(&context, hidden.start())?;
        let selected = population
            .frame
            .records
            .iter()
            .enumerate()
            .filter(|(index, record)| {
                let ran_it = |check: &Check| check.request_state(record) == RequestState::SameStatement;
                [&before, &after].into_iter().all(|checks| checks.get(index).is_some_and(ran_it))
            })
            .map(|(_, record)| record.facts.key.clone())
            .collect::<BTreeSet<_>>();
        // The source and requests have been checked. If the optional text cannot be read,
        // retain the workers and say why each statement is unavailable.
        let targets = self.wanted_texts(&population.frame, &selected, false, self.options.budget.max_sql_bytes)?;
        let read = crate::statement_texts::participant_texts(&mut self.io, &targets.wanted).await?;
        targets.attach(&mut population.frame, read);
        let requests = checked_requests(population.frame, &before, &after);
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
        Ok((point, hidden))
    }
    async fn worker_answer(&mut self, owner: &crate::local_source::Context) -> Result<Answer> {
        let cap = self.worker_cap(2)?;
        let sql = sql::answer(self.options.identity, owner.activity.request_page_server_read_capability);
        let (chosen, rows) = (2 * (cap + 1), population_rows(cap));
        let [before, tasks, after] =
            session::results(&mut self.io, &sql, population_parameters(cap), [chosen, rows, chosen])
                .await
                .map_err(ReadError::into_error)
                .map_err(refused)?;
        let population = self.worker_population(owner, cap, &tasks)?;
        let before = checks_in_a_batch(&population.frame, &before)?;
        let after = checks_in_a_batch(&population.frame, &after)?;
        let owner = super::database_context::final_proof(self, owner, crate::local_source::Detail::Activity).await?;
        Ok(Answer { population, before, after, owner })
    }
    pub async fn selected_worker_point(
        &mut self,
        owner: &crate::local_source::Context,
        key: &ActivityKey,
    ) -> Result<MssqlSelectedWorkerPoint> {
        let cap = self.worker_cap(4)?;
        let request = key.request.as_ref().ok_or_else(invalid_data)?;
        let mut parameters = population_parameters(cap);
        parameters.push(SqlParameter::Integer(key.session.id.parse().map_err(|_| invalid_data())?));
        parameters.push(SqlParameter::Integer(request.id.parse().map_err(|_| invalid_data())?));
        let sql = sql::of_request(self.options.identity, owner.activity.request_page_server_read_capability);
        let native = self
            .io
            .query(&sql, parameters, population_rows(cap))
            .await
            .map_err(ReadError::into_error)
            .map_err(refused)?;
        let population = self.worker_population(owner, cap, &native)?;
        self.has_every_row()?;
        // This answer is about one statement, and some of these tasks can have run another one.
        if population.went_on.contains(key) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(MssqlSelectedWorkerPoint {
            observed_at: population.at,
            tasks: population.tasks,
            limited: population.tasks_limited,
        })
    }
    /// How many tasks, and how many waits for a worker, the read keeps.
    fn worker_cap(&self, divisor: usize) -> Result<usize> {
        let rows = self.options.budget.max_snapshot_rows as usize / divisor;
        match rows.min(MAX_WORKER_TASKS).min(MAX_WORKER_WAITERS) {
            0 => Err(CollectionStop::RowLimit.error()),
            cap => Ok(cap),
        }
    }
    fn worker_population(
        &mut self,
        owner: &crate::local_source::Context,
        cap: usize,
        native: &[NativeRow],
    ) -> Result<Population> {
        let first = native.first().ok_or_else(invalid_data)?;
        let context = ActivityContext::decode(first, &self.host, self.port, self.options.identity)?;
        if !owner.matches_frame(&context) || ObservationBounds::new(&owner.activity.at, &context.at).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let documented = boolean(first, "worker_visibility")?;
        let mut listed = Vec::new();
        let mut task_rows = 0;
        let mut wait_rows = 0;
        for row in native {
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
            listed.push((listed.len(), row));
        }
        // Without the documented right SQL Server may answer with a part. An empty part can't mean that nothing ran.
        if !documented && task_rows + wait_rows == 0 {
            return Err(refused(Error::new(ErrorCode::PermissionDenied, t!("provider.mssql.workers.visibility"))));
        }
        // A task that waits for more than one thing has a row for each of them, and the first one is enough.
        let part = |(place, row): &(usize, decode::Decoded)| match (&row.task, &row.wait) {
            (Some(task), _) => Some((task.address.clone(), None)),
            (None, wait) => wait.as_ref().map(|wait| (wait.task_address.clone(), Some(*place))),
        };
        let (mut tasks, mut waits, mut named) = (Vec::new(), Vec::new(), Vec::new());
        let mut seen_wait_tasks = BTreeSet::new();
        let rows = fitting_parts(
            listed,
            part,
            |(_, row)| row.request.as_ref().map(|record| &record.facts),
            str::cmp,
            &mut self.unfit,
        )?;
        for (_, row) in rows {
            named.extend(row.request);
            tasks.extend(row.task);
            waits.extend(row.wait.filter(|wait| seen_wait_tasks.insert(wait.task_address.clone())));
        }
        let went_on = withhold_conflicting_locators(&mut named);
        let mut requests = BTreeMap::new();
        for request in named {
            requests.entry(request.facts.key.clone()).or_insert(request);
        }
        let frame = ActivityFrame { context: context.clone(), records: requests.into_values().collect() };
        frame.validate()?;
        Ok(Population {
            at: context.at,
            tasks,
            waits,
            frame,
            went_on,
            tasks_limited: task_rows > cap,
            waits_limited: wait_rows > cap,
            partly_visible: !documented,
        })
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
    if !expected.is_place_of(&context) {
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
