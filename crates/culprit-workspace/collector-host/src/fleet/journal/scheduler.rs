//! Admission updates share the existing owned SQLite journal; each native turn changes only its bounded rows.
use super::*;
use crate::failure::journal_failure;
use crate::fleet::admission_state::{
    Delay, FocusFamilyMutation, FocusFamilyState, FocusMutation, FocusState, FocusStatus, JobState,
    MAX_FOCUSED_FAMILIES, MAX_FOCUSED_JOBS, MAX_SCHEDULE_FAMILIES, MAX_SCHEDULED_JOBS, ResourceState, ScheduleClock,
    ScheduleState, ScheduleUpdate, WorkKey,
};
use crate::fleet::scheduler::Scheduler;
use culprit_model::{error_detail::DeliveryProblem, locate_error};
use culprit_protocol::collector_fleet::MAX_FLEET_TARGETS;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

const MAX_ADMISSION_ROW_BYTES: usize = 4096;
const MAX_ADMISSION_BYTES: usize = 16 * 1024 * 1024;

impl<D: ScheduleDomain> ScheduleJournal<D> {
    pub async fn scheduler(&self) -> Result<Option<ScheduleState>> {
        self.files.run(|| |files| files.scheduler()).await
    }
    pub async fn initialize_scheduler(&self, state: ScheduleState) -> Result<ScheduleClock> {
        self.files.run(|| move |files| files.initialize_scheduler(state)).await
    }
    pub async fn update_scheduler(&self, state: ScheduleUpdate) -> Result<ScheduleClock> {
        self.files.run(|| move |files| files.update_scheduler(state)).await
    }
}
impl<D: ScheduleDomain> Files<D> {
    pub(super) fn scheduler(&self) -> Result<Option<ScheduleState>> {
        let clock = read_clock(&self.connection)?;
        let mut bytes = 0;
        let jobs: BTreeMap<String, JobState> = read_states(
            &self.connection,
            "SELECT substr(id,1,257),substr(state_json,1,4097) FROM admission_jobs LIMIT ?1",
            MAX_SCHEDULED_JOBS,
            &mut bytes,
        )?;
        let resources: BTreeMap<String, ResourceState> = read_states(
            &self.connection,
            "SELECT substr(id,1,257),substr(state_json,1,4097) FROM admission_resources LIMIT ?1",
            MAX_FLEET_TARGETS,
            &mut bytes,
        )?;
        let families: BTreeMap<String, Delay> = read_states(
            &self.connection,
            "SELECT substr(id,1,257),substr(state_json,1,4097) FROM admission_families LIMIT ?1",
            MAX_SCHEDULE_FAMILIES,
            &mut bytes,
        )?;
        let focused: BTreeMap<String, FocusState> = read_states(
            &self.connection,
            "SELECT substr(id,1,257),substr(state_json,1,4097) FROM admission_focused LIMIT ?1",
            MAX_FOCUSED_JOBS,
            &mut bytes,
        )?;
        let focused_families: BTreeMap<String, FocusFamilyState> = read_states(
            &self.connection,
            "SELECT substr(id,1,257),substr(state_json,1,4097) FROM admission_focus_families LIMIT ?1",
            MAX_FOCUSED_FAMILIES,
            &mut bytes,
        )?;
        validate_intents::<D>(&self.connection, &focused)?;
        match clock {
            Some(clock) => Ok(Some(ScheduleState { clock, jobs, resources, families, focused, focused_families })),
            None if jobs.is_empty()
                && resources.is_empty()
                && families.is_empty()
                && focused.is_empty()
                && focused_families.is_empty() =>
            {
                Ok(None)
            }
            None => Err(locate_error!(state_failed())),
        }
    }
    fn initialize_scheduler(&mut self, state: ScheduleState) -> Result<ScheduleClock> {
        if state.clock.revision != 0
            || state.jobs.len() > MAX_SCHEDULED_JOBS
            || state.resources.len() > MAX_FLEET_TARGETS
            || state.families.len() > MAX_SCHEDULE_FAMILIES
            || !state.focused.is_empty()
            || !state.focused_families.is_empty()
        {
            return Err(locate_error!(state_failed()));
        }
        let transaction = self
            .connection
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        if read_clock(&transaction)?.is_some() {
            return Err(locate_error!(state_failed()));
        }
        let rows: i64 = transaction.query_row("SELECT (SELECT count(*) FROM admission_jobs)+(SELECT count(*) FROM admission_resources)+(SELECT count(*) FROM admission_families)+(SELECT count(*) FROM admission_focused)+(SELECT count(*) FROM admission_focus_families)+(SELECT count(*) FROM investigation_intents)", [], |row| row.get(0)).map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        if rows != 0 {
            return Err(locate_error!(state_failed()));
        }
        let mut bytes = 0;
        insert_states(&transaction, "INSERT INTO admission_jobs VALUES(?1,?2)", state.jobs, &mut bytes)?;
        insert_states(&transaction, "INSERT INTO admission_resources VALUES(?1,?2)", state.resources, &mut bytes)?;
        insert_states(&transaction, "INSERT INTO admission_families VALUES(?1,?2)", state.families, &mut bytes)?;
        transaction
            .execute("INSERT INTO admission_clock VALUES(1,?1)", [encode(&state.clock)?])
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        transaction.commit().map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        Ok(state.clock)
    }
    fn update_scheduler(&mut self, state: ScheduleUpdate) -> Result<ScheduleClock> {
        if matches!(state.focused, Some(FocusMutation::Insert { .. } | FocusMutation::Remove { .. })) {
            return Err(locate_error!(state_failed()));
        }
        let transaction = self
            .connection
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        apply_update::<D>(&transaction, &state)?;
        transaction.commit().map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        Ok(state.clock)
    }
}

/// Bring the rows in line with the reads that are `wanted` now. `gone` are the targets that have left.
pub(super) fn change_rows<N: Clone + Eq>(
    connection: &Connection,
    mut saved: ScheduleState,
    mut wanted: Scheduler<N>,
    gone: &BTreeSet<&str>,
) -> Result<()> {
    // The clock stays where the last run left it. Otherwise the reads would be late by the time without a collector.
    let first = wanted.initial_state(Duration::ZERO, saved.clock.wall)?;
    remove_rows(connection, &mut saved, &first, gone)?;
    wanted.shorten(&mut saved)?;
    add_first_rows(connection, saved, first)
}

/// Everything of a target that has left goes with it. A pool goes with its last target, and otherwise keeps its rest.
fn remove_rows(
    connection: &Connection,
    saved: &mut ScheduleState,
    first: &ScheduleState,
    gone: &BTreeSet<&str>,
) -> Result<()> {
    let delete = |table: &str, key: &str| {
        let deleted = connection.execute(&format!("DELETE FROM {table} WHERE id=?1"), [key]);
        match deleted.map_err(|error| journal_failure(locate_error!(state_failed()), &error))? {
            1 => Ok(()),
            _ => Err(locate_error!(state_failed())),
        }
    };
    let mut removed = BTreeSet::new();
    for (key, _) in saved.jobs.extract_if(.., |key, _| !first.jobs.contains_key(key)) {
        delete("admission_jobs", &key)?;
        super::forget_progress(connection, &key)?;
        removed.insert(key);
    }
    for (key, _) in saved.families.extract_if(.., |key, _| !first.families.contains_key(key)) {
        delete("admission_families", &key)?;
    }
    for (key, _) in saved.resources.extract_if(.., |key, _| !first.resources.contains_key(key)) {
        delete("admission_resources", &key)?;
    }
    for pool in saved.resources.values_mut() {
        if pool.last_question.as_ref().is_some_and(|last| gone.contains(last.target.as_str())) {
            pool.last_question = None;
        }
    }
    // The start releases what the queue kept for these questions.
    for (key, _) in saved.focused.extract_if(.., |_, question| gone.contains(question.job.target.as_str())) {
        delete("admission_focused", &key)?;
        delete("investigation_intents", &key)?;
        removed.insert(key);
    }
    for (key, _) in saved.focused_families.extract_if(.., |_, family| gone.contains(family.target.as_str())) {
        delete("admission_focus_families", &key)?;
    }
    // Whether an interrupted read still runs stands in the record of its connection, not here.
    let is_removed = |(WorkKey::Scheduled { key } | WorkKey::Focused { key }): &WorkKey| removed.contains(key);
    if saved.clock.pending_job.as_ref().is_some_and(is_removed) {
        saved.clock.pending_job = None;
    }
    Ok(())
}

/// Add the jobs, pools and timers that aren't saved yet. A turn tells how long its job has waited, so the new ones come
/// before every saved one, and those keep their order.
fn add_first_rows(connection: &Connection, mut saved: ScheduleState, mut first: ScheduleState) -> Result<()> {
    first.jobs.retain(|key, _| !saved.jobs.contains_key(key));
    first.resources.retain(|key, _| !saved.resources.contains_key(key));
    first.families.retain(|key, _| !saved.families.contains_key(key));
    let added = first.jobs.len() as u64;
    if saved.jobs.len() + first.jobs.len() > MAX_SCHEDULED_JOBS
        || saved.resources.len() + first.resources.len() > MAX_FLEET_TARGETS
        || saved.families.len() + first.families.len() > MAX_SCHEDULE_FAMILIES
    {
        return Err(locate_error!(state_failed()));
    }
    for (turn, job) in (0..).zip(first.jobs.values_mut()) {
        job.turn = turn;
    }
    let later = |turn: u64| turn.checked_add(added).ok_or_else(|| locate_error!(state_failed()));
    for (key, job) in &mut saved.jobs {
        job.turn = later(job.turn)?;
        update_state(connection, "UPDATE admission_jobs SET state_json=?1 WHERE id=?2", key, job)?;
    }
    for (key, family) in &saved.families {
        update_state(connection, "UPDATE admission_families SET state_json=?1 WHERE id=?2", key, family)?;
    }
    for (key, pool) in &mut saved.resources {
        if let Some(last) = &mut pool.last_question {
            last.turn = later(last.turn)?;
        }
        update_resource(connection, key, pool)?;
    }
    for (key, focus) in &mut saved.focused {
        focus.turn = later(focus.turn)?;
        update_state(connection, "UPDATE admission_focused SET state_json=?1 WHERE id=?2", key, focus)?;
    }
    let mut bytes = 0;
    insert_states(connection, "INSERT INTO admission_jobs VALUES(?1,?2)", first.jobs, &mut bytes)?;
    insert_states(connection, "INSERT INTO admission_resources VALUES(?1,?2)", first.resources, &mut bytes)?;
    insert_states(connection, "INSERT INTO admission_families VALUES(?1,?2)", first.families, &mut bytes)?;
    let clock = ScheduleClock {
        revision: saved.clock.revision.checked_add(1).ok_or_else(|| locate_error!(state_failed()))?,
        sequence: later(saved.clock.sequence)?,
        wall: first.clock.wall,
        pending_job: saved.clock.pending_job,
    };
    connection
        .execute("UPDATE admission_clock SET state_json=?1 WHERE id=1", [encode(&clock)?])
        .map(drop)
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))
}

pub(super) fn apply_update<D: ScheduleDomain>(connection: &Connection, state: &ScheduleUpdate) -> Result<()> {
    let previous = read_clock(connection)?.ok_or_else(|| locate_error!(state_failed()))?;
    if previous.revision.checked_add(1) != Some(state.clock.revision)
        || state.clock.sequence < previous.sequence
        || state.clock.sequence > previous.sequence.saturating_add(1)
        || state.clock.wall < previous.wall
    {
        return Err(locate_error!(state_failed()));
    }
    if let Some(pending) = &previous.pending_job {
        let touched = match (&state.job, &state.focused) {
            (Some((key, _)), None) => Some(WorkKey::Scheduled { key: key.clone() }),
            (None, Some(FocusMutation::Update { key, .. })) => Some(WorkKey::Focused { key: key.clone() }),
            _ => None,
        };
        if touched.as_ref() != Some(pending) || state.clock.pending_job.is_some() {
            return Err(locate_error!(state_failed()));
        }
    }
    match (&state.job, &state.focused, &state.focused_family) {
        (Some(_), None, None) if state.family.is_some() => {}
        (None, Some(_), _) if state.family.is_none() => {}
        (None, None, Some(FocusFamilyMutation::Remove { .. }))
            if state.family.is_none() && previous.pending_job.is_none() && state.clock.pending_job.is_none() => {}
        _ => return Err(locate_error!(state_failed())),
    }
    if let Some((key, job)) = &state.job {
        if state.clock.pending_job.as_ref().is_some_and(|pending| pending != &WorkKey::Scheduled { key: key.clone() }) {
            return Err(locate_error!(state_failed()));
        }
        update_state(connection, "UPDATE admission_jobs SET state_json=?1 WHERE id=?2", key, job)?;
    }
    if let Some(mutation) = &state.focused {
        apply_focus::<D>(connection, state, mutation)?;
    }
    update_resource(connection, &state.resource.0, &state.resource.1)?;
    if let Some((key, family)) = &state.family {
        update_state(connection, "UPDATE admission_families SET state_json=?1 WHERE id=?2", key, family)?;
    }
    if let Some(mutation) = &state.focused_family {
        apply_family(connection, mutation)?;
    }
    connection
        .execute("UPDATE admission_clock SET state_json=?1 WHERE id=1", [encode(&state.clock)?])
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    Ok(())
}

fn apply_focus<D: ScheduleDomain>(
    connection: &Connection,
    update: &ScheduleUpdate,
    mutation: &FocusMutation,
) -> Result<()> {
    if let FocusMutation::Insert { state, .. } | FocusMutation::Update { state, .. } = mutation {
        let Some(FocusFamilyMutation::Upsert { key, state: family }) = &update.focused_family else {
            return Err(locate_error!(state_failed()));
        };
        if *key != state.job.family
            || family.target != state.job.target
            || family.recipe_id != state.job.recipe_id
            || family.cooldown_seconds < state.job.cooldown_seconds
        {
            return Err(locate_error!(state_failed()));
        }
    }
    match mutation {
        FocusMutation::Insert { key, state } => {
            if update.clock.pending_job.is_some()
                || state.status != FocusStatus::Pending
                || state.attempts != 0
                || state.failures != 0
                || state.last_attempt.is_some()
            {
                return Err(locate_error!(state_failed()));
            }
            validate_focus::<D>(connection, key, state, &update.resource.0)?;
            let count: u32 = connection
                .query_row("SELECT count(*) FROM admission_focused", [], |row| row.get(0))
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            if count as usize >= MAX_FOCUSED_JOBS {
                return Err(locate_error!(DeliveryProblem::Capacity.error()));
            }
            connection
                .execute("INSERT INTO admission_focused VALUES(?1,?2)", params![key, encode(state)?])
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        }
        FocusMutation::Update { key, state } => {
            validate_focus::<D>(connection, key, state, &update.resource.0)?;
            let before: String = connection
                .query_row("SELECT state_json FROM admission_focused WHERE id=?1", [key], |row| row.get(0))
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            let before: FocusState = decode(&before)?;
            if before.job != state.job
                || matches!(before.status, FocusStatus::Completed { .. }) && before.status != state.status
            {
                return Err(locate_error!(state_failed()));
            }
            if (state.status == FocusStatus::Admitted)
                != (update.clock.pending_job.as_ref() == Some(&WorkKey::Focused { key: key.clone() }))
            {
                return Err(locate_error!(state_failed()));
            }
            update_state(connection, "UPDATE admission_focused SET state_json=?1 WHERE id=?2", key, state)?;
        }
        FocusMutation::Remove { key } => {
            if update.clock.pending_job.is_some() {
                return Err(locate_error!(state_failed()));
            }
            let changed = connection
                .execute("DELETE FROM admission_focused WHERE id=?1", [key])
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            if changed != 1 {
                return Err(locate_error!(state_failed()));
            }
        }
    }
    Ok(())
}
fn validate_focus<D: ScheduleDomain>(
    connection: &Connection,
    key: &str,
    state: &FocusState,
    resource: &str,
) -> Result<()> {
    let intent = super::investigations::intent::<D>(connection, key)?.ok_or_else(|| locate_error!(state_failed()))?;
    if !state.is_valid()
        || !state.job.matches(&D::identity(&intent)?)
        || state.job.key != key
        || state.job.resource != resource
    {
        return Err(locate_error!(state_failed()));
    }
    Ok(())
}
fn apply_family(connection: &Connection, mutation: &FocusFamilyMutation) -> Result<()> {
    match mutation {
        FocusFamilyMutation::Upsert { key, state } => {
            if !state.is_valid() || state.key()? != *key {
                return Err(locate_error!(state_failed()));
            }
            let count: u32 = connection
                .query_row("SELECT count(*) FROM admission_focus_families", [], |row| row.get(0))
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            let exists: bool = connection
                .query_row("SELECT EXISTS(SELECT 1 FROM admission_focus_families WHERE id=?1)", [key], |row| row.get(0))
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            if !exists && count as usize >= MAX_FOCUSED_FAMILIES {
                return Err(locate_error!(DeliveryProblem::Capacity.error()));
            }
            connection.execute("INSERT INTO admission_focus_families VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET state_json=excluded.state_json",params![key,encode(state)?]).map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        }
        FocusFamilyMutation::Remove { key } => {
            let mut bytes = 0;
            let focused: BTreeMap<String, FocusState> = read_states(
                connection,
                "SELECT id,state_json FROM admission_focused LIMIT ?1",
                MAX_FOCUSED_JOBS,
                &mut bytes,
            )?;
            if focused.values().any(|state| state.job.family == *key) {
                return Err(locate_error!(state_failed()));
            }
            let changed = connection
                .execute("DELETE FROM admission_focus_families WHERE id=?1", [key])
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            if changed != 1 {
                return Err(locate_error!(state_failed()));
            }
        }
    }
    Ok(())
}
fn validate_intents<D: ScheduleDomain>(connection: &Connection, focused: &BTreeMap<String, FocusState>) -> Result<()> {
    let intents = super::investigations::intents::<D>(connection)?;
    if intents.keys().ne(focused.keys()) {
        return Err(locate_error!(state_failed()));
    }
    for (key, state) in focused {
        if !state.is_valid()
            || !state.job.matches(&D::identity(intents.get(key).ok_or_else(|| locate_error!(state_failed()))?)?)
        {
            return Err(locate_error!(state_failed()));
        }
    }
    Ok(())
}
fn insert_states<T: Serialize>(
    connection: &Connection,
    query: &str,
    states: BTreeMap<String, T>,
    bytes: &mut usize,
) -> Result<()> {
    for (key, state) in states {
        let json = encode(&state)?;
        *bytes = bytes.checked_add(key.len() + json.len()).ok_or_else(|| locate_error!(state_failed()))?;
        if *bytes > MAX_ADMISSION_BYTES {
            return Err(locate_error!(state_failed()));
        }
        connection
            .execute(query, params![key, json])
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    }
    Ok(())
}
fn update_resource(connection: &Connection, key: &str, pool: &ResourceState) -> Result<()> {
    update_state(connection, "UPDATE admission_resources SET state_json=?1 WHERE id=?2", key, pool)
}

fn update_state(connection: &Connection, query: &str, key: &str, state: &impl Serialize) -> Result<()> {
    let changed = connection
        .execute(query, params![encode(state)?, key])
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    if changed != 1 {
        return Err(locate_error!(state_failed()));
    }
    Ok(())
}
pub(super) fn read_clock(connection: &Connection) -> Result<Option<ScheduleClock>> {
    let json: Option<String> = connection
        .query_row("SELECT substr(state_json,1,4097) FROM admission_clock WHERE id=1", [], |row| row.get(0))
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    json.map(|json| decode(&json)).transpose()
}
fn read_states<T: DeserializeOwned>(
    connection: &Connection,
    query: &str,
    maximum: usize,
    bytes: &mut usize,
) -> Result<BTreeMap<String, T>> {
    let mut statement = connection
        .prepare(query)
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    let limit = maximum
        .checked_add(1)
        .and_then(|value| i64::try_from(value).ok())
        .ok_or_else(|| locate_error!(state_failed()))?;
    let mut rows = statement
        .query([limit])
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    let mut states = BTreeMap::new();
    while let Some(row) =
        rows.next().map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?
    {
        let key: String =
            row.get(0).map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        let json: String =
            row.get(1).map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        *bytes = bytes.checked_add(key.len() + json.len()).ok_or_else(|| locate_error!(state_failed()))?;
        if states.len() == maximum || key.is_empty() || key.len() > 256 || *bytes > MAX_ADMISSION_BYTES {
            return Err(locate_error!(state_failed()));
        }
        let state = decode(&json)?;
        if states.insert(key, state).is_some() {
            return Err(locate_error!(state_failed()));
        }
    }
    Ok(states)
}
pub(super) fn encode(value: &impl Serialize) -> Result<String> {
    encode_state(value, MAX_ADMISSION_ROW_BYTES)
}
pub(super) fn decode<T: DeserializeOwned>(json: &str) -> Result<T> {
    if json.len() > MAX_ADMISSION_ROW_BYTES {
        return Err(locate_error!(state_failed()));
    }
    serde_json::from_str(json).map_err(|_| locate_error!(state_failed()))
}
