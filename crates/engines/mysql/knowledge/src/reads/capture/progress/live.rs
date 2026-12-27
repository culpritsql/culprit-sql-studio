//! Existing interactive display and optional native plan inspection; no application statement is executed.
use super::*;
use crate::activity::{ACCESS_DENIED, WITHOUT_A_PLAN, says_that_no_plan_is_ready};
use crate::innodb_transactions::{self, lists::InnodbLists};
use crate::reads::{
    acquire::native_plan::MysqlPlan,
    session::{ended_at_time_limit, missing_reason},
};
use culprit_model::{
    Counter, Error,
    error::DatabaseCode,
    format,
    i18n::{Message, ReportText},
    message,
    plan::PlanKind,
    t,
};

/// What MySQL can say about a running statement, where it says no more.
fn no_operator_progress() -> Message {
    message!("provider.mysql.progress.no_operator_progress")
}

fn plan_unavailable(error: &str) -> Message {
    message!("provider.mysql.progress.plan_unavailable", error = error)
}

/// Why there's no plan. MariaDB says how far the operators are only with the plan, so there's nothing to add.
fn without_plan(flavor: Flavor, why: Message) -> PlanEvidence {
    let note = match flavor {
        Flavor::Mysql => Message::paragraph(vec![no_operator_progress(), why]),
        Flavor::Mariadb => why,
    };
    PlanEvidence { note: Some(note.into()), ..Default::default() }
}

/// Only the query for the plan failed, so the answer keeps the rest. Any other error ends it.
fn plan_refused(flavor: Flavor, error: Error) -> Result<PlanEvidence> {
    let number = match error.diagnostic().and_then(|detail| detail.native_code()) {
        Some(DatabaseCode::Number(number)) => Some(number),
        _ => None,
    };
    let (said, is_late) = (error.message.clone(), ended_at_time_limit(&error));
    if !optional(&error) {
        missing_reason(error)?;
    }
    let why = match (flavor, number) {
        (_, Some(number)) if WITHOUT_A_PLAN.contains(&number) => no_plan(),
        (Flavor::Mysql, Some(ACCESS_DENIED)) => message!("provider.mysql.progress.plan_of_another_login"),
        // Tried on 11.8: for a statement that waits for a row, the server is silent until the wait is over.
        (Flavor::Mariadb, _) if is_late => message!("provider.mysql.progress.no_answer"),
        _ => plan_unavailable(&said),
    };
    Ok(without_plan(flavor, why))
}

fn no_plan() -> Message {
    message!("provider.mysql.progress.no_plan")
}

fn mariadb_no_analyze() -> Message {
    message!("provider.mysql.progress.no_show_analyze")
}

#[cfg(test)]
fn stage_progress_basis() -> String {
    t!("provider.mysql.progress.basis.stages")
}

#[cfg(test)]
fn mariadb_progress_basis() -> String {
    t!("provider.mysql.progress.basis.mariadb")
}

/// The phase a MariaDB statement that reports its progress is in: its `state` and its stage of `stages`.
pub(super) fn mariadb_phase(state: Option<&str>, stage: u64, stages: u64) -> String {
    let staged = stages > 1;
    let (stage, stages) = (format::digits(stage.to_string()), format::digits(stages.to_string()));
    match (state, staged) {
        (Some(state), true) => t!("provider.mysql.progress.state_stage", state = state, stage = stage, stages = stages),
        (Some(state), false) => state.to_string(),
        (None, _) => t!("provider.mysql.progress.stage", stage = stage, stages = stages),
    }
}

/// Culprit asks only a server that says which one it is, because a proxy can send the next statement to another one. MariaDB
/// says it only since some of its releases. Before 10.9 it has no plan of a running statement either way.
pub(super) fn of_an_unknown_server((flavor, version): (Flavor, &str)) -> PlanEvidence {
    match flavor {
        Flavor::Mysql => PlanEvidence::default(),
        Flavor::Mariadb if !crate::activity::live_plan_supported(flavor, version) => {
            without_plan(flavor, mariadb_no_analyze())
        }
        Flavor::Mariadb => without_plan(flavor, message!("provider.mysql.progress.unknown_server")),
    }
}

/// Whether the session is known to wait for a row or in `GET_LOCK()`. Until that's over it doesn't write its plan, and each
/// look would wait for it until the time limit. A session that waits for a table answers at once that it has none.
async fn waits_for_a_lock<R: QueryRead>(reader: &mut R, version: &str, session: u64, state: &str) -> Result<bool> {
    if crate::activity::waits_for_the_application(state) {
        return Ok(true);
    }
    let sql = innodb_transactions::waits_for_a_row_query(session, InnodbLists::of(Flavor::Mariadb, version));
    match reader.read(&sql, vec![], 1).await {
        Ok(rows) => Ok(rows.first().map(|row| row.unsigned("waits")).transpose()?.flatten() == Some(1)),
        // Without the right PROCESS nobody knows, and the time limit has to do.
        Err(error) if optional(&error) => Ok(false),
        Err(error) => missing_reason(error).map(|_| false),
    }
}

pub(super) async fn plan<R: QueryRead>(
    reader: &mut R,
    (flavor, version): (Flavor, &str),
    policy: culprit_model::PlanPolicy,
    session: u64,
    point: &native::StatementPoint,
    with_plan: bool,
    max_plan_bytes: usize,
) -> Result<PlanEvidence> {
    if flavor == Flavor::Mysql && !with_plan {
        return Ok(PlanEvidence::default());
    }
    if !crate::activity::live_plan_supported(flavor, version) {
        return Ok(without_plan(flavor, mariadb_no_analyze()));
    }
    if flavor == Flavor::Mariadb && waits_for_a_lock(reader, version, session, &point.state).await? {
        return Ok(without_plan(flavor, message!("provider.mysql.progress.waits_for_a_lock")));
    }
    let sql = crate::activity::live_plan_sql(flavor, session);
    // MySQL can't prepare it, and it holds nothing but a number.
    let rows = match reader.read(&sql, vec![], 1).await {
        Ok(rows) => rows,
        Err(error) => return plan_refused(flavor, error),
    };
    let Some(json) = rows.first().and_then(|row| row.first_text()) else {
        return Ok(without_plan(flavor, no_plan()));
    };
    if json.len() > max_plan_bytes {
        return Err(CollectionStop::ByteLimit.error());
    }
    if flavor == Flavor::Mysql && says_that_no_plan_is_ready(&json) {
        return Ok(without_plan(flavor, no_plan()));
    }
    let kind = if flavor == Flavor::Mariadb { PlanKind::Actual } else { PlanKind::Estimated };
    let mut plan = match crate::reads::acquire::native_plan::parse_in(
        &json,
        kind,
        point.sql.as_deref(),
        Some(&point.observation.database),
        policy,
    ) {
        Ok(plan) => plan,
        Err(error) => return Ok(without_plan(flavor, plan_unavailable(&error.message))),
    };
    plan.edit_portable(|plan| {
        plan.raw = None;
        Ok(())
    })?;
    Ok(PlanEvidence { plan: Some(Box::new(plan)), note: None })
}

#[derive(Default)]
pub(super) struct PlanEvidence {
    pub(super) plan: Option<Box<MysqlPlan>>,
    note: Option<ReportText>,
}

pub(super) fn project(session: &str, captured: Captured, with_plan: bool) -> MysqlProgress {
    let Captured { snapshot, point, plan, flavor, running, session: independent } = captured;
    if let Some(independent) = independent {
        return independent.project(session, snapshot.context);
    }
    let mut progress = MysqlProgress::unobserved(session, snapshot.context.observed_until.clone());
    progress.running = running;
    progress.current_work = Some(Box::new(snapshot));
    let Some(point) = point else {
        if progress.running.is_none() {
            progress.note = Some(message!("provider.mysql.progress.unavailable").into());
        }
        return progress;
    };
    let work = &point.observation.work;
    progress.taken_at = point.observation.observed_at.clone();
    progress.statement = point.sql.clone();
    progress.state = Some(point.state.clone());
    progress.wait =
        crate::reads::native::activity::waiting_on_lock(Some(&point.state), false).map(|_| point.state.clone());
    progress.elapsed_ms = work.timer_wait_ps.map(|ps| ps.get() as f64 / 1_000_000_000.0);
    progress.rows_examined = work.rows_examined.map(Counter::get).filter(|rows| *rows > 0).map(|rows| rows as f64);
    if let MysqlStageObservation::Observed { event } = &work.stage {
        progress.phase = Some(event.event_name.trim_start_matches("stage/").replace('/', ": "));
        if let Some((done, total)) = event.work_completed.map(Counter::get).zip(event.work_estimated.map(Counter::get))
            && total > 0
            && done <= total
        {
            progress.phase_fraction = Some(done as f64 / total as f64);
        }
    }
    progress.note = plan.note;
    if let Some(plan) = plan.plan {
        if flavor == Flavor::Mariadb {
            progress.nodes = crate::reads::acquire::native_plan::progress(&plan);
        }
        if with_plan {
            progress.plan = Some(*plan);
        }
    }
    // A stage's native work estimate is never the completion percentage of the whole statement. MariaDB says with the plan
    // how far each operator is, and if there's no plan, its note already says why.
    if flavor == Flavor::Mysql && progress.note.is_none() && progress.phase_fraction.is_none() {
        progress.note = Some(no_operator_progress().into());
    }
    progress
}

#[cfg(test)]
mod tests {
    use super::*;
    // What a running statement's progress says, word for word: its messages come from locales/en.json.
    #[test]
    fn progress_says_what_it_can_in_english() {
        let mysql = "MySQL doesn't report how far a running query has got, operator by operator. Culprit shows the plan \
                     MySQL is executing, how long it has run and, for plans MySQL counts as it goes, how many rows it \
                     has examined so far. ALTER TABLE and other long statements report stage progress when \
                     performance_schema stage events are on.";
        assert_eq!(no_operator_progress().render(), mysql);
        let note = |flavor, why| without_plan(flavor, why).note.unwrap().as_str().to_owned();
        let unknown = plan_unavailable("Unknown thread id: 42");
        assert_eq!(
            note(Flavor::Mysql, unknown.clone()),
            format!("{mysql} Its plan couldn't be shown: Unknown thread id: 42")
        );
        assert_eq!(note(Flavor::Mariadb, unknown), "Its plan couldn't be shown: Unknown thread id: 42");
        assert_eq!(
            mariadb_no_analyze().render(),
            "MariaDB reports a running statement's operators through SHOW ANALYZE, which needs MariaDB 10.9 or newer. \
             Culprit shows how long it has run and, for plans MariaDB counts as it goes, how many rows it has examined \
             so far."
        );
        let unknown_server = note(Flavor::Mariadb, message!("provider.mysql.progress.unknown_server"));
        assert_eq!(
            unknown_server,
            "This server doesn't say which one it is, so Culprit doesn't ask it for the plan of a running statement. \
             Behind a proxy, another server could answer. MariaDB says it since 10.11.9, 11.4.3 and 11.5.2."
        );
        assert_eq!(stage_progress_basis(), "MySQL's own stage progress (WORK_COMPLETED of WORK_ESTIMATED)");
        assert_eq!(mariadb_progress_basis(), "MariaDB's own progress report for this statement");
        assert_eq!(mariadb_phase(Some("altering table"), 2, 3), "altering table (stage 2 of 3)");
        assert_eq!(mariadb_phase(Some("copy to tmp table"), 1, 1), "copy to tmp table");
        assert_eq!(mariadb_phase(None, 1, 2), "stage 1 of 2");
    }
}
