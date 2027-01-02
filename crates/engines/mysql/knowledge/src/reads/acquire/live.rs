//! Process-list reads and native action authority share the same held database identity.
use super::deadlocks::{BlockingEvidence, LastStatements};
use crate::{
    activity::waits_for_the_application,
    innodb_transactions::{LOCK_WAIT, waits_for_a_row},
    reads::{
        Flavor,
        native::{
            self,
            activity::unshown,
            local_context::{self as context, Context},
            locks::LiveLockWait,
        },
        session::{QueryRead, Rec, TAG, Target, Value},
    },
    scan::pressure::observation,
};
use culprit_model::{
    ClientName, Error, GrammarProfile, Result, SessionAction, error::SourceRefusal, format, i18n::ReportText, message,
    plan::PayloadUnavailable, session_number, t, time::canonical_time,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitOwner, NativeReadContext, Session, SessionActionTarget, SessionStatementContext,
};

pub struct LiveReply {
    pub notes: Vec<ReportText>,
    pub taken_at: String,
    pub sessions: Vec<Session>,
    pub lock_waits: Vec<LiveLockWait>,
    /// Those whom sessions wait for and who have no session themselves.
    pub transactions: Vec<ActivityWaitOwner>,
    pub wait_counts: Vec<(String, u32)>,
    pub session_actions: Vec<SessionAction>,
}

pub struct LiveRows {
    pub rows: Vec<Rec>,
    context: Option<NativeReadContext>,
    instrumented: bool,
    /// What the rows lack, because the server refused its own lists.
    unshown: Option<SourceRefusal>,
}

impl LiveRows {
    #[cfg(test)]
    pub fn of(rows: Vec<Rec>) -> Self {
        Self { rows, context: None, instrumented: false, unshown: None }
    }

    pub fn session_actions(&self) -> Vec<SessionAction> {
        let mut cancel = false;
        let mut terminate = false;
        for target in self.rows.iter().filter_map(|row| self.target(row)) {
            cancel |= target.is_valid_for(SessionAction::Cancel);
            terminate |= target.is_valid_for(SessionAction::Terminate);
        }
        [(SessionAction::Cancel, cancel), (SessionAction::Terminate, terminate)]
            .into_iter()
            .filter_map(|(action, supported)| supported.then_some(action))
            .collect()
    }

    pub fn target(&self, row: &Rec) -> Option<SessionActionTarget> {
        let context = self.context.as_ref()?;
        observed_target(row, context, self.instrumented).ok().flatten()
    }
}

pub fn observed_target(
    row: &Rec,
    context: &NativeReadContext,
    instrumented: bool,
) -> Result<Option<SessionActionTarget>> {
    let Some(database) = context.target.database().map(|database| database.database.as_str()) else { return Ok(None) };
    if row.text("info").is_some_and(|info| info.contains(TAG)) {
        return Err(Error::invalid(t!("provider.mysql.session.own", id = row.string("id"))));
    }
    if row.text("user_name").as_deref().is_none_or(|user| user.is_empty() || user == "system user")
        || matches!(row.text("command").as_deref(), Some("Daemon" | "Binlog Dump" | "Binlog Dump GTID"))
    {
        return Ok(None);
    }
    let Some(original) = native::activity::decode(row, database, instrumented)? else { return Ok(None) };
    if original.database.as_deref() != Some(database) {
        return Ok(None);
    }
    let target = SessionActionTarget {
        context: context.clone(),
        activity: original.key,
        statement: original.statement_identity,
    };
    Ok(target.is_valid_for(SessionAction::Terminate).then_some(target))
}

pub async fn live_rows<R: QueryRead>(
    reader: &mut R,
    target: Target<'_>,
    production: bool,
    flavor: Flavor,
    version: &str,
) -> Result<LiveRows> {
    let before = if production { None } else { Context::read(reader, target).await? };
    let rows = reader
        .read(
            &crate::activity::live_query(flavor, version, before.is_some()),
            vec![],
            culprit_model::limits::MAX_RESULT_ROWS,
        )
        .await;
    let (mut rows, before) = match rows {
        Ok(rows) => (rows, before),
        Err(error) if before.is_some() && context::optional(&error) => {
            // Missing instrumentation visibility must not hide ordinary process-list diagnostics.
            (
                reader
                    .read(
                        &crate::activity::live_query(flavor, version, false),
                        vec![],
                        culprit_model::limits::MAX_RESULT_ROWS,
                    )
                    .await?,
                None,
            )
        }
        Err(error) => return Err(error),
    };
    if let Some(before) = &before {
        before.connection.names().as_in_the_catalog(&mut rows, native::activity::DATABASES)?;
    }
    let unshown =
        if reader.lists_are_refused() { unshown::complete_the_live_view(reader, &mut rows).await? } else { None };
    let instrumented = before.as_ref().is_some_and(|context| context.instrumented);
    let context = match before {
        Some(before) => Context::read(reader, target).await?.and_then(|after| before.completed(&after)),
        None => None,
    };
    Ok(LiveRows { rows, context, instrumented, unshown })
}

/// The driver sends the administrative signal only after the native session and statement
/// have both been revalidated on this connection.
pub async fn validate_signal(
    reader: &mut impl QueryRead,
    endpoint: Target<'_>,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<u64> {
    if !target.is_valid_for(action) {
        return Err(SessionActionTarget::unavailable());
    }
    let id = session_number(&target.activity.session.id)?;
    if id == 0 || id.to_string() != target.activity.session.id {
        return Err(SessionActionTarget::unavailable());
    }
    let before = Context::read(reader, endpoint).await?.ok_or_else(SessionActionTarget::unavailable)?;
    let after = Context::read(reader, endpoint).await?.ok_or_else(SessionActionTarget::unavailable)?;
    let mut context = before.completed(&after).ok_or_else(SessionActionTarget::changed)?;
    let names = before.connection.names();
    let mut rows = reader
        .read(&native::activity::target_query(names.flavor), vec![Value::from(id), Value::from(names.listed()?)], 1)
        .await?;
    names.as_in_the_catalog(&mut rows, native::activity::DATABASES)?;
    let [row] = rows.as_slice() else { return Err(SessionActionTarget::changed()) };
    context.observed_until = canonical_time(&native::text(row, "observed_at")?)?;
    let current = observed_target(row, &context, before.instrumented)?.ok_or_else(SessionActionTarget::changed)?;
    target.require_current(&current, action)?;

    Ok(id)
}

struct ProjectedSession {
    session: Session,
    wait_class: Option<&'static str>,
    unresolved_metadata: bool,
    /// Whether it waits in `GET_LOCK()`, and nobody is named who has the lock.
    unresolved_application_lock: bool,
}
impl LiveRows {
    pub fn project(
        &self,
        taken_at: String,
        mut blocking: BlockingEvidence,
        last_statements: LastStatements,
        grammar: &GrammarProfile,
    ) -> LiveReply {
        let mut sessions = Vec::new();
        let mut wait_counts: Vec<(String, u32)> = Vec::new();
        let mut unresolved_metadata = false;
        let mut unresolved_application = false;
        for row in &self.rows {
            if row.text("info").is_some_and(|sql| {
                culprit_model::workload::StatementOrigin::from_sql_for_grammar(&sql, grammar).0.is_culprit()
            }) {
                continue;
            }
            let point = self.project_session(row, &blocking, &last_statements, grammar);
            sessions.push(point.session);
            unresolved_metadata |= point.unresolved_metadata;
            unresolved_application |= point.unresolved_application_lock;
            if let Some(category) = point.wait_class {
                match wait_counts.iter_mut().find(|(kind, _)| kind == category) {
                    Some((_, count)) => *count += 1,
                    None => wait_counts.push((category.to_owned(), 1)),
                }
            }
        }
        blocking.notes.extend(self.unshown.iter().map(|refusal| refusal.message().into()));
        if unresolved_metadata && blocking.lists_table_locks {
            blocking.notes.push(unresolved_metadata_lock());
        }
        // The note about the list speaks only of tables, so this one stands beside it.
        if unresolved_application {
            blocking.notes.push(unresolved_application_lock());
        }
        LiveReply {
            notes: blocking.notes,
            taken_at,
            sessions,
            lock_waits: blocking.locks,
            transactions: blocking.transactions,
            wait_counts,
            session_actions: self.session_actions(),
        }
    }

    fn project_session(
        &self,
        r: &Rec,
        blocking: &BlockingEvidence,
        last_statements: &LastStatements,
        grammar: &GrammarProfile,
    ) -> ProjectedSession {
        let id = r.string("id");
        let command = r.string("command");
        let transaction_ms = r.number("trx_ms");
        let in_transaction = transaction_ms.is_some();
        let active = command != "Sleep";
        let state = match (active, in_transaction) {
            (false, true) => "idle in transaction",
            (false, false) => "idle",
            (true, _) => "active",
        }
        .to_owned();
        let wait = if active { r.text("state").filter(|s| !s.is_empty()) } else { None };
        // If the list of the sessions doesn't say anything about its transaction, the one of the locks still can.
        let in_the_queue = blocking.row_waiters.get(&id).filter(|_| r.text("trx_state").is_none());
        let transaction_state = r.text("trx_state").or_else(|| in_the_queue.map(|_| LOCK_WAIT.to_owned()));
        let row_wait = active && waits_for_a_row(transaction_state.as_deref());
        let blocked = blocking.blockers.contains_key(&id);
        // Who blocks it is a read of its own, which can fail or come too late. The wait is there without it.
        let waiting_on_lock = native::activity::waiting_on_lock(wait.as_deref(), blocked || row_wait);
        let raw_wait = wait.as_deref().unwrap_or_default().to_ascii_lowercase();
        let unresolved_metadata = !blocked && raw_wait.contains("metadata lock");
        let unresolved_application_lock = !blocked && waits_for_the_application(&raw_wait);
        let wait_class = active.then_some(if waiting_on_lock == Some(true) {
            "Lock"
        } else if raw_wait.starts_with("waiting") {
            "Waiting"
        } else {
            "Running"
        });
        let current = r.text("info").filter(|sql| !sql.is_empty());
        // What an idle session in a transaction ran last. Its locks can come from any statement of the transaction.
        let sql = match &current {
            Some(sql) => Ok(sql.clone()),
            None if !active && in_transaction => last_statements.of(&id),
            None if active => Err(PayloadUnavailable::Missing),
            None => Err(PayloadUnavailable::NotCollected),
        };
        let (sql, sql_unavailable) = Session::sql_or_reason(sql, None);
        let session = Session {
            resource_usage: None,
            progress_eligible: None,
            blocking_status: if unresolved_application_lock {
                Some(ActivityBlockingStatus::Unknown)
            } else {
                blocking.likely.contains(&id).then_some(ActivityBlockingStatus::OnlyCandidate)
            },
            sql_context: sql.as_ref().map(|_| SessionStatementContext::of_statement(current.is_some())),
            code: None,
            activity_key: None,
            action_target: self.target(r),
            blocked_by: blocking.blockers.get(&id).cloned(),
            user: r.text("user_name").map(ClientName::from),
            application: None,
            host: r.text("host").map(ClientName::from),
            database: r.text("db"),
            command: active.then(|| command.to_uppercase()),
            waiting_on_lock,
            // The process list calls it "updating". The scan has the same words for it.
            wait: if row_wait {
                Some(observation(wait, transaction_state).1)
            } else {
                wait.map(|w| with_progress(w, r))
            },
            wait_ms: r
                .number("row_wait_ms")
                .or(in_the_queue.and_then(|waited| *waited).map(|waited| waited as f64))
                .filter(|_| row_wait),
            wait_resources: blocking.resources.get(&id).cloned(),
            elapsed_ms: r.number("ms").or_else(|| r.number("seconds").map(|s| s * 1000.0)),
            transaction_ms,
            cpu_ms: None,
            reads: None,
            sql,
            sql_unavailable,
            maintenance: if active {
                current.and_then(|raw| {
                    culprit_model::StatementMaintenance::classify_for_grammar(&raw, grammar).maintenance_kind()
                })
            } else {
                None
            },
            state,
            id,
        };
        ProjectedSession { session, wait_class, unresolved_metadata, unresolved_application_lock }
    }
}
/// A process-list state with MariaDB's progress report, when the statement has one (ALTER TABLE, LOAD DATA, …).
fn with_progress(state: String, r: &Rec) -> String {
    progress_label(state, r.number("progress"), r.number("stage"), r.number("max_stage"))
}

fn progress_label(state: String, progress: Option<f64>, stage: Option<f64>, max: Option<f64>) -> String {
    let Some(progress) = progress.filter(|p| *p > 0.0) else {
        return state;
    };
    let percent = format::digits(format!("{progress:.0}"));
    match (stage, max) {
        (Some(stage), Some(max)) if max > 1.0 => t!(
            "provider.mysql.live.progress_stage",
            state = state,
            stage = format::digits(format!("{stage:.0}")),
            stages = format::digits(format!("{max:.0}")),
            percent = percent
        ),
        _ => t!("provider.mysql.live.progress", state = state, percent = percent),
    }
}

fn unresolved_metadata_lock() -> ReportText {
    message!("provider.mysql.live.unresolved_metadata_lock").into()
}

fn unresolved_application_lock() -> ReportText {
    message!("provider.mysql.live.unresolved_application_lock").into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn native_wait_state_drives_lock_counts_before_progress_is_rendered() {
        let live = LiveRows {
            rows: vec![
                Rec::from_values(vec![
                    ("id", "7".into()),
                    ("command", "Query".into()),
                    ("state", "Waiting for table metadata lock".into()),
                    ("progress", 25.0_f64.into()),
                    ("info", "SELECT 7".into()),
                ]),
                Rec::from_values(vec![("id", "8".into()), ("command", "Sleep".into()), ("trx_ms", 1_000.0_f64.into())]),
            ],
            context: None,
            instrumented: false,
            unshown: None,
        };
        let project = |lists_table_locks| {
            let blocking = BlockingEvidence { lists_table_locks, ..BlockingEvidence::default() };
            let latest = LastStatements::found(HashMap::from([("8".to_owned(), "SELECT 42".to_owned())]));
            live.project("2026-01-01T00:00:00Z".into(), blocking, latest, culprit_mysql_portable::PROFILE.grammar())
        };
        assert!(project(false).notes.is_empty(), "the note about the list says why");
        let result = project(true);
        assert_eq!(result.wait_counts, vec![("Lock".into(), 1)]);
        assert_eq!(result.notes, vec![unresolved_metadata_lock()]);
        assert_eq!(result.sessions[0].waiting_on_lock, Some(true));
        assert_eq!(result.sessions[0].wait.as_deref(), Some("Waiting for table metadata lock · 25%"));
        assert_eq!(result.sessions[1].state, "idle in transaction");
        assert_eq!(result.sessions[1].sql.as_deref(), Some("SELECT 42"));
        assert_eq!(
            result.sessions.iter().map(|session| session.sql_context).collect::<Vec<_>>(),
            [Some(SessionStatementContext::CurrentRequest), Some(SessionStatementContext::PreviousStatement)],
            "the last statement of an idle session doesn't run now"
        );
        assert!(result.session_actions.is_empty());
    }
    #[test]
    fn only_an_idle_session_in_a_transaction_shows_what_it_ran_last() {
        let shown = |command: &str, transaction_ms: Option<f64>| {
            let row = vec![("id", "8".into()), ("command", command.into()), ("trx_ms", transaction_ms.into())];
            let live = LiveRows::of(vec![Rec::from_values(row)]);
            let blocking = BlockingEvidence { lists_table_locks: true, ..BlockingEvidence::default() };
            let latest = LastStatements::found(HashMap::from([("8".to_owned(), "SELECT 42".to_owned())]));
            let grammar = culprit_mysql_portable::PROFILE.grammar();
            let session = live.project("2026-01-01T00:00:00Z".into(), blocking, latest, grammar).sessions.remove(0);
            (session.sql, session.sql_unavailable)
        };
        assert_eq!(shown("Sleep", Some(1_000.0)), (Some("SELECT 42".into()), None));
        assert_eq!(shown("Sleep", None), (None, Some(PayloadUnavailable::NotCollected)), "it holds nothing");
        assert_eq!(
            shown("Query", Some(1_000.0)),
            (None, Some(PayloadUnavailable::Missing)),
            "it runs another statement now"
        );
    }

    #[test]
    fn a_session_waits_for_a_lock_if_innodb_says_so_or_if_its_blocker_is_known() {
        let waits = |transaction: &str, blocker: Option<&str>, likely: bool| {
            let row = vec![
                ("id", "8".into()),
                ("command", "Query".into()),
                ("state", "updating".into()),
                ("trx_state", transaction.into()),
            ];
            let live = LiveRows::of(vec![Rec::from_values(row)]);
            let blockers = blocker.map(|id| ("8".to_owned(), id.to_owned())).into_iter().collect();
            let likely = likely.then(|| "8".to_owned()).into_iter().collect();
            let blocking =
                BlockingEvidence { blockers, likely, lists_table_locks: true, ..BlockingEvidence::default() };
            let grammar = culprit_mysql_portable::PROFILE.grammar();
            let latest = LastStatements::found(HashMap::new());
            let seen = live.project("2026-01-01T00:00:00Z".into(), blocking, latest, grammar);
            (seen.sessions[0].waiting_on_lock, seen.sessions[0].blocking_status, seen.wait_counts)
        };
        let lock = |status| (Some(true), status, vec![("Lock".to_owned(), 1)]);
        assert_eq!(waits("LOCK WAIT", None, false), lock(None), "who blocks it couldn't be read");
        assert_eq!(waits("RUNNING", Some("7"), false), lock(None));
        assert_eq!(waits("RUNNING", Some("7"), true), lock(Some(ActivityBlockingStatus::OnlyCandidate)));
        assert_eq!(waits("RUNNING", None, false), (None, None, vec![("Running".to_owned(), 1)]));
    }

    /// While hundreds wait for a row, MariaDB and MySQL 5.7 aren't asked for their list of the transactions. Without this,
    /// all of them would look like updates that work.
    #[test]
    fn whoever_waits_in_a_long_queue_is_shown_waiting_though_the_session_list_does_not_say_so() {
        let shown = |command: &str, transaction: Option<&str>| {
            let row = vec![
                ("id", "8".into()),
                ("command", command.into()),
                ("state", "updating".into()),
                ("trx_state", transaction.into()),
            ];
            let live = LiveRows::of(vec![Rec::from_values(row)]);
            let blocking = BlockingEvidence {
                row_waiters: HashMap::from([("8".to_owned(), Some(7_000))]),
                lists_table_locks: true,
                ..BlockingEvidence::default()
            };
            let grammar = culprit_mysql_portable::PROFILE.grammar();
            let latest = LastStatements::found(HashMap::new());
            let session = live.project("2026-01-01T00:00:00Z".into(), blocking, latest, grammar).sessions.remove(0);
            (session.waiting_on_lock, session.wait_ms)
        };
        assert_eq!(shown("Query", None), (Some(true), Some(7_000.0)));
        assert_eq!(shown("Query", Some("RUNNING")), (None, None), "the list of the sessions knows its transaction");
        assert_eq!(shown("Sleep", None), (None, None), "it has the row by now");
    }

    /// The process list only says that it waits. Without the note it looks like a session that works.
    #[test]
    fn a_session_that_waits_in_get_lock_leaves_a_note_unless_somebody_is_named_who_has_the_lock() {
        for (blocker, lists_table_locks) in [(None, true), (None, false), (Some("7"), true)] {
            let row = vec![
                ("id", "8".into()),
                ("command", "Query".into()),
                ("state", "User lock".into()),
                ("info", "SELECT GET_LOCK('order 4711', 30)".into()),
            ];
            let live = LiveRows::of(vec![Rec::from_values(row)]);
            let blocking = BlockingEvidence {
                blockers: blocker.map(|id| ("8".to_owned(), id.to_owned())).into_iter().collect(),
                lists_table_locks,
                ..BlockingEvidence::default()
            };
            let grammar = culprit_mysql_portable::PROFILE.grammar();
            let seen =
                live.project("2026-01-01T00:00:00Z".into(), blocking, LastStatements::found(HashMap::new()), grammar);
            let unknown = blocker.is_none().then_some(ActivityBlockingStatus::Unknown);
            let session = &seen.sessions[0];
            assert_eq!((session.blocked_by.as_deref(), session.blocking_status), (blocker, unknown));
            let missing = blocker.is_none().then(unresolved_application_lock);
            assert_eq!(seen.notes, Vec::from_iter(missing), "{blocker:?} {lists_table_locks}");
        }
    }

    #[test]
    fn native_progress_and_unresolved_metadata_are_rendered_in_english() {
        assert_eq!(progress_label("altering table".into(), None, None, None), "altering table");
        assert_eq!(progress_label("altering table".into(), Some(0.0), Some(1.0), Some(2.0)), "altering table");
        assert_eq!(
            progress_label("altering table".into(), Some(42.4), Some(1.0), Some(2.0)),
            "altering table · stage 1 of 2, 42%"
        );
        assert_eq!(
            progress_label("copy to tmp table".into(), Some(7.6), Some(1.0), Some(1.0)),
            "copy to tmp table · 8%"
        );
        assert_eq!(progress_label("copy to tmp table".into(), Some(50.0), None, None), "copy to tmp table · 50%");
        assert_eq!(
            unresolved_metadata_lock(),
            "A metadata-lock wait is visible but its holder could not be resolved. Check performance_schema.metadata_locks, \
             metadata-lock instrumentation and this login's visibility; an unresolved blocker is not an unblocked \
             session."
        );
    }
}
