//! Settled interactive reads from native YSQL sessions.
use crate::{maintenance_progress::decode_index_work, own_node::OwnNode, plan_capture::YugabytePlan, probe::timestamp};
use culprit_model::{
    Engine, format,
    i18n::{Message, ReportText},
    message, t,
};
use culprit_protocol::{
    ActivityWaitOwner, NativeRow, Session,
    activity::{LockWait, MissingPart},
};
use std::convert::Infallible;
pub struct YsqlSessions {
    pub taken_at: String,
    pub sessions: Vec<Session>,
    pub locks: Vec<LockWait<Infallible>>,
    /// Transactions that block somebody and that no session here says it runs.
    pub unresolved_owners: Vec<ActivityWaitOwner>,
    pub notes: Vec<ReportText>,
    pub missing: Vec<MissingPart>,
    pub session_actions: Vec<culprit_model::SessionAction>,
    pub session_actions_note: Option<String>,
}
#[derive(Default)]
pub struct YsqlProgress {
    pub session: String,
    pub taken_at: String,
    pub running: Option<bool>,
    pub state: Option<String>,
    pub wait: Option<String>,
    pub elapsed_ms: Option<f64>,
    pub statement: Option<String>,
    pub phase: Option<String>,
    pub note: Option<ReportText>,
    pub plan: Option<YugabytePlan>,
}

/// Append the YugabyteDB unplanned-progress wording when an estimated plan cannot be attached.
pub fn append_unplanned_note(existing: Option<ReportText>) -> ReportText {
    append_note(existing, message!("provider.yugabyte.progress.unplanned"))
}

pub fn append_note(existing: Option<ReportText>, note: Message) -> ReportText {
    match existing {
        Some(existing) => Message::append_paragraph(existing.into_message(), note).into(),
        None => note.into(),
    }
}

impl YsqlProgress {
    pub fn into_query_progress<Plan, Work, Page>(
        self,
        bind_plan: impl FnOnce(YugabytePlan) -> culprit_model::Result<Plan>,
    ) -> culprit_protocol::query_progress::QueryProgress<Plan, Work, Page> {
        let mut progress = culprit_protocol::query_progress::QueryProgress::unobserved(
            &self.session,
            culprit_yugabyte_portable::ID,
            self.taken_at,
        );
        progress.running = self.running;
        progress.state = self.state;
        progress.wait = self.wait;
        progress.elapsed_ms = self.elapsed_ms;
        progress.statement = self.statement;
        progress.phase = self.phase;
        progress.note = self.note;
        if let Some(plan) = self.plan {
            match bind_plan(plan) {
                Ok(plan) => progress.plan = Some(plan),
                Err(_) => {
                    progress.note = Some(append_unplanned_note(progress.note.take()));
                }
            }
        }
        progress
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressCommand {
    Index,
    Analyze,
    Copy,
}

impl ProgressCommand {
    pub fn for_statement(text: &str, owner: Engine) -> Option<Self> {
        let statement = culprit_model::sql::check_for_grammar(text, owner);
        match statement.verb.as_str() {
            "CREATE" if culprit_model::sql::creates_index_for_grammar(text, owner.grammar()) => Some(Self::Index),
            "REINDEX" => Some(Self::Index),
            "ANALYZE" => Some(Self::Analyze),
            "COPY" => Some(Self::Copy),
            _ => None,
        }
    }

    pub fn view(self) -> &'static str {
        match self {
            Self::Index => "pg_stat_progress_create_index",
            Self::Analyze => "pg_stat_progress_analyze",
            Self::Copy => "pg_stat_progress_copy",
        }
    }

    fn text_columns(self) -> &'static str {
        match self {
            Self::Index => {
                "command::text AS command,phase::text AS phase,tuples_done::text AS tuples_done,tuples_total::text AS tuples_total"
            }
            Self::Analyze => "phase::text AS phase",
            Self::Copy => {
                "command::text AS command,type::text AS type,yb_status::text AS yb_status,tuples_processed::text AS tuples_processed,bytes_processed::text AS bytes_processed,bytes_total::text AS bytes_total"
            }
        }
    }

    pub fn describe(self, row: &impl NativeRow) -> Option<(String, Message)> {
        let text = |key| row.value(key).flatten().map(str::to_owned);
        let count = |key| {
            row.value(key)
                .flatten()
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|n| n.is_finite() && *n >= 0.0 && n.fract() == 0.0)
        };
        match self {
            Self::Index => {
                let work = decode_index_work(row).ok()?;
                Some(index_step(
                    text("command")?,
                    text("phase")?,
                    work.tuples_done.map(|value| value.get() as f64),
                    work.tuples_total_estimate.map(|value| value.get() as f64).filter(|n| *n > 0.0),
                ))
            }
            Self::Analyze => Some(analyze_step(text("phase")?)),
            Self::Copy => {
                // YugabyteDB retains the last COPY result on this backend after SUCCESS or ERROR.
                if text("yb_status").as_deref() != Some("IN PROGRESS") {
                    return None;
                }
                Some(copy_step(
                    text("command")?,
                    text("type").unwrap_or_default(),
                    count("tuples_processed"),
                    count("bytes_processed"),
                    count("bytes_total").filter(|n| *n > 0.0),
                ))
            }
        }
    }
}

/// An index build's phase, with the table rows its backfill has processed and expects, and what those counts are.
pub fn index_step(command: String, phase: String, done: Option<f64>, total: Option<f64>) -> (String, Message) {
    let mut text = format!("{command}: {phase}");
    if phase == "backfilling" {
        if let Some(done) = done {
            let processed = t!("provider.yugabyte.progress.rows_processed", n = done, count = format::count(done));
            text.push_str(&format!(" · {processed}"));
        }
        if let Some(total) = total {
            let estimated = t!("provider.yugabyte.progress.rows_estimated", n = total, count = format::count(total));
            text.push_str(&format!(" · {estimated}"));
        }
    }
    (text, message!("provider.yugabyte.progress.index_note"))
}

/// ANALYZE's phase, and what it doesn't measure.
pub fn analyze_step(phase: String) -> (String, Message) {
    (format!("ANALYZE: {phase}"), message!("provider.yugabyte.progress.analyze_note"))
}

/// A COPY in progress: the rows and bytes it reports processed, its source file's size, and what those counts are.
pub fn copy_step(
    command: String,
    kind: String,
    rows: Option<f64>,
    bytes: Option<f64>,
    total: Option<f64>,
) -> (String, Message) {
    let mut text = format!("{command} {kind}: IN PROGRESS");
    if let Some(rows) = rows {
        let processed = t!("provider.yugabyte.progress.copy_rows", n = rows, count = format::count(rows));
        text.push_str(&format!(" · {processed}"));
    }
    if let Some(bytes) = bytes {
        let processed = t!("provider.yugabyte.progress.copy_bytes", bytes = format::bytes(bytes));
        text.push_str(&format!(" · {processed}"));
    }
    if let Some(total) = total {
        let file = t!("provider.yugabyte.progress.copy_file", bytes = format::bytes(total));
        text.push_str(&format!(" · {file}"));
    }
    (text, message!("provider.yugabyte.progress.copy_note"))
}

/// `None` stands for the whole cluster, in every statement here.
fn activity_relation(own: Option<OwnNode>) -> &'static str {
    if own.is_none() { "pg_catalog.\"gv$pg_stat_activity\"" } else { "pg_catalog.pg_stat_activity" }
}

fn node_guard(own: Option<OwnNode>, param_index: usize) -> String {
    let Some(own) = own else {
        // Keep the native UUID column bare so the global FDW prunes unrelated nodes during planning.
        return format!("a.server_uuid=(($1::text[])[{param_index}])::uuid");
    };
    format!("{}=($1::text[])[{param_index}]", own.text())
}

/// Bound `$1::text[]` carries `[backend_start, node]`.
pub fn progress_activity_sql(own: Option<OwnNode>, database_oid: u32, pid: i32) -> String {
    let relation = activity_relation(own);
    let guard = node_guard(own, 2);
    format!(
        "SELECT a.state::text AS state,a.query::text AS query,a.backend_type::text AS backend_type,\
         a.wait_event_type::text AS wait_event_type,a.wait_event::text AS wait_event,{} AS query_start,\
         (extract(epoch FROM clock_timestamp()-a.query_start)*1000)::float8 AS elapsed_ms,\
         (pg_get_userbyid(a.usesysid)=session_user AND current_user=session_user) AS own \
         FROM {relation} a WHERE a.datid={database_oid} AND a.pid={pid} \
         AND a.backend_start=(($1::text[])[1])::timestamptz AND {guard}",
        timestamp("a.query_start"),
    )
}

/// Bound `$1::text[]` carries `[backend_start, query_start, node]`.
pub fn progress_phase_sql(command: ProgressCommand, own: Option<OwnNode>, database_oid: u32, pid: i32) -> String {
    let relation = activity_relation(own);
    let view = command.view();
    let global = own.is_none();
    let command_relation = if global { format!("pg_catalog.\"gv${view}\"") } else { format!("pg_catalog.{view}") };
    let guard = if global { " AND server_uuid=(($1::text[])[3])::uuid" } else { "" };
    let activity_guard = node_guard(own, 3);
    format!(
        "SELECT {} FROM {command_relation} WHERE pid={pid}{guard} AND datid={database_oid} AND EXISTS(\
         SELECT 1 FROM {relation} a WHERE a.datid={database_oid} AND a.pid={pid} \
         AND a.backend_start=(($1::text[])[1])::timestamptz AND {activity_guard} \
         AND a.query_start=(($1::text[])[2])::timestamptz AND a.state='active') LIMIT 1",
        command.text_columns(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> Engine {
        culprit_model::Roster::new([&culprit_yugabyte_portable::PROFILE], &[&culprit_yugabyte_portable::ID])
            .unwrap()
            .require(&culprit_yugabyte_portable::ID)
            .unwrap()
    }

    #[test]
    fn append_unplanned_note_preserves_existing_note_and_adds_yugabyte_wording() {
        assert_eq!(append_unplanned_note(None), t!("provider.yugabyte.progress.unplanned"));
        let combined = append_unplanned_note(Some("Existing note.".into()));
        assert!(combined.starts_with("Existing note. "));
    }

    #[test]
    fn progress_steps_in_english() {
        let words = |(step, note): (String, Message)| (step, note.render());
        assert_eq!(
            words(index_step("CREATE INDEX".into(), "backfilling".into(), Some(1500.0), Some(2_400_000.0))),
            (
                "CREATE INDEX: backfilling · 1.5K table rows processed · about 2.4M table rows estimated".to_string(),
                "Index backfill counts describe table rows, including for partial indexes. The total comes from an \
                 estimate; it is not a measured completion percentage."
                    .to_string()
            )
        );
        assert_eq!(
            index_step("CREATE INDEX".into(), "initializing".into(), Some(5.0), None).0,
            "CREATE INDEX: initializing"
        );
        assert_eq!(
            words(analyze_step("acquiring sample rows".into())),
            (
                "ANALYZE: acquiring sample rows".to_string(),
                "ANALYZE reports its current native phase. PostgreSQL heap-block counters do not measure DocDB progress."
                    .to_string()
            )
        );
        assert_eq!(
            words(copy_step("COPY FROM".into(), "FILE".into(), Some(20.0), Some(2048.0), Some(1_048_576.0))),
            (
                "COPY FROM FILE: IN PROGRESS · 20 rows reported processed · 2.0 KB processed · 1.0 MB source file"
                    .to_string(),
                "Native row counters follow the source's transaction mode. Batched COPY FROM can leave completed \
                 transactions persisted after a later error. A zero or missing file size is unknown; counters do not \
                 prove whole-command completion or commit."
                    .to_string()
            )
        );
        assert_eq!(copy_step("COPY FROM".into(), String::new(), None, None, None).0, "COPY FROM : IN PROGRESS");
    }

    #[test]
    fn native_progress_requires_an_unambiguous_current_command() {
        assert_eq!(
            ProgressCommand::for_statement("/* CREATE INDEX fake */ COPY t FROM STDIN", owner()),
            Some(ProgressCommand::Copy)
        );
        assert_eq!(
            ProgressCommand::for_statement(
                "-- application\nCREATE /* nested /* comment */ */ UNIQUE INDEX i ON t(c)",
                owner()
            ),
            Some(ProgressCommand::Index)
        );
        assert_eq!(ProgressCommand::for_statement("REINDEX INDEX i", owner()), Some(ProgressCommand::Index));
        assert_eq!(ProgressCommand::for_statement("ANALYZE t", owner()), Some(ProgressCommand::Analyze));
        for text in [
            "SELECT 'COPY t FROM STDIN'",
            "CREATE TABLE t (copy text)",
            "COPY t FROM STDIN; SELECT 1",
            "COPY t FROM 'truncated",
        ] {
            assert_eq!(ProgressCommand::for_statement(text, owner()), None, "{text}");
        }
    }

    #[test]
    fn live_progress_queries_bind_generation_and_node_parameters() {
        let activity = progress_activity_sql(Some(OwnNode::Function), 16384, 42);
        assert!(activity.contains("a.backend_start=(($1::text[])[1])::timestamptz"));
        assert!(activity.contains("=($1::text[])[2]"));
        let phase = progress_phase_sql(ProgressCommand::Copy, None, 16384, 42);
        assert!(phase.contains(r#"pg_catalog."gv$pg_stat_progress_copy""#));
        assert!(phase.contains("a.query_start=(($1::text[])[2])::timestamptz"));
        assert!(phase.contains("server_uuid=(($1::text[])[3])::uuid"));
    }

    #[test]
    fn one_node_is_asked_for_its_own_sessions_and_the_cluster_for_those_of_every_node() {
        let statements = |own| {
            let commands = [ProgressCommand::Index, ProgressCommand::Analyze, ProgressCommand::Copy];
            let phases = commands.map(|command| progress_phase_sql(command, own, 16384, 42));
            [vec![progress_activity_sql(own, 16384, 42)], phases.to_vec()].concat()
        };
        for release in crate::reads::recipes::RELEASES.iter().map(|release| release.name) {
            let own = OwnNode::of(release);
            for sql in statements(Some(own)) {
                assert!(sql.contains("FROM pg_catalog.pg_stat_activity a WHERE"), "{release}: {sql}");
                assert!(!sql.contains("gv$"), "{release} asks every node: {sql}");
                assert!(sql.contains(&own.text()), "{release} doesn't check which node answers: {sql}");
            }
        }
        for sql in statements(None) {
            assert!(sql.contains(r#"FROM pg_catalog."gv$pg_stat_activity" a WHERE"#), "{sql}");
            assert!(!sql.contains("pg_catalog.pg_stat_"), "the cluster asks only one node: {sql}");
            assert!(sql.contains("a.server_uuid=(($1::text[])"), "{sql}");
        }
    }
}
