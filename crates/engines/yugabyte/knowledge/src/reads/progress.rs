//! Node-scoped progress and the evidence required before estimating a running statement.
#[cfg(any(test, feature = "native-test-support"))]
use super::recorded;
use super::{
    NOT_MEASURED, ScanDriver,
    declaration::{DeclaredRecipe, Form, FormedRead, TELEMETRY},
    native, probe,
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::{Answers, row};
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    interactive::{ProgressCommand, YsqlProgress, append_note, progress_activity_sql, progress_phase_sql},
    own_scans::NodeAnalysis,
};
use culprit_model::{ActivityKey, NativeActivityIdentity, Result, derived_diagnosis::EvidenceUse, message};
use culprit_protocol::{
    CollectionBudget, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::{ArrayParameter, NoticeRead, Row},
};

mod index;
mod reader;
pub use reader::{capture, validate_origin};
pub const SOURCE: &str = "yugabyte-maintenance-progress";

/// The session's own setup, two three-query identity bounds, two actor points and progress, within a short deadline.
const LIMIT: CollectionBudget = CollectionBudget { max_snapshot_rows: 1, page_rows: 1, max_queries: 10, ..TELEMETRY };

/// How far the backfill of an index is that somebody looks at.
pub struct MaintenanceProgress;

impl DeclaredRecipe for MaintenanceProgress {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.maintenance-progress"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(NOT_MEASURED),
        on_standby: OnStandby::Answers,
        sources: &[index::SOURCE],
        limit: LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Report);

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let index = row(&[
            ("pid", Some("42")),
            ("database_oid", Some(recorded::DATABASE)),
            ("relation_oid", Some("23")),
            ("index_oid", Some("25")),
            ("command", Some("CREATE INDEX CONCURRENTLY")),
            ("phase", Some("backfilling")),
            ("tuples_done", Some("4000")),
            ("tuples_total", Some("310224")),
            ("backend_start", Some(recorded::BACKEND)),
            ("query_start", Some(recorded::REQUEST)),
            ("observed_at", Some(recorded::NOW)),
        ]);
        let actor = recorded::actor("42", false);
        vec![Answers::default().to(["pg_stat_progress_create_index"], [index]).to(["pg_stat_activity"], [actor])]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"phase": "backfilling", "progress": {"tuples_total_estimate": "310224"}})
    }
}

impl FormedRead for MaintenanceProgress {
    const FORM: Form = Form::MaintenanceProgress;

    /// The clocks of the selected request are parameters, so any request has the same statements.
    fn statements(_: &CollectionBudget, server: &probe::Probe) -> Result<Vec<String>> {
        let node = server.node.as_deref().ok_or_else(native::invalid)?;
        let clock = |id| NativeActivityIdentity { id, generation: "2000-01-01T00:00:00.000000Z".into() };
        let actor = ActivityKey {
            session: clock(format!("{node}/1")),
            request: Some(clock("statement".into())),
            transaction: None,
        };
        Ok(vec![crate::activity::target_query(1), index::sql(server.own_node(), server.oid, node, &actor)?.0])
    }
}

/// Reject a malformed session key before the provider starts acquiring a reader.
pub struct Request<'a> {
    id: &'a str,
    node: String,
    pid: i32,
    started: String,
}

impl<'a> Request<'a> {
    pub fn parse(id: &'a str) -> Result<Self> {
        let (node, pid, started) = culprit_yugabyte_portable::session_target(id)?;
        Ok(Self { id, node, pid, started })
    }

    pub async fn observe(
        self,
        session: &mut impl NoticeRead,
        with_plan: bool,
        owner: culprit_model::Engine,
    ) -> Result<(YsqlProgress, bool)> {
        let Self { id, node, pid, started } = self;
        let p = probe::read_from(session).await?;
        let notices = session.notices();
        let activity = session
            .query_array_rows(
                &progress_activity_sql(p.only_node(), p.oid, pid),
                ArrayParameter::Text(vec![started.clone(), node.clone()]),
                2,
            )
            .await
            .and_then(optional_row)?;
        let (database, own_node, only_node) = (p.oid, p.own_node(), p.only_node());
        let mut progress = YsqlProgress { session: id.into(), taken_at: p.identity.now, ..Default::default() };
        progress.note = Some(message!("provider.yugabyte.progress.note").into());
        let Some(row) = activity else {
            progress.note = Some(message!("provider.yugabyte.progress.backend_gone").into());
            return Ok((progress, false));
        };
        progress.state = row.text("state");
        progress.running = match row.text("state").as_deref() {
            Some("active") => Some(true),
            Some("idle" | "idle in transaction" | "idle in transaction (aborted)") => Some(false),
            _ => None,
        };
        progress.statement = row.text("query").filter(|s| s != "<insufficient privilege>");
        progress.elapsed_ms = row.number("elapsed_ms").filter(|n| *n >= 0.0 && progress.running == Some(true));
        progress.wait = match (row.text("wait_event_type"), row.text("wait_event")) {
            (Some(kind), Some(event)) => Some(format!("{kind}: {event}")),
            (kind, event) => event.or(kind),
        };
        let worker = row.text("backend_type").as_deref() == Some("yb-conn-mgr worker connection");
        let partial = session.notices() != notices;
        if worker {
            progress.note = Some(message!("provider.yugabyte.progress.pooled_worker").into());
        } else if partial || progress.state.is_none() {
            progress.note = Some(message!("provider.yugabyte.progress.partial").into());
        }
        // Native YSQL progress views can also return retained COPY counters for an unrelated command. Select the view
        // with the shared SQL lexer (including comments), then require its own native command/status metadata.
        // Pin query_start as well as backend_start: one backend can start a different command between these reads.
        if progress.running == Some(true)
            && !worker
            && !partial
            && let (Some(query_start), Some(command)) = (
                row.text("query_start"),
                progress.statement.as_deref().and_then(|text| ProgressCommand::for_statement(text, owner)),
            )
        {
            let before = session.notices();
            let phase = if command == ProgressCommand::Index {
                // This native view is documented as local. A global Activity row does not confer a remote local epoch.
                if p.node.as_deref() != Some(node.as_str()) {
                    progress.note = Some(message!("provider.yugabyte.progress.view_unavailable").into());
                    return Ok((progress, false));
                }
                let actor = ActivityKey {
                    session: NativeActivityIdentity {
                        id: crate::activity::session_id(&node, pid),
                        generation: started.clone(),
                    },
                    request: Some(NativeActivityIdentity { id: "statement".into(), generation: query_start.clone() }),
                    transaction: None,
                };
                let (query, params) = index::sql(own_node, database, &node, &actor)?;
                session.query_array_rows(&query, ArrayParameter::Text(params), 2).await.and_then(optional_row)
            } else {
                let phase_sql = progress_phase_sql(command, only_node, database, pid);
                session
                    .query_array_rows(&phase_sql, ArrayParameter::Text(vec![started, query_start, node]), 2)
                    .await
                    .and_then(optional_row)
            };
            match phase {
                Ok(Some(row)) if session.notices() == before => {
                    if let Some((text, note)) = command.describe(&row) {
                        progress.phase = Some(text);
                        progress.note = Some(append_note(progress.note.take(), note));
                    }
                }
                Ok(None) if session.notices() == before => {}
                Err(error)
                    if error.detail.is_some()
                        || !matches!(
                            error.code,
                            culprit_model::ErrorCode::PermissionDenied | culprit_model::ErrorCode::Unsupported
                        ) =>
                {
                    return Err(error);
                }
                _ => {
                    progress.note = Some(message!("provider.yugabyte.progress.view_unavailable").into());
                }
            }
        }
        let allowed = with_plan
            && progress.running == Some(true)
            && !worker
            && !partial
            && progress.statement.is_some()
            && (row.flag("own") || !crate::family::session::elevated(session).await?);
        Ok((progress, allowed))
    }
}

fn optional_row(mut rows: Vec<Row>) -> Result<Option<Row>> {
    if rows.len() > 1 {
        return Err(native::invalid());
    }
    Ok(rows.pop())
}

/// Estimate only after the observation session has settled. A denied or missing plan retains its reason.
pub async fn with_estimate(
    driver: &impl ScanDriver,
    observation: (YsqlProgress, bool),
    with_plan: bool,
) -> YsqlProgress {
    let (mut progress, allowed) = observation;
    if allowed && progress.phase.is_none() {
        if let Some(statement) = &progress.statement {
            match driver.estimate(statement).await {
                Ok(plan) => progress.plan = Some(plan),
                Err(_) => {
                    progress.note = Some(crate::interactive::append_unplanned_note(progress.note.take()));
                }
            }
        }
    } else if with_plan && progress.running == Some(true) && progress.phase.is_none() {
        let unauthorized = message!("provider.yugabyte.progress.not_authorized");
        progress.note = Some(append_note(progress.note.take(), unauthorized));
    }
    progress
}
