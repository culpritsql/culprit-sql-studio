//! A settled interactive census. Only the interactive view receives the selected statement text.
use super::{
    MssqlActivityPoint,
    waits::{CurrentWait, current_waits},
};
use culprit_model::{
    ActivityKey, Counter, NativeIdentity, Result, SessionAction,
    plan::{ActivityClient, PayloadUnavailable},
};
use culprit_protocol::{
    NativeReadContext, Session, SessionActionTarget, SessionStatementContext,
    activity::{
        ActivityBlockingStatus, ActivityCounters, ActivityFrame, ActivityFrameParticipant, ActivityIndex, ActivityWait,
        ActivityWaitOwner, MissingPart, RequestCode,
    },
};

pub struct LiveParticipant {
    pub point: MssqlActivityPoint,
    pub sql: std::result::Result<String, PayloadUnavailable>,
}

pub struct LiveReading {
    pub census: ActivityFrame<LiveParticipant>,
    pub action_context: Option<NativeReadContext>,
    pub notes: Vec<culprit_model::i18n::ReportText>,
    pub missing: Vec<MissingPart>,
}

pub struct ProjectedLive {
    pub sessions: Vec<Session>,
    pub session_actions: Vec<SessionAction>,
    pub waits: Vec<CurrentWait>,
}

impl ProjectedLive {
    pub fn into_live_parts(self) -> (Vec<Session>, Vec<SessionAction>, Vec<culprit_model::waits::NamedWait>) {
        let waits = self
            .waits
            .into_iter()
            .map(|wait| culprit_model::waits::NamedWait {
                mechanism: wait.mechanism,
                category: wait.category.into(),
                wait_type: Some(wait.wait_type),
                wait_ms: Some(wait.wait_ms),
                tasks: Some(wait.tasks),
            })
            .collect();
        (self.sessions, self.session_actions, waits)
    }
}

impl<'a, Lock> LiveSessionInput<'a, Lock> {
    pub fn from_activity_point<SessionCtx>(
        row: &'a culprit_protocol::activity::RequestPoint<SessionCtx, Lock>,
        sql: std::result::Result<String, PayloadUnavailable>,
        frame_session_authoritative: bool,
    ) -> Self
    where
        SessionCtx: culprit_protocol::activity::NativeSessionDetails,
        Lock: culprit_protocol::activity::ActivityLock,
    {
        Self {
            key: &row.key,
            counters: row.counters(),
            client: row.client.as_ref(),
            wait: row.wait.as_ref(),
            database: row.database.as_deref(),
            state: &row.state,
            command: row.command.as_deref(),
            waiting_on_lock: row.waiting_on_lock,
            blocking_status: row.blocking_status,
            elapsed_ms: row.elapsed_ms,
            transaction_age_ms: row.transaction_age_ms,
            statement_identity: row.statement_identity.as_ref(),
            has_session_generation_authority: row
                .has_session_generation_authority_for_profile(&culprit_mssql_portable::PROFILE),
            sql,
            code: row.code.as_ref(),
            maintenance: (!row.idle
                && row.key.request.is_some()
                && row.statement_identity.is_some()
                && row.statement.is_available())
            .then(|| row.statement_maintenance.and_then(culprit_model::StatementMaintenance::maintenance_kind))
            .flatten(),
            frame_session_authoritative,
        }
    }
}

pub struct LiveSessionInput<'a, Lock> {
    pub key: &'a ActivityKey,
    pub counters: &'a ActivityCounters,
    pub client: Option<&'a ActivityClient>,
    pub wait: Option<&'a ActivityWait<Lock>>,
    pub database: Option<&'a str>,
    pub state: &'a str,
    pub command: Option<&'a str>,
    pub waiting_on_lock: Option<bool>,
    pub blocking_status: ActivityBlockingStatus,
    pub elapsed_ms: Option<Counter>,
    pub transaction_age_ms: Option<Counter>,
    pub statement_identity: Option<&'a NativeIdentity>,
    pub has_session_generation_authority: bool,
    pub code: Option<&'a RequestCode>,
    pub sql: std::result::Result<String, PayloadUnavailable>,
    pub maintenance: Option<culprit_model::MaintenanceKind>,
    pub frame_session_authoritative: bool,
}

/// Project already-validated SQL Server census rows into interactive sessions, termination targets and live waits.
pub fn project_validated<'a, Lock: 'a>(
    rows: impl IntoIterator<Item = LiveSessionInput<'a, Lock>>,
    action_context: Option<&NativeReadContext>,
) -> ProjectedLive {
    let mut sessions: Vec<Session> = rows
        .into_iter()
        .map(|row| {
            let context = action_context.filter(|_| row.frame_session_authoritative);
            project_session(&row, context)
        })
        .collect();
    sessions.sort_by(|a, b| b.elapsed_ms.partial_cmp(&a.elapsed_ms).unwrap_or(std::cmp::Ordering::Equal));
    let session_actions = if sessions.iter().any(|session| {
        session.action_target.as_ref().is_some_and(|target| target.is_valid_for(SessionAction::Terminate))
    }) {
        vec![SessionAction::Terminate]
    } else {
        Vec::new()
    };
    let waits = current_waits(&sessions);
    ProjectedLive { sessions, session_actions, waits }
}

impl LiveReading {
    /// Project validated SQL Server census rows into interactive sessions, termination targets and live waits.
    pub fn project(&self) -> Result<ProjectedLive> {
        let index = ActivityIndex::new(self.census.rows.iter().map(|row| &row.point))?;
        Ok(project_validated(
            self.census.rows.iter().map(|row| {
                let point = &row.point;
                LiveSessionInput {
                    key: &point.key,
                    counters: point.counters(),
                    client: point.client.as_ref(),
                    wait: point.wait.as_ref(),
                    database: point.database.as_deref(),
                    state: &point.state,
                    command: point.command.as_deref(),
                    waiting_on_lock: point.waiting_on_lock,
                    blocking_status: point.blocking_status,
                    elapsed_ms: point.elapsed_ms,
                    transaction_age_ms: point.transaction_age_ms,
                    statement_identity: point.statement_identity.as_ref(),
                    has_session_generation_authority: point.has_session_generation_authority(),
                    sql: row.sql.clone(),
                    code: point.code.as_ref(),
                    maintenance: point.key.request.as_ref().and_then(|_| {
                        point.statement_maintenance.and_then(culprit_model::StatementMaintenance::maintenance_kind)
                    }),
                    frame_session_authoritative: index.has_session_generation_authority(&point.key.session),
                }
            }),
            self.action_context.as_ref(),
        ))
    }
}

fn terminate_target<Lock>(
    facts: &LiveSessionInput<'_, Lock>,
    context: Option<&NativeReadContext>,
) -> Option<SessionActionTarget> {
    let context = context?;
    if !facts.has_session_generation_authority {
        return None;
    }
    let database = context.target.database()?;
    if facts.database != Some(database.database.as_str())
        || facts
            .client
            .and_then(|client| client.application.as_deref())
            .is_some_and(|application| application.eq_ignore_ascii_case("culprit"))
    {
        return None;
    }
    let target = SessionActionTarget {
        context: context.clone(),
        activity: facts.key.clone(),
        statement: facts.statement_identity.cloned(),
    };
    target.is_valid_for(SessionAction::Terminate).then_some(target)
}

fn number(value: Option<Counter>) -> Option<f64> {
    value.map(|value| value.get() as f64)
}

fn project_session<Lock>(facts: &LiveSessionInput<'_, Lock>, context: Option<&NativeReadContext>) -> Session {
    let counters = facts.counters;
    let client = facts.client;
    let wait = facts.wait;
    let wait_type = wait.and_then(|wait| wait.native_type.clone());
    // The workers of a parallel request wait for each other, and SQL Server then names the session itself.
    let blocked_by = wait.and_then(|wait| {
        wait.owners.iter().find_map(|owner| match owner {
            ActivityWaitOwner::Session { id, .. } => (*id != facts.key.session.id).then(|| id.clone()),
            ActivityWaitOwner::Transaction { native_id, .. } => Some(native_id.clone()),
            ActivityWaitOwner::Unknown { .. } => None,
        })
    });
    let (sql, sql_unavailable) = Session::sql_or_reason(facts.sql.clone(), facts.code);
    Session {
        resource_usage: None,
        progress_eligible: None,
        blocking_status: (facts.blocking_status == ActivityBlockingStatus::Unknown).then_some(facts.blocking_status),
        sql_context: sql.as_ref().map(|_| {
            if facts.key.request.is_some() {
                SessionStatementContext::CurrentRequest
            } else {
                SessionStatementContext::PriorSessionBatch
            }
        }),
        activity_key: Some(facts.key.clone()),
        id: facts.key.session.id.clone(),
        action_target: terminate_target(facts, context),
        user: client.and_then(|client| client.user.clone()),
        application: client.and_then(|client| client.application.clone()).filter(|value| !value.is_empty()),
        host: client.and_then(|client| client.host.clone()),
        database: facts.database.map(str::to_owned),
        state: facts.state.to_owned(),
        command: facts.command.map(str::to_owned),
        waiting_on_lock: facts.waiting_on_lock,
        wait: wait_type,
        wait_ms: number(wait.and_then(|wait| wait.elapsed_ms)),
        wait_resources: wait.map(|wait| wait.identified_resources.clone()).filter(|resources| !resources.is_empty()),
        blocked_by,
        elapsed_ms: number(facts.elapsed_ms.filter(|_| facts.key.request.is_some())),
        transaction_ms: number(facts.transaction_age_ms),
        cpu_ms: number(counters.cpu_ms),
        reads: number(counters.logical_reads),
        sql,
        code: facts.code.cloned(),
        sql_unavailable,
        maintenance: facts.maintenance,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        ActivityKey, ActivityScopeBasis, DatabaseIdentity, NativeActivityIdentity, NativeIdentity,
        plan::{ActivityClient, DefinitionPayload},
    };
    use culprit_protocol::{ActivitySnapshotDescription, SourcePartition, activity::ActivityPoint};

    fn point(
        id: &str,
        database: &str,
        app: &str,
        request_id: Option<&str>,
        elapsed_ms: Option<u64>,
    ) -> MssqlActivityPoint {
        ActivityPoint {
            blocking_status: ActivityBlockingStatus::Known,
            last_request_age_ms: None,
            transaction_age_ms: None,
            open_transactions: None,
            session_counters: ActivityCounters::default(),
            request_counters: request_id.map(|_| ActivityCounters::default()),
            session_context: None,
            key: ActivityKey {
                session: NativeActivityIdentity { id: id.into(), generation: "2026-01-01T00:00:00.0000000".into() },
                request: request_id
                    .map(|req| NativeActivityIdentity { id: req.into(), generation: "2026-01-01T00:00:01Z".into() }),
                transaction: None,
            },
            idle: request_id.is_none(),
            scope: ActivityScopeBasis::RequestDatabase,
            state: if request_id.is_some() { "running".into() } else { "sleeping".into() },
            database: Some(database.into()),
            command: request_id.map(|_| "SELECT".into()),
            elapsed_ms: elapsed_ms.map(Counter::new),
            waiting_on_lock: Some(false),
            wait: None,
            query_hash: None,
            statement_identity: request_id.map(|_| NativeIdentity::new("stmt-1")),
            code: None,
            client: Some(ActivityClient {
                user: Some("app_user".into()),
                application: Some(app.into()),
                host: Some("app-host".into()),
            }),
            statement: DefinitionPayload::Unavailable { reason: culprit_model::plan::PayloadUnavailable::NotCollected },
            previous: None,
            statement_maintenance: None,
        }
    }

    fn read_context() -> NativeReadContext {
        NativeReadContext {
            target: DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(culprit_model::SharedResourceIdentity {
                    engine: crate::ID,
                    kind: culprit_model::SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("ns"),
                    native: NativeIdentity::new("inst"),
                }),
                epoch: Some("a".repeat(64)),
            },
            database_writable: Some(true),
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:02Z".into(),
        }
    }

    #[test]
    fn a_session_that_waits_for_somebody_who_was_not_read_says_so() {
        for (status, shown) in [
            (ActivityBlockingStatus::Known, None),
            (ActivityBlockingStatus::Unknown, Some(ActivityBlockingStatus::Unknown)),
        ] {
            let mut row = point("51", "shop", "app", None, None);
            row.blocking_status = status;
            let input = LiveSessionInput::from_activity_point(&row, Err(PayloadUnavailable::Missing), true);
            assert_eq!(project_session(&input, None).blocking_status, shown);
        }
    }

    #[test]
    fn a_session_whose_workers_wait_for_each_other_is_not_blocked() {
        let blocked_by = |blocker: &str| {
            let mut row: MssqlActivityPoint = point("51", "shop", "worker", Some("0"), Some(500));
            row.wait = Some(ActivityWait {
                class: None,
                identified_resources: Vec::new(),
                native_type: Some("CXPACKET".into()),
                elapsed_ms: None,
                owners: vec![ActivityWaitOwner::Session { id: blocker.into(), generation: None }],
                resources: None,
            });
            project_session(&LiveSessionInput::from_activity_point(&row, Err(PayloadUnavailable::Missing), true), None)
                .blocked_by
        };
        assert_eq!(blocked_by("51"), None);
        assert_eq!(blocked_by("52").as_deref(), Some("52"));
    }

    #[test]
    fn a_request_without_a_current_statement_shows_its_batch_apart_from_its_sql() {
        use culprit_protocol::activity::{CodeContent, CodeIdentity, RequestCode};

        let mut row = point("51", "shop", "worker", Some("0"), Some(500));
        let shown = |row: &MssqlActivityPoint| {
            let session = project_session(
                &LiveSessionInput::from_activity_point(row, Err(PayloadUnavailable::Missing), true),
                None,
            );
            (session.sql, session.code, session.sql_unavailable)
        };
        assert_eq!(shown(&row), (None, None, Some(PayloadUnavailable::Missing)));
        let text = DefinitionPayload::from_redacted_text("SELECT 1; SELECT 2".into());
        let identity = CodeIdentity::new(NativeIdentity::new("02AB"));
        row.code = Some(RequestCode {
            identity,
            content: CodeContent::Batch { text },
            phase: culprit_protocol::activity::CodePhase::Unknown,
        });
        assert_eq!(shown(&row), (None, row.code.clone(), None), "the batch needs no reason");
    }

    #[test]
    fn terminate_target_excludes_culprit_and_other_databases_and_distinguishes_request_vs_prior_batch() {
        let context = read_context();
        let reading = LiveReading {
            census: ActivityFrame {
                context: context.clone(),
                snapshot: ActivitySnapshotDescription {
                    epoch: Some("a".repeat(64)),
                    database_writable: Some(true),
                    observed_from: "2026-01-01T00:00:00Z".into(),
                    observed_until: "2026-01-01T00:00:02Z".into(),
                    at: "2026-01-01T00:00:02Z".into(),
                    scope: culprit_model::MeasurementScope::Database,
                    population: culprit_protocol::activity::ActivityPopulation::UserSessionsCurrentRequestsAndBlockers,
                    native_rows: 4,
                    counted: Default::default(),
                    observations: 4,
                    coverage: culprit_model::StateSourceCoverage::collected("sessions".into(), 4),
                },
                rows: vec![
                    LiveParticipant {
                        point: point("51", "shop", "Culprit", Some("0"), Some(500)),
                        sql: Ok("SELECT 1".into()),
                    },
                    LiveParticipant {
                        point: point("52", "other_db", "worker", Some("0"), Some(900)),
                        sql: Ok("SELECT 2".into()),
                    },
                    LiveParticipant { point: point("53", "shop", "", None, Some(100)), sql: Ok("SELECT 3".into()) },
                    LiveParticipant {
                        point: point("54", "shop", "worker", Some("0"), Some(250)),
                        sql: Ok("SELECT 4".into()),
                    },
                ],
            },
            action_context: Some(context),
            notes: Vec::new(),
            missing: Vec::new(),
        };

        let projected = reading.project().unwrap();
        assert_eq!(projected.session_actions, vec![SessionAction::Terminate]);
        // Sorted by elapsed_ms descending; idle session 53 has elapsed_ms stripped.
        assert_eq!(projected.sessions.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), vec!["52", "51", "54", "53"]);
        let by_id = |id: &str| projected.sessions.iter().find(|s| s.id == id).unwrap();
        assert!(by_id("51").action_target.is_none(), "Culprit's own session is never terminable");
        assert!(by_id("52").action_target.is_none(), "another database's session is never terminable");
        assert!(by_id("53").action_target.is_some());
        assert_eq!(by_id("53").application, None, "empty application string is normalized to None");
        assert_eq!(by_id("53").elapsed_ms, None, "idle session drops elapsed_ms");
        assert_eq!(by_id("53").sql_context, Some(SessionStatementContext::PriorSessionBatch));
        assert!(by_id("54").action_target.is_some());
        assert_eq!(by_id("54").sql_context, Some(SessionStatementContext::CurrentRequest));
    }
}
