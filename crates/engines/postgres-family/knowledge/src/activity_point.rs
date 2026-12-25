//! Original pg_stat_activity participants shared by PostgreSQL and YSQL, before host lock evidence is attached.
use crate::activity::ActivityRow;
use culprit_model::identity::SessionLifecycle;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, GrammarProfile, NativeIdentity, Result,
    identity::valid_activity_label,
    parse_utc_instant,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    CollectionStop,
    activity::{
        ActivityBlockingStatus, ActivityCounters, ActivityPoint, ActivitySession, ActivityWait, ActivityWaitClass,
        RunKey, RunningRequest,
    },
};

/// "Waiting due to a call to `pg_sleep` or a sibling function."
/// <https://www.postgresql.org/docs/18/monitoring-stats.html#WAIT-EVENT-TIMEOUT-TABLE>
const OWN_PAUSE: &str = "Timeout: PgSleep";

pub type BackendPoint = ActivityPoint<BackendSample, std::convert::Infallible>;

/// Backend metadata shared by PostgreSQL and YSQL. Only the enclosing session
/// can establish which engine supplied it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, validate = Self::validate_admission_context)]
pub struct BackendSample {
    #[serde(deserialize_with = "Option::deserialize")]
    pub database_oid: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub database_name: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub backend_type: Option<String>,
}

impl BackendSample {
    /// The server doesn't name the plan of a statement that still runs.
    pub fn plan_id(&self) -> Option<&str> {
        None
    }

    /// The server measures the statement that the client sent. A text with several of them is measured as a whole and has
    /// the ID of the one that runs, which is rare.
    pub fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        RunKey::of_statement(request.query_hash).into_iter().collect()
    }

    pub fn fits_engine(engine: &culprit_model::EngineId) -> bool {
        matches!(engine.as_str(), "postgres" | "yugabyte")
    }

    fn validate_admission_context(
        &self,
        visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        visitor.check_context(Self::fits_engine)
    }

    pub fn redact_for_sharing(&mut self) {
        culprit_model::hide_secrets(&mut self.database_name);
    }

    pub fn lifecycle(idle: bool) -> SessionLifecycle {
        if idle { SessionLifecycle::Idle } else { SessionLifecycle::Running }
    }

    pub fn is_client_backend(&self) -> bool {
        is_client_backend(self.backend_type.as_deref())
    }

    pub fn client_database_oid(&self) -> Option<&str> {
        self.database_oid.as_deref().filter(|_| self.is_client_backend())
    }

    pub fn census_databases(&self) -> (Option<&str>, Option<&str>, Option<&str>) {
        (self.database_oid.as_deref(), self.database_name.as_deref(), None)
    }

    pub fn client_database(&self) -> Option<culprit_protocol::reports::session_census_report::SessionClientDatabase> {
        client_database(self.backend_type.as_deref(), self.database_oid.as_deref(), self.database_name.as_deref())
    }

    pub fn append_census_fields(
        &self,
        fields: &mut Vec<culprit_protocol::reports::session_census_report::SessionCensusField>,
        key: &ActivityKey,
    ) {
        append_census_fields(fields, key, self.backend_type.as_deref());
    }

    pub fn fits_session(&self, lifecycle: SessionLifecycle, key: &ActivityKey, idle: bool) -> bool {
        lifecycle == Self::lifecycle(idle) && self.is_valid(key, idle)
    }
}

pub fn key_has_established_generation(key: &ActivityKey) -> bool {
    key.is_valid() && culprit_model::time::is_canonical_utc_instant(&key.session.generation)
}

pub fn is_client_backend(backend_type: Option<&str>) -> bool {
    backend_type == Some("client backend")
}

pub fn client_database(
    backend_type: Option<&str>,
    database_oid: Option<&str>,
    database_name: Option<&str>,
) -> Option<culprit_protocol::reports::session_census_report::SessionClientDatabase> {
    use culprit_protocol::reports::session_census_report::SessionClientDatabase;
    if !is_client_backend(backend_type) {
        return None;
    }
    Some(SessionClientDatabase::Backend {
        native_id: database_oid.filter(|id| *id != "0")?.to_owned(),
        name: database_name.map(str::to_owned),
    })
}

pub fn append_census_fields(
    fields: &mut Vec<culprit_protocol::reports::session_census_report::SessionCensusField>,
    key: &ActivityKey,
    backend_type: Option<&str>,
) {
    use culprit_model::t;
    use culprit_protocol::reports::session_census_report::SessionCensusField as Field;
    fields.extend([
        Field::text("backend_type", t!("view.session_census.field.backend_type"), backend_type.map(str::to_owned)),
        Field::text(
            "backend_started_utc",
            t!("view.session_census.field.backend_start"),
            Some(key.session.generation.clone()),
        ),
    ]);
}

pub fn valid_backend(
    database_oid: Option<&str>,
    database_name: Option<&str>,
    backend_type: Option<&str>,
    key: &ActivityKey,
) -> bool {
    database_oid.is_none_or(|value| value.parse::<u32>().is_ok_and(|oid| oid.to_string() == value))
        && database_name.is_none_or(|value| !value.is_empty() && value.len() <= 512)
        && backend_type.is_none_or(valid_activity_label)
        && key_has_established_generation(key)
        && key
            .request
            .as_ref()
            .is_none_or(|request| request.id == "statement" && parse_utc_instant(&request.generation).is_ok())
}

impl culprit_protocol::activity::SingleEngineSession for BackendSample {}

impl ActivitySession for BackendSample {
    fn is_valid(&self, key: &ActivityKey, _: bool) -> bool {
        valid_backend(self.database_oid.as_deref(), self.database_name.as_deref(), self.backend_type.as_deref(), key)
    }
    fn has_session_generation_authority(&self, key: &ActivityKey) -> bool {
        key_has_established_generation(key)
    }

    /// The poll reads how old a transaction is, but nothing that names it.
    fn open_transaction(&self) -> Option<&str> {
        None
    }

    /// The query ID names a statement everywhere, and the row already has it.
    fn history_name(&self) -> Option<culprit_model::NativeIdentity> {
        None
    }

    /// The question about a wait reads only the sessions that are still there.
    fn remembers_ended_work(&self) -> bool {
        false
    }

    fn run_keys(&self, request: RunningRequest<'_>) -> Vec<RunKey> {
        Self::run_keys(self, request)
    }
}

impl ActivityRow {
    pub fn into_point(self) -> Result<BackendPoint> {
        self.into_point_with_locks()
    }
    pub fn into_point_with_locks<L: culprit_protocol::activity::ActivityLock>(
        self,
    ) -> Result<ActivityPoint<BackendSample, L>> {
        let statement_identity = self.statement_identity();
        let idle = self.key.request.is_none();
        let (elapsed_ms, last_request_age_ms) = if idle { (None, self.elapsed_ms) } else { (self.elapsed_ms, None) };
        let point = ActivityPoint {
            session_context: BackendSample {
                database_oid: self.database_oid,
                database_name: self.database.clone(),
                backend_type: self.backend_type,
            },
            blocking_status: ActivityBlockingStatus::Known,
            last_request_age_ms,
            transaction_age_ms: self.transaction_ms,
            open_transactions: Some(u32::from(self.open_transaction)),
            session_counters: ActivityCounters::default(),
            request_counters: (!idle).then(ActivityCounters::default),
            key: self.key,
            idle,
            scope: if self.session_database {
                ActivityScopeBasis::SessionDatabase
            } else {
                ActivityScopeBasis::OtherDatabase
            },
            state: self.state,
            database: self.database,
            command: None,
            elapsed_ms,
            waiting_on_lock: self.waiting_on_lock,
            wait: self.wait.map(|native_type| ActivityWait {
                class: (native_type == OWN_PAUSE).then_some(ActivityWaitClass::OwnPause),
                identified_resources: self
                    .waited_lock
                    .map(|lock| ObservedWaitResource {
                        kind: WaitResourceKind::DataLock,
                        native: NativeIdentity::new(lock),
                    })
                    .into_iter()
                    .collect(),
                native_type: Some(native_type),
                elapsed_ms: self.lock_wait_ms,
                owners: vec![],
                resources: None,
            }),
            query_hash: self.query_id,
            statement_identity,
            code: None,
            client: Some(ActivityClient { application: self.application_name, user: self.username, host: self.host }),
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            previous: self.previous,
            statement_maintenance: None,
        };
        point.is_valid().then_some(point).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}

pub struct BackendBatch<R, L = std::convert::Infallible> {
    pub observed_at: String,
    pub native_rows: u32,
    pub waiting_rows: Option<u32>,
    pub unread_lock_waits: Option<culprit_model::coverage::UnreadLockWaits>,
    pub limited: bool,
    pub records: Vec<(R, Option<ActivityPoint<BackendSample, L>>)>,
}
pub async fn acquire<R: culprit_protocol::NativeRow, F: std::future::Future<Output = Result<Vec<R>>>>(
    database_oid: &str,
    grammar: &GrammarProfile,
    limit: usize,
    query: impl FnOnce(usize) -> F,
) -> Result<BackendBatch<R>> {
    acquire_with_locks(database_oid, grammar, limit, query).await
}
pub async fn acquire_with_locks<
    R: culprit_protocol::NativeRow,
    L: culprit_protocol::activity::ActivityLock,
    F: std::future::Future<Output = Result<Vec<R>>>,
>(
    database_oid: &str,
    grammar: &GrammarProfile,
    limit: usize,
    query: impl FnOnce(usize) -> F,
) -> Result<BackendBatch<R, L>> {
    let read = crate::activity::acquire(database_oid, grammar, limit, query).await?;
    let records = read
        .rows
        .into_iter()
        .map(|(row, actor)| Ok((row, actor.map(ActivityRow::into_point_with_locks).transpose()?)))
        .collect::<Result<Vec<_>>>()?;
    culprit_protocol::activity::ActivityIndex::new(records.iter().filter_map(|(_, point)| point.as_ref()))?;
    Ok(BackendBatch {
        observed_at: read.observed_at,
        native_rows: read.native_rows,
        waiting_rows: read.waiting_rows,
        unread_lock_waits: read.unread_lock_waits,
        limited: read.limited,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::NativeActivityIdentity;

    #[test]
    fn backend_sample_generation_authority_requires_established_utc_generation() {
        let sample = BackendSample {
            database_oid: Some("42".into()),
            database_name: Some("shop".into()),
            backend_type: Some("client backend".into()),
        };
        let key = |generation: &str| ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: generation.into() },
            request: None,
            transaction: None,
        };
        assert!(sample.has_session_generation_authority(&key("2020-01-01T11:50:00.000000Z")));
        assert!(sample.has_session_generation_authority(&key("2020-01-01T11:50:00.000001Z")));
        for invalid in [
            "",
            "2020-01-01T11:50:00Z",
            "2020-01-01T11:50:00.0Z",
            "2020-01-01T11:50:00.00000Z",
            "2020-01-01T11:50:00.0000000Z",
            "2020-01-01T11:50:00.000000000Z",
            "2020-01-01T11:50:60.000000Z",
            "2020-01-01T11:50:60Z",
            "2020-01-01T11:50:00",
            "2020-01-01T11:50:00+02:00",
            "2020-01-01T11:50:00-05:00",
            "2020-01-01T11:50:00+00:00",
            "2020-01-01T11:50:00-00:00",
            "2020-01-01 11:50:00Z",
            "2020-01-01t11:50:00z",
            "not-a-generation",
        ] {
            assert!(!sample.has_session_generation_authority(&key(invalid)), "{invalid:?}");
        }
        let valid_session =
            NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T11:50:00.000001Z".into() };
        for corrupt in [
            ActivityKey {
                session: valid_session.clone(),
                request: Some(NativeActivityIdentity { id: String::new(), generation: "x".into() }),
                transaction: None,
            },
            ActivityKey { session: valid_session.clone(), request: None, transaction: Some(String::new()) },
            ActivityKey {
                session: valid_session,
                request: Some(NativeActivityIdentity { id: "statement".into(), generation: "g".into() }),
                transaction: Some("tx".into()),
            },
        ] {
            assert!(!corrupt.is_valid());
            assert!(!sample.has_session_generation_authority(&corrupt), "{corrupt:?}");
        }
    }
}
