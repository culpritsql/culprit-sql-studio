//! Original pg_stat_activity participants shared by PostgreSQL and YSQL, before host lock evidence is attached.
use crate::activity::ActivityRow;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Result,
    identity::valid_activity_label,
    parse_utc_instant,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    CollectionStop,
    activity::{
        ActivityBlockingStatus, ActivityCounters, ActivityFrameParticipant, ActivityPoint, ActivitySession,
        ActivityWait,
    },
};

pub type BackendPoint = ActivityPoint<BackendSample>;

#[derive(Clone)]
pub struct BackendSample {
    pub database_oid: Option<String>,
    pub database_name: Option<String>,
    pub backend_type: Option<String>,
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
        && parse_utc_instant(&key.session.generation).is_ok()
        && key
            .request
            .as_ref()
            .is_none_or(|request| request.id == "statement" && parse_utc_instant(&request.generation).is_ok())
}

impl ActivitySession for BackendSample {
    fn is_valid(&self, key: &ActivityKey, _: bool) -> bool {
        valid_backend(self.database_oid.as_deref(), self.database_name.as_deref(), self.backend_type.as_deref(), key)
    }
    fn has_session_generation_authority(&self) -> bool {
        true
    }
}

impl ActivityRow {
    pub fn into_point(self) -> Result<BackendPoint> {
        let statement_identity = self.statement_identity();
        let idle = self.key.request.is_none();
        let (elapsed_ms, last_request_age_ms) = if idle { (None, self.elapsed_ms) } else { (self.elapsed_ms, None) };
        let point = BackendPoint {
            session: BackendSample {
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
                class: None,
                identified_resources: vec![],
                native_type: Some(native_type),
                elapsed_ms: None,
                owners: vec![],
                resources: None,
            }),
            query_hash: self.query_id,
            statement_identity,
            client: Some(ActivityClient { application: self.application_name, user: self.username, host: self.host }),
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        };
        point.is_valid().then_some(point).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}
