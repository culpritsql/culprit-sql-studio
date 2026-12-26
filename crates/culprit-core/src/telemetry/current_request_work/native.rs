//! Closed source-owned request details keep native identity and counter meanings independent.
use super::{ActivityKey, Deserialize, EngineId, NativeIdentity, Serialize, TS};
use crate::telemetry::ActivityRequestFocus;
use culprit_clickhouse_knowledge::evidence::CURRENT_REQUEST_WORK;
use culprit_model::ActivityScopeBasis;
use culprit_mssql::request_work::original::MssqlCurrentRequestWorkObservation;
use culprit_mysql_knowledge::request_work::MysqlCurrentRequestWorkObservation;
use culprit_postgres_knowledge::request_work::copy::PostgresCopyWorkObservation;
use culprit_protocol::request_work::RequestWorkEvidence;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum CurrentRequestWorkProfile {
    ClickHouseProcess,
    MysqlStatementEvent,
    MssqlRequest,
    PostgresCopy,
}

impl CurrentRequestWorkProfile {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.engine())
    }

    pub const ALL: [Self; 4] =
        [Self::ClickHouseProcess, Self::MysqlStatementEvent, Self::PostgresCopy, Self::MssqlRequest];

    /// Each engine follows a running request in one way.
    pub(crate) fn of(engine: &EngineId) -> Option<Self> {
        Self::ALL.into_iter().find(|profile| profile.engine() == *engine)
    }

    pub fn engine(self) -> EngineId {
        match self {
            Self::ClickHouseProcess => CURRENT_REQUEST_WORK.owner(),
            Self::MysqlStatementEvent => MysqlCurrentRequestWorkObservation::ENGINE,
            Self::MssqlRequest => MssqlCurrentRequestWorkObservation::ENGINE,
            Self::PostgresCopy => PostgresCopyWorkObservation::ENGINE,
        }
    }

    pub fn matches_identity(self, actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
        if actor.request.is_none() {
            return false;
        }
        match self {
            Self::ClickHouseProcess => CURRENT_REQUEST_WORK.matches_identity(actor, scope, statement),
            Self::MysqlStatementEvent => {
                culprit_mysql_knowledge::request_work::matches_identity(actor, scope, statement)
            }
            Self::MssqlRequest => culprit_mssql::request_work::matches_identity(actor, scope, statement),
            Self::PostgresCopy => {
                culprit_postgres_knowledge::request_work::copy::matches_identity(actor, scope, statement)
            }
        }
    }

    pub fn accepts_focus(self, focus: &ActivityRequestFocus) -> bool {
        focus.is_valid()
            && focus.target.engine() == self.engine()
            && focus
                .statement_identity
                .as_ref()
                .is_some_and(|statement| self.matches_identity(&focus.original.key, focus.original.scope, statement))
    }

    /// Empty and partial answers carry no native point from which to recover the owner.
    pub(crate) fn source(self) -> &'static str {
        match self {
            Self::ClickHouseProcess => CURRENT_REQUEST_WORK.source(),
            Self::MysqlStatementEvent => culprit_mysql_knowledge::reads::sources::CURRENT_REQUEST_WORK.name,
            Self::MssqlRequest => culprit_mssql::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id,
            Self::PostgresCopy => culprit_postgres_knowledge::request_work::copy::COPY_SOURCE,
        }
    }

    pub(crate) fn guidance(self, rows: &[crate::Observation]) -> culprit_check_kit::request_work::RequestWorkGuidance {
        match self {
            Self::ClickHouseProcess => CURRENT_REQUEST_WORK.guidance(),
            Self::MysqlStatementEvent => culprit_mysql_knowledge::request_work::guidance(
                rows.iter().filter_map(|row| row.body.engine_fact()?.statement_event_work()),
            ),
            Self::MssqlRequest => culprit_mssql::request_work::guidance(),
            Self::PostgresCopy => culprit_postgres_knowledge::request_work::guidance(),
        }
    }
}
